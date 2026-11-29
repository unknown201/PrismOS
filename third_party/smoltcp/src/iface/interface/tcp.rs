use super::*;

use crate::socket::tcp::Socket;

impl InterfaceInner {
    pub(crate) fn process_tcp<'frame>(
        &mut self,
        sockets: &mut SocketSet,
        handled_by_raw_socket: bool,
        ip_repr: IpRepr,
        ip_payload: &'frame [u8],
    ) -> Option<Packet<'frame>> {
        let (src_addr, dst_addr) = (ip_repr.src_addr(), ip_repr.dst_addr());

        // Per RFC 1122 §3.2.1.3, the unspecified address must never appear as a source
        // or destination in any IP datagram. Drop such TCP segments early to avoid
        // creating sockets with unspecified peers (which would later panic on egress).
        // This is not done at the iface level because it might be useful with
        // UDP or raw sockets, but it's definitely not useful for TCP.
        if src_addr.is_unspecified() || dst_addr.is_unspecified() {
            return None;
        }

        let tcp_packet = check!(TcpPacket::new_checked(ip_payload));
        let tcp_repr = check!(TcpRepr::parse(
            &tcp_packet,
            &src_addr,
            &dst_addr,
            &self.caps.checksum
        ));

        // PrismOS: with the set's work lists on, a segment that only a socket with this
        // exact connection can accept (it carries an ACK or a RST: a listening socket
        // refuses those) is looked up instead of walking every socket. The socket found
        // is checked with `accepts`, so it is the one the walk would find. The socket a
        // segment is processed for goes on the work lists.
        #[cfg(feature = "alloc")]
        {
            let key = (src_addr, tcp_repr.src_port, dst_addr, tcp_repr.dst_port);
            let mut found = None;
            if sockets.is_lazy() && (tcp_repr.ack_number.is_some() || tcp_repr.control == TcpControl::Rst) {
                found = sockets.lazy_lookup(&key).filter(|&index| {
                    sockets
                        .item_at(index)
                        .and_then(|i| Socket::downcast_mut(&mut i.socket))
                        .is_some_and(|s| s.accepts(self, &ip_repr, &tcp_repr))
                });
            }
            if found.is_none() {
                for index in 0..sockets.slots() {
                    if sockets
                        .item_at(index)
                        .and_then(|i| Socket::downcast_mut(&mut i.socket))
                        .is_some_and(|s| s.accepts(self, &ip_repr, &tcp_repr))
                    {
                        found = Some(index);
                        break;
                    }
                }
            }
            if let Some(index) = found {
                sockets.lazy_ingress(index);
                let tcp_socket = sockets
                    .item_at(index)
                    .and_then(|i| Socket::downcast_mut(&mut i.socket))
                    .unwrap();
                let reply = tcp_socket.process(self, &ip_repr, &tcp_repr);
                // Filed under the connection it has now, for the next segment.
                let now = match (tcp_socket.remote_endpoint(), tcp_socket.local_endpoint()) {
                    (Some(remote), Some(local)) => Some((remote.addr, remote.port, local.addr, local.port)),
                    _ => None,
                };
                sockets.lazy_file(index, now);
                return reply.map(|(ip, tcp)| Packet::new(ip, IpPayload::Tcp(tcp)));
            }
        }
        #[cfg(not(feature = "alloc"))]
        for tcp_socket in sockets
            .items_mut()
            .filter_map(|i| Socket::downcast_mut(&mut i.socket))
        {
            if tcp_socket.accepts(self, &ip_repr, &tcp_repr) {
                return tcp_socket
                    .process(self, &ip_repr, &tcp_repr)
                    .map(|(ip, tcp)| Packet::new(ip, IpPayload::Tcp(tcp)));
            }
        }

        if tcp_repr.control == TcpControl::Rst
            || ip_repr.dst_addr().is_unspecified()
            || ip_repr.src_addr().is_unspecified()
            || handled_by_raw_socket
        {
            // Never reply to a TCP RST packet with another TCP RST packet.
            // Never send a TCP RST packet with unspecified addresses.
            // Never send a TCP RST when packet has been handled by raw socket.
            None
        } else {
            // The packet wasn't handled by a socket, send a TCP RST packet.
            let (ip, tcp) = tcp::Socket::rst_reply(&ip_repr, &tcp_repr);
            Some(Packet::new(ip, IpPayload::Tcp(tcp)))
        }
    }
}
