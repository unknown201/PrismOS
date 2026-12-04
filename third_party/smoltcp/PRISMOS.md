# smoltcp 0.14.0, vendored for PrismOS

Copied unchanged from crates.io except for the two changes below. Search for `PrismOS` in
the files named to find every changed place.

## 1. Connections move between stacks (`src/socket/tcp.rs`)

`Snapshot`, `Socket::snapshot` and `Socket::restore`: a TCP connection's state (sequence
numbers, windows, buffered bytes) taken out of one stack and built in another, so a process
moving to another node keeps its connections (One-machine proposal W5). `restore` rewinds
the send position to the oldest unacknowledged byte, so the new stack sends it again;
timers, the RTT estimate and out-of-order segments start afresh.

## 2. Work lists for TCP sockets (`src/iface/socket_set.rs`, `socket_meta.rs`, `interface/mod.rs`, `interface/tcp.rs`)

Why: upstream walks every socket on every poll, three times: `process_tcp` to find the
socket of an incoming segment, `socket_egress` to ask each socket whether it has something
to send, and `Interface::poll_at` for the time of the next poll. With 1,000 sockets on a
network that walk was most of netd's CPU (docs/proposals/2026-11-29-native-node.md, "The
network path").

What: `SocketSet::set_lazy(true)` turns on lists the set keeps (`struct Lazy` in
`socket_set.rs`, with the full description). Off, the default, nothing changes.

- **Dispatch list.** Egress dispatches the TCP sockets on it instead of all. A socket gets
  on it by `get_mut` (anything the application does), `add`, a segment processed for it,
  its timer coming due, `mark_all` (netd calls it when the interface's address or route
  changes), `iter_mut`. It leaves when a dispatch sent nothing and the socket's own
  `poll_at` does not say `Now`; it stays while it sends, while the device is full and
  while its neighbor is being discovered.
- **Timers.** A socket that leaves with `poll_at` = `Time(t)` is filed under `t` (its
  retransmission, delayed acknowledgement, keep-alive, time-wait and timeout are all in
  that one answer, as upstream's `poll_at` uses it) and goes back on the list when `t`
  comes.
- **Connection lookup.** A segment with an ACK or a RST can only be accepted by the socket
  that has exactly its connection (a listening socket refuses those), so it is looked up
  by (remote address, remote port, local address, local port) and the result checked with
  `accepts`; a miss, and every SYN without ACK, walks as before. A socket is filed under
  its connection after each segment processed for it.
- **Touched list.** `take_touched` gives the owner's tags (`set_tag`) of the sockets a
  segment was processed for or a dispatch ran on: netd looks only at those entries.
- **`Interface::poll_at`** asks the sockets on the dispatch list and takes the first timer.
- Sockets of other kinds (UDP, DHCP, DNS, ICMP) are walked as before, from a list of them.

- **Counters** (`EGRESS_PASSES`, `EGRESS_LISTED`, `EGRESS_TIMERS`, `KEEP_REASON`,
  re-exported from `iface`): egress passes, the length of the dispatch list and of the
  timers summed over them, and why a dispatched socket stayed on the list
  (`tcp::Socket::poll_now_reason`). netd prints and clears them every 30 s.

A warning for the set's owner: `get_mut` puts a socket on the dispatch list and a
dispatch reports it as touched. An owner that answers "touched" with `get_mut` on the
same socket keeps it going round on every poll (netd did, for every outgoing
connection). Look with `get`; borrow mutably only to change something.

The rule everything rests on: a TCP socket's need to send changes only through a mutable
borrow by the application, a processed segment, or time reaching what its `poll_at` said.
That is upstream's own contract for `poll_at` (a caller may sleep until then).

The check: `SocketSet::set_check(true)` makes every egress walk all TCP sockets that are
not on the dispatch list and count (`missed`) those whose `poll_at` says `Now`, or a time
earlier than the one they are filed under. netd built with `PRISM_NETD_CHECK=1` turns it on
and prints `netd: CHECK FAILED` for it and for its own list; the network tests are run on
such a build after any change here.

The changed code needs the features `alloc` and `socket-tcp` (netd's set); `socket_egress`
is not kept compiling without them.

## Updating smoltcp

Copy the new release here, then carry over: the three items of change 1 in
`src/socket/tcp.rs`; `socket_set.rs` (the fields of `SocketSet`, the hooks in `add`,
`get_mut`, `remove`, `iter_mut`, and the second `impl` block); the five `lazy_` fields of
`Meta`; in `interface/mod.rs` the two marked places (`poll_at`, `socket_egress`); in
`interface/tcp.rs` the socket search of `process_tcp`. If upstream's `tcp::Socket::poll_at`
or `accepts` changed, read them against the rule above, and run the network tests on a
`PRISM_NETD_CHECK=1` build.
