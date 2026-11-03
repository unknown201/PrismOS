# smoltcp 0.14.0, vendored for PrismOS

Copied unchanged from crates.io except `src/socket/tcp.rs`, which gains `Snapshot`,
`Socket::snapshot` and `Socket::restore`: a TCP connection's state (sequence numbers,
windows, buffered bytes) taken out of one stack and built in another, so a process moving
to another node keeps its connections (One-machine proposal W5). `restore` rewinds the
send position to the oldest unacknowledged byte, so the new stack sends it again; timers,
the RTT estimate and out-of-order segments start afresh.

Updating smoltcp: copy the new release here and carry these three items over (search for
`PrismOS` in `src/socket/tcp.rs`).
