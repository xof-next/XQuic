# Changelog

All notable changes to `@xof/quic` are documented here. Per-requirement evidence is in [CONFORMANCE-AUDIT.md](./CONFORMANCE-AUDIT.md). Run the regression suite with `npm test`.

## [1.2.0] - 2026-12-26

Performance and correctness release. Two defects that the new feature tests exposed were fixed: a probe storm and HTTP/3 misreading QUIC datagrams.

### Fixed

- HTTP/3 closed the connection when a response body exceeded the 16 MiB per-stream buffer, because each DATA frame was buffered whole. DATA payloads are now delivered as they arrive, and request and response bodies are sent as DATA frames of at most 16 KiB.
- A QUIC DATAGRAM (RFC 9221) received while HTTP/3 was attached was treated as an HTTP Datagram, and when HTTP Datagrams were not negotiated the connection was closed with H3_DATAGRAM_ERROR. Only negotiated HTTP Datagrams are handled by the HTTP/3 layer now.
- Probe storm: the PTO and the delayed ACK were both set to max_ack_delay, so on low-RTT paths each probe raced its ACK and the two sides exchanged PING and ACK frames without end (about 1,700 packets per second after a single request). The ACK timer now fires well below max_ack_delay (RFC 9002 section 6.2 adds max_ack_delay to the PTO).
- ACK Delay was always sent as 0. It now reports the time since the largest acknowledged packet arrived (RFC 9000 section 13.2.5).
- `idleTimeout` could not be set on QUICServer or QUICClient. It is now an option of both.

### Changed

- Acknowledgements follow RFC 9000 section 13.2: an ACK after every second ack-eliciting packet, immediately on a gap or reordering, and otherwise within 5 ms. Before, one ACK was sent per datagram.
- Packet-number history uses sorted disjoint ranges with binary search, not a set that was scanned on every packet. ACK frames are built from the ranges directly.
- Window and stream-limit updates produced while one datagram is processed are sent together, keeping only the newest value of each. When an ACK is due, it rides in the same packet.
- Header protection reuses one AES-ECB context per key, which removes one cipher construction per packet.

### Added

- Feature tests: key update, DATAGRAM frames, HTTP Datagrams on an extended CONNECT stream, GOAWAY, idle timeout, client migration to a new source address, and a regression test for the probe storm. Internal tests check header protection against a fresh cipher and the packet-number ranges against a set model.
- `scripts/bench.js` and `npm run bench`, a loopback benchmark.

### Performance

Measured in the same sandbox, client and server in one process, so the numbers compare builds with each other and are not server capacity. They vary between runs.

| Workload | Before this round | After |
| --- | --- | --- |
| 1,000 sequential pings, mean | 2.13 ms | 1.19 ms |
| 5,000 pings, 64 concurrent | 541 req/s | 2,457 req/s |
| 16 MiB download | 1.53 MiB/s | 6.56 MiB/s |
| 4 MiB echo | 4.99 s | 1.35 s |

"Before this round" is the state after the 16 MiB fix. Version 1.1.0 failed the 16 MiB download outright.

### Known gaps

- 0-RTT and session resumption (RFC 9001 section 4.6, RFC 8446) are not implemented.
- Compatible version negotiation (RFC 9368), greasing the QUIC bit (RFC 9287), ECN marking (RFC 9000 section 13.4), and preferred_address use (RFC 9000 section 18.2) are not implemented.
- Priority fields (RFC 9218) are parsed but do not change the send order.
- Interoperability with other implementations was not run.

## [1.1.0] - 2026-12-23

Conformance and stability release.

### Fixed: protocol conformance

- Padded Initial datagrams are exactly 1200 bytes. The padding loop could overshoot by one byte when the Length field grew from one to two bytes (RFC 9000 section 14.1).
- A ClientHello larger than one datagram is split into 700-byte CRYPTO frames across Initial packets (RFC 9000 section 14).
- Packets with the fixed bit clear are discarded (RFC 9000 sections 17.2 and 17.3).
- An authenticated packet with a non-zero reserved bit closes the connection with PROTOCOL_VIOLATION (RFC 9000 sections 17.2 and 17.3).
- The server discards client Initial datagrams shorter than 1200 bytes before creating connection state (RFC 9000 section 14.1).
- MAX_STREAMS is sent as peer-initiated streams close. Before this fix, a connection could not open more than 16 streams in its lifetime (RFC 9000 sections 4.6 and 19.11).
- STREAMS_BLOCKED is sent when the local side reaches the peer's stream limit (RFC 9000 section 19.14).
- A Stateless Reset is sent for unroutable short-header packets. It is one byte smaller than the trigger, which avoids reset loops (RFC 9000 section 10.3). Before this fix, no reset was ever sent for short-header packets.
- Version Negotiation is answered only for datagrams of at least 1200 bytes, to limit amplification (RFC 9000 section 8.1).

### Fixed: stability

- `write()` no longer throws "Congestion window exhausted". Frames are queued in order and sent as the window opens. Stream data is split at the path payload size, so no datagram is oversized.
- Control frames (MAX_DATA, MAX_STREAM_DATA, RESET_STREAM, STOP_SENDING, PATH_RESPONSE, NEW_CONNECTION_ID, RETIRE_CONNECTION_ID, and others) are queued instead of being dropped when the window is full.
- `writeAsync()` applies backpressure above `maxQueuedStreamBytes` (default 1 MiB).
- Closed streams are released. Frames that arrive for a closed stream are ignored instead of recreating its state.
- HTTP/3 `respond()` and request bodies no longer throw when the peer's flow-control credit is exhausted. They wait for credit.
- HTTP/3 `request()` queues requests that exceed the peer's concurrent-stream limit until MAX_STREAMS frees a slot.
- HTTP/3 releases per-request state when a stream closes.
- The pacer uses a fractional clock and a 1 ms burst allowance. Before this fix, every sub-millisecond interval became a 1 ms timer wait.
- The HTTP/3 frame parser no longer copies the whole buffer on every received chunk.

### Added

- `maxConnections` server option (default 4096).
- `maxQueuedStreamBytes` connection option (default 1 MiB).
- `connection.canOpenBidiStream()`.
- Events: `streamClosed` and `streamsAvailable` on the connection, `streamError` on the HTTP/3 connection.
- Regression suite (`npm test`): 23 tests on Node's built-in runner, with no dependencies.

### Changed

- `write()` returns after queuing. It still throws for a closed connection, invalid arguments, a write after FIN, or insufficient flow-control credit. Use `writeAsync()` for large payloads.
- `h3.request()` no longer throws `ERR_QUIC_STREAM_LIMIT` when the stream limit is reached. It queues the request.
- `package.json`: removed the `examples/` entry from `files` because that folder is not in the package.

### Known issues

- `package.json` has `release.stable` set to `1.4.5`, which does not match the package version. It is unchanged; the maintainer should decide its value.
- The default ALPN for `QUICServer` and `QUICClient` is `xof`, while the HTTP/3 examples use `h3`.
- Interoperability with other implementations, key update, path migration, DPLPMTUD, and HTTP Datagrams were not tested in this release. See the audit.
