# Conformance Audit: @xof/quic 1.2.0

## 1. Scope and method

This audit covers the protocol code in `lib/`: QUIC v1 and v2 transport, packet protection, the TLS 1.3 handshake path, loss recovery, pacing, HTTP/3, and QPACK.

Each claim names its evidence:

- **Vector**: a known-answer test from an RFC appendix (`test/rfc-vectors.test.js`).
- **Test**: an executable check in `test/` that runs over loopback, a deliberately lossy path, or malformed packets.
- **Review**: a reading of the code against a normative requirement. Review-only items are not exercised by the suite.

The RFC documents were not re-fetched for this audit because the audit environment had no network access. Section numbers are given to locate each requirement. Check them against the published RFCs before quoting them.

## 2. Status by specification

| Specification | Status in 1.1.0 |
| --- | --- |
| RFC 9000, QUIC transport | 13 defects fixed (section 3). Packet header checks, Initial sizing, stream limits, Stateless Reset, and datagram size are tested. Flow control and stream lifecycle are tested end to end. Other requirements are review-only (section 4). |
| RFC 9001, QUIC-TLS | Initial secrets, Retry integrity, and packet keys match the Appendix A vectors. Key update is review-only. |
| RFC 9002, loss detection and congestion control | Recovery is tested with 3% datagram loss. Constants are reviewed. |
| RFC 9369, QUIC v2 | The handshake is tested end to end. Salts, labels, and packet type mapping are reviewed. |
| RFC 9114, HTTP/3 | Requests, responses, concurrency, stream reuse, and large bodies are tested. Frame, setting, and error code values are reviewed. |
| RFC 9204, QPACK | The 99-entry static table is reviewed against Appendix A. Huffman coding is tested with RFC 7541 Appendix C vectors. Dynamic-table interoperability is not tested. |
| RFC 7541, Huffman code | Vectors and a round trip of all 256 byte values are tested. |
| RFC 8941, 9218, 9220, 9221, 9297 | Only the constants used in the code are reviewed. The behavior is not audited. |

## 3. Defects fixed in 1.1.0

| # | Requirement | Before | After | Evidence |
| --- | --- | --- | --- | --- |
| 1 | RFC 9000 §14.1: Initial datagrams padded to at least 1200 bytes | Padding could reach 1201 bytes | Exactly 1200 bytes for any payload | Vector: "Initial packets sent with a 1200-byte minimum..." |
| 2 | RFC 9000 §14: datagrams within the path payload size | A large ClientHello went in one oversized Initial | ClientHello split into 700-byte CRYPTO frames | Test: "no UDP datagram exceeds the 1200-byte minimum..." |
| 3 | RFC 9000 §14.1: server discards client Initial datagrams under 1200 bytes | Connection state was created | Discarded before any state is created | Test: "Initial datagrams shorter than 1200 bytes..." |
| 4 | RFC 9000 §17.2, §17.3: fixed bit must be 1 | Packet accepted | Packet discarded | Test: "packets with the fixed bit clear are discarded" |
| 5 | RFC 9000 §17.2, §17.3: reserved bits must be 0 after header protection is removed | Packet accepted; the connection later closed for an unrelated reason | Connection closed with PROTOCOL_VIOLATION and the reason "Reserved short header bits are non-zero" | Test: "reserved bits set in an authenticated short packet..." (checks the reason) |
| 6 | RFC 9000 §4.6, §19.11: MAX_STREAMS | Never sent, so a connection could open at most 16 streams | Sent as peer-initiated streams close | Test: "200 sequential requests reuse one connection..." |
| 7 | RFC 9000 §19.14: STREAMS_BLOCKED | Never sent | Sent once per distinct limit | Review; exercised by "60 concurrent requests exceed the stream limit..." |
| 8 | RFC 9000 §10.3: Stateless Reset for unroutable packets | Never sent for short-header packets | Sent, one byte smaller than the trigger (§10.3.3, loop avoidance) | Test: "unroutable short packets get a Stateless Reset smaller than the trigger" |
| 9 | RFC 9000 §8.1: amplification through Version Negotiation | Answered for any datagram size | Answered only for datagrams of at least 1200 bytes | Test: "Version Negotiation is answered only for full-size datagrams" |
| 10 | RFC 9000 §4.1: flow control applied to stream writes | A synchronous write threw when credit was short, so HTTP/3 responses and request bodies failed | Writes wait for credit on the async path | Test: "4 MiB request and response bodies..." and "four concurrent 1 MiB responses..." |
| 11 | RFC 9000 §13.3: window updates must not be lost | MAX_DATA and similar frames were dropped when the congestion window was full | Queued and sent when the window opens | Test: "transfers complete intact through a path dropping 3% of datagrams" |
| 12 | RFC 9000 §3: stream states | Closed streams were kept forever, and late frames recreated their state | Closed streams are released; late frames are ignored | Test: "200 sequential requests... release closed streams" |
| 13 | RFC 9000 §14: datagram size for stream data | One STREAM frame of any size, which could produce an oversized datagram | Frames split at the path payload size | Test: "no UDP datagram exceeds the 1200-byte minimum..." |

Items 10 to 13 are partly stability fixes. The CHANGELOG lists the performance changes (pacer timing and HTTP/3 buffer copying) separately, because they are not RFC requirements.

## 4. Vector, test, and review coverage

**Vectors** (`test/rfc-vectors.test.js`):

- RFC 9001 Appendix A.1: Initial secrets, and client and server key, IV, and header-protection key for version 1.
- RFC 9001 Appendix A.4: Retry integrity tag, and rejection of a modified packet.
- RFC 9000 Appendix A.1: variable-length integer values and encodings.
- RFC 9000 Appendix A.3: packet number recovery.
- RFC 7541 Appendix C: Huffman encoding of four strings, and a round trip of all 256 byte values.
- RFC 9000 §14.1: padded Initial packets are exactly 1200 bytes for 13 payload sizes.

**End-to-end tests** (`test/*.test.js`):

- GET and POST round trip; 4 MiB request and response bodies; 200 sequential requests; 60 concurrent requests; four concurrent 1 MiB responses.
- 3% datagram loss through a proxy, with integrity checks in both directions.
- No datagram above 1200 bytes during a 256 KiB echo.
- Malformed packets: Initial under 1200 bytes, fixed bit clear, reserved bits set, and the Version Negotiation and Stateless Reset sizing rules.
- QUIC v2 handshake, Retry handshake, ALPN mismatch, and a client that disappears mid-transfer.
- Fuzzing: 1,500 random datagrams. The server keeps running, and a new client succeeds afterward.

**Review only**:

- RFC 9002 §6 and §7: kInitialRtt 333 ms, kPacketThreshold 3, kTimeThreshold 9/8, kGranularity 1 ms, initial window min(10·MSS, max(2·MSS, 14720)), and minimum window 2·MSS.
- RFC 9000 §8.1: anti-amplification limit of three times the received bytes before address validation.
- RFC 9000 §12.4: frame types are checked against packet types when sending (`validateFrameContext`). Receive-side enforcement was not reviewed exhaustively.
- RFC 9000 §18.2: server-only transport parameters are rejected from clients. The code also checks ack_delay_exponent (at most 20) and active_connection_id_limit (at least 2).
- RFC 9000 §5.1: connection ID length limit of 20 bytes.
- RFC 9369 §3.2 and §3.3: v2 packet type mapping, initial salt, and labels.
- RFC 9114: critical-stream rules (duplicate streams and closure), missing SETTINGS, and the corresponding error codes. HTTP/2 reserved frame and setting identifiers were not reviewed.
- RFC 9204 Appendix A: the 99 static table entries, checked by hand.

## 5. Not verified in this release

- Interoperability with other QUIC or HTTP/3 implementations. No peer was available, and the `interop/` runner was not executed.
- Client-side handling of Version Negotiation (RFC 9000 §6.2). The code exists but is not tested.
- Key update (RFC 9001 §6) and key discard timing (RFC 9001 §4.9).
- Path validation and connection migration (RFC 9000 §8.2 and §9).
- DPLPMTUD (RFC 8899) and PMTU probing.
- HTTP Datagrams and the Capsule Protocol (RFC 9297 and RFC 9221).
- Extensible priorities (RFC 9218) and Structured Fields (RFC 8941).
- TLS certificate chain and hostname validation paths.
- QPACK dynamic-table behavior with peers that use it.
- HTTP/3 reserved frame and setting identifiers.
- Behavior under long-running load and memory growth over time. One measurement is recorded: a 4 MiB echo over loopback took about 3.3 seconds in the audit environment. It is not a benchmark.

## 6. Decisions for the maintainer

- `release.stable` in `package.json` is `1.4.5`, while the package version is `1.1.0`. It was left unchanged.
- The default ALPN is `xof`, while the HTTP/3 examples use `h3`. Consider making `h3` the default for `QUICServer` and `QUICClient`.
- Stateless Reset is sent for every unroutable short-header packet of at least 22 bytes. Add rate limiting if the server is exposed to spoofed traffic.
- `maxConnections` defaults to 4096. Tune it for the deployment.

## 7. Reproducing the results

```bash
npm test
```

For this release, 33 of 33 tests pass in about 22 seconds on Node.js 22. The same suite run against the 1.0.1 code fails 13 tests and passes 10. The 10 passing tests cover behavior that was already correct: the vectors, the Retry and v2 handshakes, the ALPN mismatch, fuzzing, and basic GET and POST.

## 8. Changes in 1.2.0

Verified in this round:

- RFC 9000 sections 13.2.1 and 13.2.2: acknowledgements after every second ack-eliciting packet, immediately on a gap or reordering, otherwise within 5 ms. Evidence: loopback benchmark and the probe-storm regression test.
- RFC 9000 section 13.2.5: ACK Delay carries the time since the largest acknowledged packet arrived, in units of 2^ack_delay_exponent microseconds. Evidence: review; the RTT path runs in every loopback test.
- RFC 9002 section 6.2: the PTO includes max_ack_delay. A held ACK at exactly that bound raced the PTO and produced an endless PING exchange. Evidence: "no probe storm after a response".
- RFC 9221: DATAGRAM frames, including empty and 1000-byte payloads, in both directions with HTTP/3 attached. Evidence: "DATAGRAM frames carry payloads in both directions". A QUIC datagram no longer closes an HTTP/3 connection when HTTP Datagrams are not negotiated.
- RFC 9297 with extended CONNECT (RFC 9220): HTTP Datagram payloads on a CONNECT stream after a 2xx response. Evidence: "HTTP Datagrams carry payloads on an extended CONNECT stream".
- RFC 9001 section 6: key update from the client, and traffic continues. Evidence: "key update".
- RFC 9001 section 5.4: header protection with one AES-ECB context per key gives the same output as a fresh cipher for 2000 samples. Evidence: internal test.
- RFC 9000 section 10.1: idle connections close on both ends after the idle timeout. Evidence: "idle connections close...".
- RFC 9000 section 9: the client moves to a new source address during a 4 MiB download, and the transfer completes intact. Evidence: "the client can move to a new source address mid-transfer".
- RFC 9114 section 5.2: GOAWAY reaches the client. Evidence: "GOAWAY reaches the client".
- RFC 9114 DATA frames: bodies of any size are streamed on receipt and sent in frames of at most 16 KiB. Evidence: 16 MiB download in `npm run bench`.

Not implemented:

- 0-RTT and session resumption (RFC 9001 section 4.6, RFC 8446). The code has no NewSessionTicket or early_data handling.
- Compatible version negotiation (RFC 9368). The version_information constant exists; the negotiation does not.
- Greasing the QUIC bit (RFC 9287). Nothing is advertised or applied, so the fixed-bit check stays strict.
- ECN marking (RFC 9000 section 13.4). ACK_ECN frames are parsed; marking is not used.
- preferred_address (RFC 9000 section 18.2). The client does not use it.
- Priority scheduling (RFC 9218). Priority fields are parsed; the send order is not changed.
- Interoperability with other implementations. Not run in this environment.
