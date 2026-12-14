# VLESS UDP Support — Analysis & Plan

Status: **implemented and verified end-to-end** (VLESS+WS+TLS, `fp=hellochrome_120`;
STUN and DNS UDP queries relayed successfully; TCP path regression-tested).
Date: 2026-10-14

## Current state

`vless-core-cli` has **no UDP support anywhere**:

- SOCKS5 inbound (`src/socks5.c`, `negotiate_target()`): only accepts command
  `0x01` (CONNECT). BIND (`0x02`) and UDP ASSOCIATE (`0x03`) return
  `SOCKS5_COMMAND_UNSUPPORTED` → reply code 7.
- VLESS outbound (`src/vless.c`, `vless_build_request()`): command byte is
  hardcoded `0x01` (TCP). No UDP command (`0x02`), no datagram framing.
- No UDP sockets, no `recvfrom`/`sendto` in the codebase.
- The accept loop (`src/main.c`) spawns one pthread per TCP connection via
  `client_worker()` → `client_worker_run()`, which negotiates SOCKS5 then
  relays a single byte stream.

## Wire format (verified against xray-core-main)

### SOCKS5 UDP ASSOCIATE (RFC 1928)

- Request: `VER=5 CMD=3 RSV=0 ATYP DST.ADDR DST.PORT` — DST is usually
  `0.0.0.0:0` placeholder; real target comes per-datagram.
- Reply: normal REP with `BND.ADDR:BND.PORT` = UDP relay endpoint the client
  must send datagrams to.
- Each datagram: `RSV(2)=0 FRAG ATYP ADDR PORT DATA`. FRAG must be 0
  (fragmentation unsupported). ATYP: 1=IPv4, 3=domain, 4=IPv6.

### VLESS UDP command

- Request header identical to TCP except command byte `0x02`
  (`xray: proxy/vless/encoding/encoding.go:119` accepts
  `RequestCommandUDP`).
- After the VLESS response header, the body is a sequence of datagrams,
  each framed as **`[u16 big-endian length][payload]`** in BOTH directions:
  - `MultiLengthPacketWriter` / `LengthPacketReader`
    (`xray: proxy/vless/encoding/addons.go:87-191`), wired in by
  `EncodeBodyAddons`/`DecodeBodyAddons` when `request.Command == UDP`.
- Max packet payload on the wire: 65535 (u16 length).

### Important xray behavior notes

- XRV flow (`xtls-rprx-vision`) **rejects** plain UDP
  (`xray: proxy/vless/inbound/inbound.go:555-556`); xray reroutes UDP via
  Mux.Cool/XUDP instead (`outbound.go:303-307`). This codebase has no Mux.
- Xray's socks UDP inbound allows a **different target per datagram**;
  each (client,target) pair can get its own proxied session. Plain VLESS UDP
  command carries only ONE target in the request header, so multi-target
  UDP requires either one upstream connection per target or Mux.

## Decisions (confirmed with user)

| Question | Decision |
|---|---|
| Upstream protocols | **VLESS only.** VMess/Trojan/Shadowsocks/SOCKS5-upstream keep rejecting UDP ASSOCIATE. |
| flow=xtls-rprx-vision | **Reject UDP** (return command-not-supported), matching xray. |
| Transports | **All transports** (raw TCP/REALITY, ws, grpc, xhttp, httpupgrade) — VLESS UDP framing is just bytes on the stream. |
| Test server | User will provide a VLESS URI for end-to-end verification. |

## Implementation (done)

### `include/socks5.h` / `src/socks5.c`

- `negotiate_target()` accepts command `0x03` (UDP ASSOCIATE), parses
  ATYP/ADDR/PORT per RFC (port 0 allowed), returns `SOCKS5_UDP_ASSOCIATE`.
- `socks5_send_udp_bind()` sends REP with real BND.ADDR/BND.PORT.

### `include/vless.h` / `src/vless.c`

- `vless_build_request_cmd()` / `vless_send_request_cmd()` take a command
  byte; `vless_build_request()`/`vless_send_request()` remain TCP wrappers.

### `src/main.c` — `udp_associate_run()`

- Rejects UDP ASSOCIATE for non-VLESS protocols and `flow=xtls-rprx-vision`
  (rep 7).
- UDP socket bound to `127.0.0.1:0`; BND port returned in associate reply.
- Lazy upstream connect on first datagram; its target becomes the single
  association target (other targets dropped).
- First datagram is **pipelined with the VLESS request** — required because
  the server does not emit the response header until it receives payload
  (confirmed by `xray-core-main/test1.py` and live testing).
- Response header consumed incrementally in the poll loop via
  `vless_consume_response()` (same pattern as the TCP relay path).
- Datagram TX: `[u16 BE len][payload]` via `upstream_write()`; RX: length
  deframer → wrapped in SOCKS5 UDP header → `sendto` client.
- Poll loop on UDP socket + upstream fd; `tls13_tick`/`tls13_flush`/
  `tls13_needs_write`/`tls13_has_pending_app`/`vless_encryption_has_pending_input`
  housekeeping mirrors the TCP path. Idle timeout 120 s.
- Routing: only `ROUTE_ACTION_PROXY` supported; DIRECT/BLOCK tear down
  (pending).

## Pending / open items

- [x] Implementation + end-to-end test (ws transport; other transports
      untested but use the same `upstream_write`/`upstream_read` path).
- [ ] Multi-target UDP associations (per-target upstream connections or Mux).
- [ ] DIRECT route action for UDP (local UDP socket relay).
- [ ] UDP ASSOCIATE for non-VLESS protocols (VMess UDP, Shadowsocks UDP,
      SOCKS5-upstream UDP ASSOCIATE) — each has its own wire format.
- [ ] Mux.Cool/XUDP path for `flow=xtls-rprx-vision` UDP (xray behavior).
- [ ] Idle-timeout tuning; behavior when client never sends a datagram.
- [ ] SOCKS5 UDP replies go to first sender's address only.
- [ ] VLESS Encryption (ML-KEM) path for UDP untested (`encryption=none`
      was used); stream-agnostic so expected fine.
- [ ] `fp=chrome` (default) requires OpenSSL ≥3.5 (ML-KEM); system OpenSSL
      3.0 fails at ClientHello for ANY connection, not UDP-specific.
      Testing used `fp=hellochrome_120`.
