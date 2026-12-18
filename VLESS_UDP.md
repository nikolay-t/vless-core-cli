# VLESS UDP Support — Analysis & Plan

Status: **implemented and verified end-to-end** — plain VLESS UDP (`cmd 0x02`,
VLESS+WS+TLS, `fp=hellochrome_120`) and Vision/Mux XUDP (`cmd 0x03` →
`v1.mux.cool:666`, REALITY + `flow=xtls-rprx-vision`, `fp=random`; DNS
queries relayed, TCP regression-tested).
Date: 2026-10-14, updated 2026-12-18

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
  command `0x03` → `v1.mux.cool:666` carrying **XUDP frames**
  (`xray: proxy/vless/outbound/outbound.go:303-307`,
  `common/xudp/xudp.go` `PacketWriter`). Implemented — see "Mux/XUDP" below.
- Xray's socks UDP inbound allows a **different target per datagram**;
  each (client,target) pair can get its own proxied session. Plain VLESS UDP
  command carries only ONE target in the request header, so multi-target
  UDP requires either one upstream connection per target or Mux.

## Decisions (confirmed with user)

| Question | Decision |
|---|---|
| Upstream protocols | **VLESS only.** VMess/Trojan/Shadowsocks/SOCKS5-upstream keep rejecting UDP ASSOCIATE. |
| flow=xtls-rprx-vision | **Mux/XUDP** (`cmd 0x03` → `v1.mux.cool:666`), matching xray. **Implemented + verified.** |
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
- Per-target upstream connections: `udp_flow_t flows[UDP_MAX_FLOWS=8]` inside
  `udp_assoc_t`. Each distinct `(host,port)` lazily dials its own VLESS
  connection (`cmd 0x02`, or `cmd 0x03`→`v1.mux.cool` per flow in mux mode).
- Poll array rebuilt each iteration: `udp_fd` + `cfd` (control-conn close
  detection) + one fd per active flow. Per-flow `[u16 len]`/XUDP framing,
  SOCKS5 UDP reply headers use the flow's target.
- Failure isolation: a failed flow connect/read/write/idle-timeout closes
  only that flow; the association survives. Non-PROXY routes and a full
  flow table drop the datagram instead of tearing down.
- Per-flow idle timeout 300 s; response-header deadline is per-flow
  (`response_deadline = connect_time + connect_timeout`).
- `ROUTE_ACTION_DIRECT`: `udp_direct_open()` resolves via `core_resolver`
  and opens a connected local UDP socket per flow — replies are
  `recv()`ed (connected ⇒ target-only), wrapped in SOCKS5 UDP headers.
  First datagram is sent right after open. `BLOCK` drops the datagram.

### `src/xudp.c` / `include/xudp.h` — XUDP codec (Mux mode)

Frame layout (Mux.Cool-compatible, session id always 0):

```
[u16 metalen][u16 sid=0][u8 status][u8 option][metadata][u16 payload_len][payload]
```

- status: 1=New (first datagram; metadata = `network=2 UDP` + `u16 port` +
  port-first address + 8-byte global ID), 2=Keep, 3=End, 4=KeepAlive.
- option bit0 = payload follows.
- `metalen` counts sid+status+option+metadata (verified byte-for-byte against
  xray `xudp.go PacketWriter`: `l = eb.Len() - 2`).
- `xudp_next_frame()` incrementally decodes server→client frames.
- **Size cap**: `XUDP_MAX_PAYLOAD = 8000`. The server-side mux
  `PacketReader` hard-fails packets >8192 bytes ("packet size too large")
  and kills the whole mux session; oversized datagrams are dropped at the
  encode call sites (debug-logged) instead of being framed — matching
  xray's `PacketWriter` silent-drop. Headroom covers max XUDP metadata
  (~280B for a 255-byte domain).

### `src/main.c` — mux mode in `udp_associate_run()`

- Trigger: `cfg->flow == "xtls-rprx-vision"` → `use_mux`.
- Upstream request: `vless_send_request_cmd(..., "v1.mux.cool", 666, 0x03)`.
- **VLESS header quirk**: for commands `0x03`/`0x04` the request header
  carries NO port/address — the server hardcodes `v1.mux.cool`/`v1.rvs.cool`
  (`xray encoding.go EncodeRequestHeader`/`DecodeRequestHeader`).
- TX: first datagram → `xudp_encode_new`; subsequent → `xudp_encode_keep`.
- RX: `udp_vision_feed()` runs `vision_unpad_feed_buffer()` (same as TCP
  path), then `udp_assoc_rx_drain_mux()` decodes XUDP frames; payload →
  SOCKS5 UDP header → client.
- Vision wrap/unwrap mirrors the TCP relay: `vision_wrap_payload_buffer` on
  TX while `vwrap.padding_active`, `direct_sent` → `tls13_write_raw`,
  `vision_unpad_is_raw`/raw-direct detection on RX.
- Multi-target: each flow carries one target — a VLESS conn for plain UDP,
  or one XUDP session (id 0) per `v1.mux.cool` conn in mux mode. Up to
  `UDP_MAX_FLOWS` concurrent targets per association.

## Pending / open items

- [x] Implementation + end-to-end test (ws transport; other transports
      untested but use the same `upstream_write`/`upstream_read` path).
- [x] Multi-target UDP associations — implemented via **Option A**
      (per-target upstream connections, `UDP_MAX_FLOWS=8`). Verified on
      vision/mux server: interleaved DNS queries to `1.1.1.1:53` and
      `8.8.8.8:53` on one association → two `v1.mux.cool` conns, correct
      per-target replies. Plain `cmd 0x02` path shares the same flow
      machinery (untested live — the ws test server now fails TLS cert
      verification).
      - Alternative not taken — **Option B**: XUDP multi-session on a single
        `v1.mux.cool` conn (non-zero session IDs, Keep frames carrying
        per-packet addresses). Would reduce connection count in mux mode;
        revisit only if per-target conns become a problem.
- [x] DIRECT route action for UDP — local connected UDP socket per flow,
      verified mixed DIRECT(127.0.0.1 echo)+PROXY(DNS) on one association.
- [ ] UDP ASSOCIATE for non-VLESS protocols (VMess UDP, Shadowsocks UDP,
      SOCKS5-upstream UDP ASSOCIATE) — each has its own wire format.
- [x] Mux.Cool/XUDP path for `flow=xtls-rprx-vision` UDP — implemented and
      verified against REALITY+vision server (DNS over `1.1.1.1:53` and
      `8.8.8.8:53`, New+Keep frames, TCP regression OK).
- [x] Idle timeouts set to 300 s (association + per-flow), matching the
      common SOCKS5/xray `ConnectionIdle` default. Client that never sends
      a datagram costs only a UDP socket + thread — upstream connects
      lazily on first datagram.
- [x] SOCKS5 UDP replies go to first sender's address only (documented
      limitation; `cfd` control-conn close now terminates the association).
- [ ] VLESS Encryption (ML-KEM) path for UDP untested end-to-end — client
      handshake code runs (`encryption=mlkem768x25519plus.*` parses and
      attempts), but no encryption-enabled test server available. Stream-
      agnostic so expected fine.
- [x] `fp=chrome` works — verified with in-tree OpenSSL 3.5.10 static
      build (`X25519MLKEM768` negotiated; TCP+UDP OK on REALITY+vision).
- [x] Oversized-datagram guard — mux sessions die server-side on packets
      >8192B; client now drops them (`XUDP_MAX_PAYLOAD=8000`).
