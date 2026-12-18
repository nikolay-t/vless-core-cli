#ifndef CORE_XUDP_H
#define CORE_XUDP_H

#include <stddef.h>
#include <stdint.h>

/* XUDP packet codec: Mux.Cool-compatible frames carried inside a VLESS
 * command 0x03 stream to v1.mux.cool:666 (used for UDP when the VLESS
 * flow cannot carry command 0x02, e.g. xtls-rprx-vision).
 *
 * Frame layout:
 *   [u16 metalen][u16 session_id][u8 status][u8 option][metadata...]
 *   [u16 payload_len][payload]            (only when option & 1)
 *
 * status: 1=New (first packet for a target, carries network+address+globalID)
 *         2=Keep (subsequent packets)
 *         3=End
 *         4=KeepAlive
 * option: bit0 = payload follows
 *
 * New metadata after status/option:
 *   [u8 network=2 (UDP)][u16 port BE][address][8B global ID]
 * address is port-first: [u8 atyp][addr bytes]
 *   atyp: 1=IPv4(4) 2=domain(u8 len + chars) 3=IPv6(16)
 */

#define XUDP_STATUS_NEW 1
#define XUDP_STATUS_KEEP 2
#define XUDP_STATUS_END 3
#define XUDP_STATUS_KEEPALIVE 4
#define XUDP_OPT_DATA 1
#define XUDP_NETWORK_UDP 2
#define XUDP_MAX_META 512
/* Server-side mux PacketReader rejects UDP packets larger than buf.Size
 * (8192) with "packet size too large", killing the whole session. The
 * limit applies to the packet payload; XUDP framing adds up to ~280 bytes
 * of metadata on top, so cap payloads well below 8192. Datagrams above
 * this must be dropped, not framed (xray PacketWriter drops oversized
 * payloads silently too). */
#define XUDP_MAX_PAYLOAD 8000

/* Upper bound for an encoded packet. */
size_t xudp_frame_bound(size_t payload_len, const char *host);

/* Encode a New packet (first datagram for a target). Returns 0 or -1. */
int xudp_encode_new(uint8_t *out, size_t cap, const char *host, uint16_t port,
                    const uint8_t *payload, size_t payload_len, size_t *out_len);

/* Encode a Keep packet (subsequent datagrams for the same target). */
int xudp_encode_keep(uint8_t *out, size_t cap,
                     const uint8_t *payload, size_t payload_len, size_t *out_len);

/* Encode an End control frame (no payload). */
int xudp_encode_end(uint8_t *out, size_t cap, size_t *out_len);

/* Parse the next frame at the front of buf.
 * Returns:
 *   1  - payload frame: *consumed, *payload, *payload_len set
 *   2  - control frame consumed: *consumed set, no payload
 *   0  - need more data
 *  -1  - protocol error
 *  -2  - End status seen (*closed set, *consumed set)
 * *closed is set to 1 when an End frame is returned via -2.
 */
int xudp_next_frame(const uint8_t *buf, size_t len, size_t *consumed,
                    const uint8_t **payload, size_t *payload_len, int *closed);

#endif
