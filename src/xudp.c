#include "xudp.h"
#include "socks5.h"

#include <arpa/inet.h>
#include <string.h>

static void put16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static size_t addr_len(const char *host) {
    struct in_addr in4;
    struct in6_addr in6;
    if (inet_pton(AF_INET, host, &in4) == 1) return 5;
    if (inet_pton(AF_INET6, host, &in6) == 1) return 17;
    size_t dlen = strlen(host);
    return dlen <= 255 ? 2 + dlen : 0;
}

static int write_addr(uint8_t *out, size_t cap, size_t *off, const char *host) {
    struct in_addr in4;
    struct in6_addr in6;
    if (inet_pton(AF_INET, host, &in4) == 1) {
        if (*off + 5 > cap) return -1;
        out[(*off)++] = 0x01;
        memcpy(out + *off, &in4, 4);
        *off += 4;
        return 0;
    }
    if (inet_pton(AF_INET6, host, &in6) == 1) {
        if (*off + 17 > cap) return -1;
        out[(*off)++] = 0x03;
        memcpy(out + *off, &in6, 16);
        *off += 16;
        return 0;
    }
    size_t dlen = strlen(host);
    if (!dlen || dlen > 255 || !socks5_domain_valid((const uint8_t *)host, dlen)) return -1;
    if (*off + 1 + dlen > cap) return -1;
    out[(*off)++] = 0x02;
    out[(*off)++] = (uint8_t)dlen;
    memcpy(out + *off, host, dlen);
    *off += dlen;
    return 0;
}

size_t xudp_frame_bound(size_t payload_len, const char *host) {
    (void)host;
    if (payload_len > 65535) return 0;
    return payload_len + XUDP_MAX_META + 16;
}

int xudp_encode_new(uint8_t *out, size_t cap, const char *host, uint16_t port,
                    const uint8_t *payload, size_t payload_len, size_t *out_len) {
    if (payload_len > XUDP_MAX_PAYLOAD || !host || !port) return -1;
    size_t alen = addr_len(host);
    if (!alen) return -1;
    /* metalen = session(2) + status(1) + option(1) + network(1) + port(2)
     *           + address(alen) + global id(8) */
    size_t metalen = 2 + 1 + 1 + 1 + 2 + alen + 8;
    size_t total = 2 + metalen + 2 + payload_len;
    if (total > cap) return -1;

    size_t off = 0;
    put16(out + off, (uint16_t)metalen); off += 2;
    put16(out + off, 0); off += 2;              /* session id */
    out[off++] = XUDP_STATUS_NEW;
    out[off++] = XUDP_OPT_DATA;
    out[off++] = XUDP_NETWORK_UDP;
    put16(out + off, port); off += 2;
    if (write_addr(out, cap, &off, host) != 0) return -1;
    memset(out + off, 0, 8); off += 8;          /* global id */
    put16(out + off, (uint16_t)payload_len); off += 2;
    if (payload_len) memcpy(out + off, payload, payload_len);
    off += payload_len;
    *out_len = off;
    return 0;
}

int xudp_encode_keep(uint8_t *out, size_t cap,
                     const uint8_t *payload, size_t payload_len, size_t *out_len) {
    if (payload_len > XUDP_MAX_PAYLOAD) return -1;
    /* metalen = session(2) + status(1) + option(1) */
    size_t total = 2 + 4 + 2 + payload_len;
    if (total > cap) return -1;

    size_t off = 0;
    put16(out + off, 4); off += 2;
    put16(out + off, 0); off += 2;
    out[off++] = XUDP_STATUS_KEEP;
    out[off++] = XUDP_OPT_DATA;
    put16(out + off, (uint16_t)payload_len); off += 2;
    if (payload_len) memcpy(out + off, payload, payload_len);
    off += payload_len;
    *out_len = off;
    return 0;
}

int xudp_encode_end(uint8_t *out, size_t cap, size_t *out_len) {
    if (cap < 6) return -1;
    size_t off = 0;
    put16(out + off, 4); off += 2;
    put16(out + off, 0); off += 2;
    out[off++] = XUDP_STATUS_END;
    out[off++] = 0;
    *out_len = off;
    return 0;
}

int xudp_next_frame(const uint8_t *buf, size_t len, size_t *consumed,
                    const uint8_t **payload, size_t *payload_len, int *closed) {
    *consumed = 0;
    *payload = NULL;
    *payload_len = 0;
    *closed = 0;
    if (len < 2) return 0;
    size_t metalen = ((size_t)buf[0] << 8) | buf[1];
    if (metalen < 4 || metalen > XUDP_MAX_META) return -1;
    if (len < 2 + metalen) return 0;

    const uint8_t *meta = buf + 2;
    uint8_t status = meta[2];
    uint8_t option = meta[3];
    size_t off = 2 + metalen;

    if (option & XUDP_OPT_DATA) {
        if (len < off + 2) return 0;
        size_t plen = ((size_t)buf[off] << 8) | buf[off + 1];
        off += 2;
        if (len < off + plen) return 0;
        *consumed = off + plen;
        *payload = buf + off;
        *payload_len = plen;
        if (status == XUDP_STATUS_END) {
            *closed = 1;
            return -2;
        }
        return 1;
    }

    *consumed = off;
    if (status == XUDP_STATUS_END) {
        *closed = 1;
        return -2;
    }
    return 2;
}
