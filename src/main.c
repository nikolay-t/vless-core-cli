#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>
#include <openssl/crypto.h>

#include "core_log.h"
#include "cli_args.h"
#include "connection_trace.h"
#include "deadline.h"
#include "resolver.h"
#include "socks5.h"
#include "socks5_upstream.h"
#include "routing.h"
#include "server_ips.h"
#include "config_inspect.h"
#include "socket_util.h"
#include "tls13_reality.h"
#include "types.h"
#include "uri.h"
#include "vision.h"
#include "vless.h"
#include "vless_encryption.h"
#include "trojan.h"
#include "protocol_stream.h"
#include "relay_memory.h"
#include "xudp.h"

#define VLESS_CORE_VERSION "2.0.2"
#ifndef VLESS_CORE_COMMIT
#define VLESS_CORE_COMMIT "unknown"
#endif
#define MAX_CLIENT_CONNECTIONS 256
#define SERVER_IP_LIST_MAX_LENGTH 511
#ifndef VLESS_OPENSSL_PATCH_STATUS
#define VLESS_OPENSSL_PATCH_STATUS "unpatched"
#endif

static routing_config_t g_routing;
static int g_route_control_port = 0;
static const char *g_route_control_socket = NULL;
static int g_connect_timeout_ms = 30000;
static pthread_mutex_t g_client_count_mutex = PTHREAD_MUTEX_INITIALIZER;
static unsigned int g_active_client_count = 0;

static int acquire_client_slot(void) {
    int acquired = 0;
    pthread_mutex_lock(&g_client_count_mutex);
    if (g_active_client_count < MAX_CLIENT_CONNECTIONS) {
        g_active_client_count++;
        acquired = 1;
    }
    pthread_mutex_unlock(&g_client_count_mutex);
    return acquired;
}

static void release_client_slot(void) {
    pthread_mutex_lock(&g_client_count_mutex);
    if (g_active_client_count > 0) g_active_client_count--;
    pthread_mutex_unlock(&g_client_count_mutex);
}

static void connection_log_failure(const char *,const char *,core_connection_error_t);

static int upstream_write(tls13_conn_t *tls,
                          vless_encryption_conn_t *encryption, core_protocol_stream_t *stream,
                          const uint8_t *buf, size_t len) {
    if (stream) {
        return core_protocol_write(stream,buf,len);
    }
    return encryption != NULL
               ? vless_encryption_write(encryption, buf, len)
               : tls13_write_app(tls, buf, len);
}

static int upstream_read(tls13_conn_t *tls,
                         vless_encryption_conn_t *encryption, core_protocol_stream_t *stream,
                         uint8_t *buf, size_t cap, size_t *out_len) {
    if (stream) return core_protocol_read(stream,buf,cap,out_len);
    return encryption != NULL
               ? vless_encryption_read(encryption, buf, cap, out_len)
               : tls13_read_app(tls, buf, cap, out_len);
}

static void upstream_close(tls13_conn_t *tls,
                           vless_encryption_conn_t *encryption, core_protocol_stream_t *stream) {
    core_protocol_close(stream);
    vless_encryption_close(encryption);
    tls13_reality_close(tls);
}

static int upstream_finish(tls13_conn_t *tls,core_protocol_stream_t *stream,int raw) {
    int result=stream ? core_protocol_finish(stream) : tls13_finish_write(tls,raw);
    if (result && stream) connection_log_failure(core_protocol_error(stream),NULL,core_connection_error(CORE_TRACE_PROTOCOL,CORE_FAILURE_PROTOCOL,errno));
    return result;
}

static ssize_t read_with_timeout(int fd, uint8_t *buf, size_t cap, int timeout_ms) {
    int rc = core_wait_socket(fd, POLLIN, timeout_ms);
    if (rc < 0) {
        return -1;
    }
    if (rc == 0) {
        return 0;
    }
    return core_recv(fd, buf, cap, 0);
}

static ssize_t recv_coalesced(int fd, uint8_t *buf, size_t cap, int wait_us) {
    ssize_t first = core_recv(fd, buf, cap, 0);
    if (first <= 0 || wait_us <= 0) {
        return first;
    }

    size_t total = (size_t)first;
    while (total < cap) {
        int rc = core_wait_socket(fd, POLLIN, (wait_us + 999) / 1000);
        if (rc <= 0) {
            break;
        }

        ssize_t n = core_recv(fd, buf + total, cap - total, 0);
        if (n <= 0) {
            break;
        }
        total += (size_t)n;
    }
    return (ssize_t)total;
}

static int tls_records_needed(const uint8_t *buf, size_t len, size_t *needed) {
    size_t pos = 0;

    if (needed != NULL) {
        *needed = len;
    }
    if (buf == NULL || len == 0) {
        return 0;
    }

    if (len < 5) {
        if (buf[0] == 0x14 || buf[0] == 0x16 || buf[0] == 0x17) {
            if (needed != NULL) {
                *needed = 5;
            }
            return 1;
        }
        return 0;
    }

    while (pos < len) {
        if (len - pos < 5) {
            if (needed != NULL) {
                *needed = pos + 5;
            }
            return 1;
        }

        uint8_t rtype = buf[pos];
        uint8_t vmajor = buf[pos + 1];
        uint16_t rlen = ((uint16_t)buf[pos + 3] << 8) | (uint16_t)buf[pos + 4];
        if ((rtype != 0x14 && rtype != 0x16 && rtype != 0x17) || vmajor != 0x03 || rlen > 18432) {
            return 0;
        }

        size_t end = pos + 5 + (size_t)rlen;
        if (end > len) {
            if (needed != NULL) {
                *needed = end;
            }
            return 1;
        }
        pos = end;
    }

    if (needed != NULL) {
        *needed = len;
    }
    return 1;
}

static ssize_t read_initial_payload_impl(int fd, uint8_t *buf, size_t cap) {
    ssize_t n = read_with_timeout(fd, buf, cap, 500);
    if (n <= 0) {
        return n;
    }

    size_t len = (size_t)n;
    int tls_waits_left = 6;

    while (len < cap) {
        size_t needed = len;
        int tls_like = tls_records_needed(buf, len, &needed);
        int timeout_ms = 25;

        if (tls_like && needed > len) {
            if (needed > cap || tls_waits_left <= 0) {
                break;
            }
            timeout_ms = 200;
            tls_waits_left--;
        }

        ssize_t more = read_with_timeout(fd, buf + len, cap - len, timeout_ms);
        if (more < 0) {
            return -1;
        }
        if (more == 0) {
            break;
        }
        len += (size_t)more;
    }

    return (ssize_t)len;
}

static ssize_t read_initial_payload(int fd, uint8_t *buf, size_t cap) {
    core_deadline_pause();
    ssize_t result = read_initial_payload_impl(fd, buf, cap);
    core_deadline_resume();
    return result;
}

static ssize_t read_sniff_payload(int fd, uint8_t *buf, size_t cap) {
    ssize_t n = read_with_timeout(fd, buf, cap, 200);
    if (n <= 0) {
        return n;
    }

    size_t len = (size_t)n;
    for (int attempt = 0; attempt < 3 && len < cap; attempt++) {
        size_t needed = len;
        int tls_like = tls_records_needed(buf, len, &needed);
        int timeout_ms = (tls_like && needed > len) ? 50 : 10;
        ssize_t more = read_with_timeout(fd, buf + len, cap - len, timeout_ms);
        if (more < 0) {
            return -1;
        }
        if (more == 0) {
            break;
        }
        len += (size_t)more;
    }
    return (ssize_t)len;
}

static int is_ip_literal(const char *host) {
    struct in_addr in4;
    struct in6_addr in6;
    return host != NULL && (inet_pton(AF_INET, host, &in4) == 1 || inet_pton(AF_INET6, host, &in6) == 1);
}

static int valid_sni_host(const uint8_t *name, size_t len) {
    if (name == NULL || len == 0 || len > 255) {
        return 0;
    }
    for (size_t i = 0; i < len; i++) {
        uint8_t ch = name[i];
        if (ch <= 0x20 || ch >= 0x7f || ch == '\t' || ch == '/') {
            return 0;
        }
    }
    return 1;
}

static int parse_tls_sni(const uint8_t *buf, size_t len, char *out, size_t out_cap) {
    if (buf == NULL || len < 9 || out == NULL || out_cap == 0) {
        return -1;
    }
    out[0] = '\0';

    size_t pos = 0;
    while (pos + 9 <= len) {
        if (buf[pos] != 0x16 || buf[pos + 1] != 0x03) {
            return -1;
        }

        size_t rec_len = ((size_t)buf[pos + 3] << 8) | (size_t)buf[pos + 4];
        size_t rec_start = pos + 5;
        size_t rec_end = rec_start + rec_len;
        if (rec_len == 0 || rec_len > 18432 || rec_end > len) {
            return -1;
        }

        if (buf[rec_start] != 0x01) {
            pos = rec_end;
            continue;
        }

        size_t hs_len = ((size_t)buf[rec_start + 1] << 16) |
                        ((size_t)buf[rec_start + 2] << 8) |
                        (size_t)buf[rec_start + 3];
        size_t hs_start = rec_start + 4;
        size_t hs_end = hs_start + hs_len;
        if (hs_len < 42 || hs_end > rec_end) {
            return -1;
        }

        size_t p = hs_start;
        p += 2;  /* legacy_version */
        p += 32; /* random */

        if (p + 1 > hs_end) return -1;
        size_t session_len = buf[p++];
        if (p + session_len + 2 > hs_end) return -1;
        p += session_len;

        size_t cipher_len = ((size_t)buf[p] << 8) | (size_t)buf[p + 1];
        p += 2;
        if (p + cipher_len + 1 > hs_end) return -1;
        p += cipher_len;

        size_t compression_len = buf[p++];
        if (p + compression_len > hs_end) return -1;
        p += compression_len;

        if (p == hs_end) return -1;
        if (p + 2 > hs_end) return -1;
        size_t extensions_len = ((size_t)buf[p] << 8) | (size_t)buf[p + 1];
        p += 2;
        if (p + extensions_len > hs_end) return -1;

        size_t ext_end = p + extensions_len;
        while (p + 4 <= ext_end) {
            uint16_t ext_type = ((uint16_t)buf[p] << 8) | (uint16_t)buf[p + 1];
            size_t ext_len = ((size_t)buf[p + 2] << 8) | (size_t)buf[p + 3];
            p += 4;
            if (p + ext_len > ext_end) return -1;

            if (ext_type == 0x0000) {
                size_t sni_pos = p;
                if (sni_pos + 2 > p + ext_len) return -1;
                size_t list_len = ((size_t)buf[sni_pos] << 8) | (size_t)buf[sni_pos + 1];
                sni_pos += 2;
                if (sni_pos + list_len > p + ext_len) return -1;
                size_t list_end = sni_pos + list_len;

                while (sni_pos + 3 <= list_end) {
                    uint8_t name_type = buf[sni_pos++];
                    size_t name_len = ((size_t)buf[sni_pos] << 8) | (size_t)buf[sni_pos + 1];
                    sni_pos += 2;
                    if (sni_pos + name_len > list_end) return -1;
                    if (name_type == 0x00 && valid_sni_host(buf + sni_pos, name_len) && name_len < out_cap) {
                        memcpy(out, buf + sni_pos, name_len);
                        out[name_len] = '\0';
                        return 0;
                    }
                    sni_pos += name_len;
                }
                return -1;
            }

            p += ext_len;
        }

        return -1;
    }

    return -1;
}

static int ascii_equal_ci(const uint8_t *value, size_t len, const char *expected) {
    size_t expected_len = strlen(expected);
    if (len != expected_len) {
        return 0;
    }
    for (size_t i = 0; i < len; i++) {
        if (tolower((unsigned char)value[i]) != tolower((unsigned char)expected[i])) {
            return 0;
        }
    }
    return 1;
}

static int valid_http_host(const uint8_t *host, size_t len) {
    if (host == NULL || len == 0 || len > 253 || host[0] == '.' || host[len - 1] == '.') {
        return 0;
    }
    for (size_t i = 0; i < len; i++) {
        uint8_t ch = host[i];
        if (!(isalnum((unsigned char)ch) || ch == '-' || ch == '_' || ch == '.')) {
            return 0;
        }
        if (ch == '.' && i > 0 && host[i - 1] == '.') {
            return 0;
        }
    }
    return 1;
}

static int parse_http_host(const uint8_t *buf, size_t len, char *out, size_t out_cap) {
    if (buf == NULL || len < 8 || out == NULL || out_cap == 0) {
        return -1;
    }
    out[0] = '\0';

    size_t pos = 0;
    while (pos < len && buf[pos] != '\n') {
        pos++;
    }
    if (pos == len || memchr(buf, ' ', pos) == NULL) {
        return -1;
    }
    pos++;

    while (pos < len) {
        size_t line_start = pos;
        while (pos < len && buf[pos] != '\n') {
            pos++;
        }
        size_t line_end = pos;
        if (line_end > line_start && buf[line_end - 1] == '\r') {
            line_end--;
        }
        if (line_end == line_start) {
            return -1;
        }

        size_t colon = line_start;
        while (colon < line_end && buf[colon] != ':') {
            colon++;
        }
        if (colon < line_end && ascii_equal_ci(buf + line_start, colon - line_start, "host")) {
            size_t value_start = colon + 1;
            while (value_start < line_end &&
                   (buf[value_start] == ' ' || buf[value_start] == '\t')) {
                value_start++;
            }
            while (line_end > value_start &&
                   (buf[line_end - 1] == ' ' || buf[line_end - 1] == '\t')) {
                line_end--;
            }
            if (value_start == line_end || buf[value_start] == '[') {
                return -1;
            }

            size_t host_end = line_end;
            for (size_t i = value_start; i < line_end; i++) {
                if (buf[i] != ':') continue;
                if (i + 1 == line_end) return -1;
                for (size_t j = i + 1; j < line_end; j++) {
                    if (!isdigit((unsigned char)buf[j])) return -1;
                }
                host_end = i;
                break;
            }
            if (host_end > value_start && buf[host_end - 1] == '.') {
                host_end--;
            }
            size_t host_len = host_end - value_start;
            if (host_len >= out_cap || !valid_http_host(buf + value_start, host_len)) {
                return -1;
            }
            memcpy(out, buf + value_start, host_len);
            out[host_len] = '\0';
            return 0;
        }
        if (pos < len) {
            pos++;
        }
    }
    return -1;
}

static int sniff_domain(const uint8_t *buf, size_t len, char *out, size_t out_cap) {
    if (parse_tls_sni(buf, len, out, out_cap) == 0) {
        return 0;
    }
    return parse_http_host(buf, len, out, out_cap);
}

static int write_all(int fd, const uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = core_send(fd, buf + off, len - off, 0);
        if (n <= 0) {
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static void relay_tcp_pair(int fd_a, int fd_b) {
    uint8_t buffers[2][8192];
    size_t lengths[2] = {0, 0}, offsets[2] = {0, 0};
    int descriptors[2] = {fd_a, fd_b};
    int reading[2] = {1, 1}, shutdown_sent[2] = {0, 0};
    int received_reply = 0;

    while (1) {
        struct pollfd fds[2];
        for (int i = 0; i < 2; i++) {
            int other = 1 - i;
            if (!reading[i] && offsets[i] == lengths[i] && !shutdown_sent[i]) {
                int result;
                do { result = shutdown(descriptors[other], SHUT_WR); } while (result != 0 && errno == EINTR);
                if (result != 0 && errno != ENOTCONN) return;
                shutdown_sent[i] = 1;
            }
            short events = reading[i] && lengths[i] == 0 ? POLLIN : 0;
            if (offsets[other] < lengths[other]) events |= POLLOUT;
            fds[i] = (struct pollfd){.fd=events ? descriptors[i] : -1,.events=events};
        }
        if (!reading[0] && !reading[1] && lengths[0] == 0 && lengths[1] == 0) return;
        if (core_poll(fds, 2, -1) <= 0) return;
        for (int i = 0; i < 2; i++) {
            int other = 1 - i;
            if (reading[i] && lengths[i] == 0 && (fds[i].revents & (POLLIN | POLLHUP | POLLERR))) {
                ssize_t n = core_recv(descriptors[i], buffers[i], sizeof(buffers[i]), MSG_DONTWAIT);
                if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) return;
                if (n == 0) reading[i] = 0;
                if (n > 0) {
                    lengths[i] = (size_t)n; offsets[i] = 0;
                    if (i == 1 && !received_reply) { received_reply = 1; core_trace_complete(1); }
                }
            }
            if (offsets[other] < lengths[other] && (fds[i].revents & (POLLOUT | POLLHUP | POLLERR))) {
                ssize_t n = core_send(descriptors[i], buffers[other] + offsets[other], lengths[other] - offsets[other], MSG_DONTWAIT);
                if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK)) return;
                if (n > 0) {
                    offsets[other] += (size_t)n;
                    if (offsets[other] == lengths[other]) lengths[other] = offsets[other] = 0;
                }
            }
        }
    }
}

static void connection_log_failure(const char *message, const char *detail, core_connection_error_t failure) {
    core_trace_error_set(failure);
    vc_log_error("connection","%s%s%s id=%llu stage=%s category=%s system=%d",message,detail ? ": " : "",detail ? detail : "",
        (unsigned long long)core_trace_id(),core_trace_stage_name(failure.stage),core_failure_name(failure.kind),failure.system_error);
}

static core_connection_error_t connection_failure(int cause) {
    core_connection_error_t failure;
    if (!core_trace_error_get(&failure)) {
        core_connection_trace_t trace;
        core_trace_stage_t stage=core_trace_snapshot(&trace) && trace.stage != CORE_TRACE_NONE ? trace.stage : CORE_TRACE_TRANSPORT;
        failure=core_connection_error(stage,CORE_FAILURE_SYSTEM,cause ? cause : EIO);
    }
    return failure;
}

static void response_failure(const vless_response_t *response, int transport_error, int cause) {
    if (core_deadline_active() && !core_deadline_remaining()) {
        connection_log_failure("VLESS response deadline expired",NULL,core_connection_error(CORE_TRACE_PROTOCOL,CORE_FAILURE_DEADLINE,ETIMEDOUT));
    } else if (transport_error) {
        core_connection_error_t failure;
        if (!core_trace_error_get(&failure)) failure=core_connection_error(CORE_TRACE_TRANSPORT,CORE_FAILURE_SYSTEM,cause ? cause : EIO);
        connection_log_failure("VLESS response read failed","transport failure before the complete header",failure);
    } else {
        connection_log_failure("VLESS response read failed",!response->header_bytes ? "no response received" :
            response->header_bytes < 2 ? "truncated header" : "truncated addons",core_connection_error(CORE_TRACE_PROTOCOL,CORE_FAILURE_EOF,0));
    }
}

static int relay_prepare_memory(core_relay_memory_t *memory,tls13_conn_t *tls,int client,int temporary) {
    for (;;) {
        int result=core_relay_memory_init(memory,tls13_write_batch_size(tls));
        if (result == 1) result=core_relay_memory_credit(memory,temporary ? 32768 : 0);
        if (result == 1) { core_relay_memory_unwatch(memory,3); return 0; }
        if (result < 0 || core_relay_memory_watch(memory,3)) return -1;
        result=core_relay_memory_init(memory,tls13_write_batch_size(tls));
        if (result == 1) result=core_relay_memory_credit(memory,temporary ? 32768 : 0);
        if (result == 1) { core_relay_memory_unwatch(memory,3); return 0; }
        if (result < 0) return -1;
        struct pollfd fds[]={{.fd=core_relay_memory_fd(memory),.events=POLLIN},{.fd=client}};
        int ready=core_poll(fds,2,core_deadline_remaining());
        if (ready <= 0) { if (!ready) errno=ETIMEDOUT; return -1; }
        if (fds[1].revents&(POLLHUP|POLLERR|POLLNVAL)) { errno=ECONNRESET; return -1; }
        if (fds[0].revents&POLLIN) core_relay_memory_ack(memory);
    }
}

static int relay_input_room(core_relay_memory_t *memory,size_t requested,int transform,size_t *capacity) {
    for (size_t size=requested;size;size/=2) {
        int result=core_relay_buffer_reserve(&memory->input,size);
        if (result < 0) return -1;
        if (result == 1) {
            size_t credit=transform ? vision_wrap_buffer_bound(size) : 0;
            if (transform) {
                if (credit > SIZE_MAX-memory->temporary.allocated) { errno=EOVERFLOW; return -1; }
                credit+=memory->temporary.allocated;
            }
            result=core_relay_memory_credit(memory,credit);
            if (result == 1) { *capacity=size; return 1; }
            if (result < 0) return -1;
        }
        if (core_relay_buffer_trim(&memory->input) != 1) return -1;
    }
    return 0;
}

static int relay_output_room(core_relay_memory_t *memory,const vision_unpad_t *vision,size_t requested,size_t *capacity) {
    size_t extra=vision ? vision->stash_len : 0;
    if (extra >= memory->output.limit-memory->output.length) return 0;
    size_t available=memory->output.limit-memory->output.length-extra;
    if (requested > available) requested=available;
    for (size_t size=requested;size;size/=2) {
        int result=core_relay_buffer_reserve(&memory->output,memory->output.length+size+extra);
        if (result < 0) return -1;
        if (result == 1) {
            result=core_relay_memory_credit(memory,vision ? vision_unpad_buffer_bound(vision,size) : 0);
            if (result == 1) { *capacity=size; return 1; }
            if (result < 0) return -1;
        }
        if (core_relay_buffer_trim(&memory->output) != 1) return -1;
    }
    return 0;
}

static void protocol_failure(const vless_config_t *config, const vless_response_t *response, int transport_error, int cause) {
    if (config->protocol == CORE_PROTOCOL_SHADOWSOCKS) {
        const char *message=core_deadline_active() && !core_deadline_remaining() ? "Shadowsocks connection deadline expired" : "Shadowsocks exchange failed";
        connection_log_failure(message,transport_error ? "transport failure" : "incomplete response",core_connection_error(CORE_TRACE_PROTOCOL,cause == ETIMEDOUT ? CORE_FAILURE_DEADLINE : transport_error ? CORE_FAILURE_SYSTEM : CORE_FAILURE_EOF,cause)); return;
    }
    if (config->protocol == CORE_PROTOCOL_VMESS) {
        const char *message=core_deadline_active() && !core_deadline_remaining() ? "VMess response deadline expired" : "VMess response exchange failed";
        connection_log_failure(message,transport_error ? "transport failure" : "incomplete response",core_connection_error(CORE_TRACE_PROTOCOL,cause == ETIMEDOUT ? CORE_FAILURE_DEADLINE : transport_error ? CORE_FAILURE_SYSTEM : CORE_FAILURE_EOF,cause)); return;
    }
    if (config->protocol != CORE_PROTOCOL_TROJAN) { response_failure(response,transport_error,cause); return; }
    if (core_deadline_active() && !core_deadline_remaining()) {
        connection_log_failure("Trojan request deadline expired",NULL,core_connection_error(CORE_TRACE_PROTOCOL,CORE_FAILURE_DEADLINE,ETIMEDOUT));
    } else if (transport_error) {
        connection_log_failure("Trojan request send failed","transport failure",connection_failure(cause));
    } else {
        connection_log_failure("Trojan request send failed","transport closed before request completed",core_connection_error(CORE_TRACE_PROTOCOL,CORE_FAILURE_EOF,0));
    }
}

#define UDP_ASSOCIATE_IDLE_MS 300000
#define UDP_FLOW_IDLE_MS 300000
#define UDP_MAX_FLOWS 8
#define UDP_FRAME_MAX 65537U
#define UDP_STREAM_MAX (UDP_FRAME_MAX + 2048U)
#define UDP_RECV_BUF_SIZE 66000U

/* One upstream connection per UDP target. All per-connection state
 * (TLS, VLESS response, RX accumulator, Vision contexts) lives here;
 * the association only owns client-facing state and shared buffers. */
typedef struct {
    int state; /* 0 = free slot, 1 = connected */
    int direct; /* ROUTE_ACTION_DIRECT: local UDP socket, no upstream */
    int direct_fd;
    char target_host[256];
    uint16_t target_port;
    uint64_t last_activity;
    uint64_t response_deadline;
    int response_pending;
    vless_response_t response;
    tls13_conn_t *tls;
    vless_encryption_conn_t *encryption;
    uint8_t *rx;
    size_t rx_len;
    int allow_raw_vision;
    int upstream_direct;
    int upstream_enc_direct;
    int downstream_direct;
    int downstream_enc_direct;
    vision_wrap_t vwrap;
    vision_unpad_t vunpad;
} udp_flow_t;

typedef struct {
    int udp_fd;
    int cfd;
    int have_client;
    struct sockaddr_in client_addr;
    socklen_t client_addr_len;
    udp_flow_t flows[UDP_MAX_FLOWS];
    uint8_t *udp_buf;
    uint8_t *tx_frame;
    uint8_t *down_buf;
    int use_mux;
} udp_assoc_t;

static int udp_parse_request(const uint8_t *buf, size_t len, char *host, size_t host_cap,
                             uint16_t *port, size_t *data_off) {
    if (len < 6 || buf[0] != 0x00 || buf[1] != 0x00 || buf[2] != 0x00) return -1;
    uint8_t atyp = buf[3];
    size_t off = 4;
    if (atyp == 0x01) {
        if (len < off + 4 + 2) return -1;
        if (inet_ntop(AF_INET, buf + off, host, (socklen_t)host_cap) == NULL) return -1;
        off += 4;
    } else if (atyp == 0x03) {
        if (len < off + 1) return -1;
        uint8_t dlen = buf[off++];
        if (dlen == 0 || (size_t)dlen + 1 > host_cap || len < off + dlen + 2) return -1;
        memcpy(host, buf + off, dlen);
        host[dlen] = '\0';
        if (!socks5_domain_valid(buf + off, dlen)) return -1;
        off += dlen;
    } else if (atyp == 0x04) {
        if (len < off + 16 + 2) return -1;
        if (inet_ntop(AF_INET6, buf + off, host, (socklen_t)host_cap) == NULL) return -1;
        off += 16;
    } else {
        return -1;
    }
    *port = (uint16_t)((buf[off] << 8) | buf[off + 1]);
    if (*port == 0) return -1;
    *data_off = off + 2;
    return *data_off <= len ? 0 : -1;
}

static void udp_flow_close(udp_flow_t *f, int use_mux) {
    if (f->direct) {
        close(f->direct_fd);
    }
    if (f->tls) {
        upstream_close(f->tls, f->encryption, NULL);
    }
    f->tls = NULL;
    f->encryption = NULL;
    free(f->rx);
    f->rx = NULL;
    f->rx_len = 0;
    if (use_mux) {
        vision_unpad_free(&f->vunpad);
    }
    memset(f, 0, sizeof(*f));
}

static udp_flow_t *udp_flow_find(udp_assoc_t *a, const char *host, uint16_t port) {
    for (int i = 0; i < UDP_MAX_FLOWS; i++) {
        udp_flow_t *f = &a->flows[i];
        if (f->state == 1 && f->target_port == port &&
            strcmp(f->target_host, host) == 0) {
            return f;
        }
    }
    return NULL;
}

static udp_flow_t *udp_flow_alloc(udp_assoc_t *a) {
    for (int i = 0; i < UDP_MAX_FLOWS; i++) {
        if (a->flows[i].state == 0) return &a->flows[i];
    }
    return NULL;
}

static int udp_flow_rx_append(udp_flow_t *f, const uint8_t *data, size_t len) {
    if (f->rx_len + len > UDP_STREAM_MAX) return -1;
    memcpy(f->rx + f->rx_len, data, len);
    f->rx_len += len;
    return 0;
}

static size_t udp_socks5_header(uint8_t *out, const char *host, uint16_t port) {
    struct in_addr in4;
    struct in6_addr in6;
    out[0] = 0x00;
    out[1] = 0x00;
    out[2] = 0x00;
    size_t off = 3;
    if (inet_pton(AF_INET, host, &in4) == 1) {
        out[off++] = 0x01;
        memcpy(out + off, &in4, 4);
        off += 4;
    } else if (inet_pton(AF_INET6, host, &in6) == 1) {
        out[off++] = 0x04;
        memcpy(out + off, &in6, 16);
        off += 16;
    } else {
        size_t dlen = strlen(host);
        out[off++] = 0x03;
        out[off++] = (uint8_t)dlen;
        memcpy(out + off, host, dlen);
        off += dlen;
    }
    out[off++] = (uint8_t)(port >> 8);
    out[off++] = (uint8_t)port;
    return off;
}

static int udp_assoc_rx_drain_plain(udp_assoc_t *a, udp_flow_t *f) {
    while (f->rx_len >= 2) {
        size_t plen = ((size_t)f->rx[0] << 8) | f->rx[1];
        if (plen == 0) {
            memmove(f->rx, f->rx + 2, f->rx_len - 2);
            f->rx_len -= 2;
            continue;
        }
        if (plen > 65535 || f->rx_len < 2 + plen) return 0;
        size_t hlen = udp_socks5_header(a->down_buf, f->target_host, f->target_port);
        if (plen > UDP_FRAME_MAX - hlen) return -1;
        memcpy(a->down_buf + hlen, f->rx + 2, plen);
        if (sendto(a->udp_fd, a->down_buf, hlen + plen, 0,
                   (struct sockaddr *)&a->client_addr, a->client_addr_len) < 0) {
            return -1;
        }
        memmove(f->rx, f->rx + 2 + plen, f->rx_len - 2 - plen);
        f->rx_len -= 2 + plen;
    }
    return 0;
}

/* Returns 0 ok, -1 error, -2 remote End (clean flow shutdown). */
static int udp_assoc_rx_drain_mux(udp_assoc_t *a, udp_flow_t *f) {
    for (;;) {
        size_t consumed = 0, plen = 0;
        const uint8_t *pay = NULL;
        int closed = 0;
        int r = xudp_next_frame(f->rx, f->rx_len, &consumed, &pay, &plen, &closed);
        if (r == 0) return 0;
        if (r < 0) {
            if (r == -2) return -2;
            return -1;
        }
        if (consumed == 0 || consumed > f->rx_len) return -1;
        memmove(f->rx, f->rx + consumed, f->rx_len - consumed);
        f->rx_len -= consumed;
        if (r == 2) continue;
        size_t hlen = udp_socks5_header(a->down_buf, f->target_host, f->target_port);
        if (plen > UDP_FRAME_MAX - hlen) return -1;
        memcpy(a->down_buf + hlen, pay, plen);
        if (sendto(a->udp_fd, a->down_buf, hlen + plen, 0,
                   (struct sockaddr *)&a->client_addr, a->client_addr_len) < 0) {
            return -1;
        }
    }
}

static int udp_assoc_rx_drain(udp_assoc_t *a, udp_flow_t *f) {
    return a->use_mux ? udp_assoc_rx_drain_mux(a, f) : udp_assoc_rx_drain_plain(a, f);
}

/* Write one already-framed datagram (VLESS UDP [u16 len] or XUDP frame)
 * upstream, applying Vision wrapping / raw-direct transitions as needed.
 * Returns 0 on success. */
static int udp_upstream_send(udp_assoc_t *a, udp_flow_t *f,
                             const uint8_t *frame, size_t frame_len) {
    core_relay_buffer_t wrapped = {0};
    const uint8_t *data = frame;
    size_t dlen = frame_len;
    if (a->use_mux && f->vwrap.padding_active && !f->upstream_direct) {
        if (vision_wrap_payload_buffer(&f->vwrap, frame, frame_len, &wrapped) != 0) {
            core_relay_buffer_clear(&wrapped);
            return -1;
        }
        data = wrapped.data;
        dlen = wrapped.length;
    }
    int rc;
    if (f->upstream_enc_direct) {
        rc = vless_encryption_write_raw(f->encryption, data, dlen);
    } else if (f->upstream_direct) {
        rc = tls13_write_raw(f->tls, data, dlen);
    } else {
        if (!tls13_reserve_write(f->tls, dlen ? dlen : 1)) {
            core_relay_buffer_clear(&wrapped);
            return -1;
        }
        rc = upstream_write(f->tls, f->encryption, NULL, data, dlen);
        tls13_release_write(f->tls);
    }
    core_relay_buffer_clear(&wrapped);
    if (rc != 0) return -1;
    if (a->use_mux && f->vwrap.direct_sent &&
        !f->upstream_direct && !f->upstream_enc_direct) {
        if (f->encryption) f->upstream_enc_direct = 1;
        else if (f->allow_raw_vision) f->upstream_direct = 1;
    }
    return tls13_flush(f->tls) ? -1 : 0;
}

/* Feed bytes read from upstream through the Vision unpad stage (mux mode)
 * and append resulting plaintext (XUDP frames) to the flow RX accumulator. */
static int udp_vision_feed(udp_assoc_t *a, udp_flow_t *f,
                           const uint8_t *data, size_t len) {
    (void)a;
    if (f->downstream_direct || f->downstream_enc_direct) {
        return udp_flow_rx_append(f, data, len);
    }
    if (f->allow_raw_vision && tls13_reality_is_raw_direct(f->tls)) {
        vision_observe_tls(&f->vwrap, 1, data, len);
        int rc = udp_flow_rx_append(f, data, len);
        f->downstream_direct = 1;
        return rc;
    }
    if (vision_unpad_is_raw(&f->vunpad)) {
        vision_observe_tls(&f->vwrap, 1, data, len);
        return udp_flow_rx_append(f, data, len);
    }
    core_relay_buffer_t plain = {0};
    int switch_to_direct = 0;
    if (vision_unpad_feed_buffer(&f->vunpad, data, len, &plain, &switch_to_direct) != 0) {
        core_relay_buffer_clear(&plain);
        return -1;
    }
    vision_observe_tls(&f->vwrap, 1, plain.data, plain.length);
    int rc = plain.length ? udp_flow_rx_append(f, plain.data, plain.length) : 0;
    core_relay_buffer_clear(&plain);
    if (rc == 0 && switch_to_direct) {
        if (f->encryption) f->downstream_enc_direct = 1;
        else if (f->allow_raw_vision) {
            f->downstream_direct = 1;
            tls13_mark_raw_direct(f->tls);
        }
    }
    return rc;
}

static int udp_upstream_connect(udp_assoc_t *a, udp_flow_t *f, const vless_config_t *cfg,
                                const char *req_host, uint16_t req_port, uint8_t cmd,
                                const uint8_t *first_frame, size_t first_frame_len) {
    char err[256] = {0};
    f->rx = malloc(UDP_STREAM_MAX);
    if (!f->rx) {
        connection_log_failure("UDP upstream alloc failed", NULL, connection_failure(ENOMEM));
        return -1;
    }
    if (a->use_mux) {
        vision_wrap_init(&f->vwrap, cfg->uuid);
        vision_unpad_init(&f->vunpad, cfg->uuid);
    }
    core_deadline_begin(g_connect_timeout_ms);
    if (tls13_reality_connect(cfg, &f->tls, err, sizeof(err)) != 0) {
        connection_log_failure("UDP upstream connect failed", err, connection_failure(errno));
        free(f->rx);
        f->rx = NULL;
        core_deadline_end();
        return -1;
    }
    core_trace_stage(CORE_TRACE_PROTOCOL);
    if (cfg->encryption_enabled &&
        vless_encryption_connect(cfg, f->tls, &f->encryption, err, sizeof(err)) != 0) {
        connection_log_failure("VLESS encryption handshake failed", err,
                                core_connection_error(CORE_TRACE_PROTOCOL, CORE_FAILURE_PROTOCOL, errno ? errno : EPROTO));
        udp_flow_close(f, a->use_mux);
        core_deadline_end();
        return -1;
    }
    if (vless_send_request_cmd(f->tls, f->encryption, cfg, req_host,
                               req_port, cmd) != 0) {
        connection_log_failure("VLESS UDP request send failed", NULL, connection_failure(errno));
        udp_flow_close(f, a->use_mux);
        core_deadline_end();
        return -1;
    }
    if (first_frame_len) {
        core_relay_buffer_t wrapped = {0};
        const uint8_t *data = first_frame;
        size_t dlen = first_frame_len;
        if (a->use_mux && f->vwrap.padding_active) {
            if (vision_wrap_payload_buffer(&f->vwrap, first_frame, first_frame_len, &wrapped) != 0) {
                core_relay_buffer_clear(&wrapped);
                connection_log_failure("VLESS UDP first packet wrap failed", NULL, connection_failure(errno));
                udp_flow_close(f, a->use_mux);
                core_deadline_end();
                return -1;
            }
            data = wrapped.data;
            dlen = wrapped.length;
        }
        int wrc = upstream_write(f->tls, f->encryption, NULL, data, dlen);
        core_relay_buffer_clear(&wrapped);
        if (wrc != 0) {
            connection_log_failure("VLESS UDP first packet send failed", NULL, connection_failure(errno));
            udp_flow_close(f, a->use_mux);
            core_deadline_end();
            return -1;
        }
    }
    if (tls13_flush(f->tls)) {
        connection_log_failure("VLESS UDP request flush failed", NULL, connection_failure(errno));
        udp_flow_close(f, a->use_mux);
        core_deadline_end();
        return -1;
    }
    vc_log_info("udp", "VLESS UDP request sent cmd=%u target=%s:%u flow_target=%s:%u",
                (unsigned)cmd, req_host, (unsigned)req_port, f->target_host, (unsigned)f->target_port);
    if (tls13_start_relay(f->tls)) {
        connection_log_failure("VLESS UDP relay start failed", NULL, connection_failure(errno));
        udp_flow_close(f, a->use_mux);
        core_deadline_end();
        return -1;
    }
    f->state = 1;
    f->response_pending = 1;
    f->response_deadline = core_now_ms() + (uint64_t)g_connect_timeout_ms;
    f->last_activity = core_now_ms();
    memset(&f->response, 0, sizeof(f->response));
    f->allow_raw_vision = a->use_mux && cfg->transport_mode == TRANSPORT_VISION && f->encryption == NULL;
    core_deadline_end();
    return 0;
}

/* ROUTE_ACTION_DIRECT: relay datagrams through a local UDP socket.
 * The socket is connect()ed so recv() only yields packets from the
 * target — no per-packet source filtering needed. */
static int udp_direct_open(udp_flow_t *f, const char *host, uint16_t port) {
    char service[8];
    snprintf(service, sizeof(service), "%u", (unsigned)port);
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_protocol = IPPROTO_UDP;
    core_deadline_begin(g_connect_timeout_ms);
    core_resolver_query_t *query = core_resolver_start(host, service, &hints);
    if (!query) { core_deadline_end(); return -1; }
    struct addrinfo *res = NULL;
    int error = core_resolver_wait(query, &res);
    core_resolver_release(query);
    core_deadline_end();
    if (error != 0 || !res) return -1;
    int fd = -1;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) return -1;
    f->direct = 1;
    f->direct_fd = fd;
    f->state = 1;
    f->last_activity = core_now_ms();
    vc_log_info("udp", "UDP direct flow opened for %s:%u", f->target_host, (unsigned)f->target_port);
    return 0;
}

static void udp_associate_run(client_ctx_t *ctx, int cfd) {
    vless_config_t *cfg = &ctx->cfg;
    udp_assoc_t a;
    memset(&a, 0, sizeof(a));
    a.cfd = cfd;

    if (cfg->protocol != CORE_PROTOCOL_VLESS) {
        socks5_send_failure(cfd, 0x07);
        close(cfd);
        return;
    }
    a.use_mux = (strcmp(cfg->flow, "xtls-rprx-vision") == 0);

    a.udp_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (a.udp_fd < 0) {
        socks5_send_failure(cfd, 0x01);
        close(cfd);
        return;
    }
    struct sockaddr_in local;
    memset(&local, 0, sizeof(local));
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    local.sin_port = 0;
    if (bind(a.udp_fd, (struct sockaddr *)&local, sizeof(local)) != 0) {
        close(a.udp_fd);
        socks5_send_failure(cfd, 0x01);
        close(cfd);
        return;
    }
    socklen_t local_len = sizeof(local);
    if (getsockname(a.udp_fd, (struct sockaddr *)&local, &local_len) != 0) {
        close(a.udp_fd);
        socks5_send_failure(cfd, 0x01);
        close(cfd);
        return;
    }
    if (socks5_send_udp_bind(cfd, ntohl(local.sin_addr.s_addr), ntohs(local.sin_port)) != 0) {
        close(a.udp_fd);
        close(cfd);
        return;
    }

    a.udp_buf = malloc(UDP_RECV_BUF_SIZE);
    a.tx_frame = malloc(UDP_STREAM_MAX);
    a.down_buf = malloc(UDP_FRAME_MAX + 300);
    if (!a.udp_buf || !a.tx_frame || !a.down_buf) {
        free(a.udp_buf); free(a.tx_frame); free(a.down_buf);
        close(a.udp_fd);
        close(cfd);
        return;
    }

    uint64_t last_activity = core_now_ms();
    uint8_t rbuf[16384];
    int done = 0;
    while (!done) {
        struct pollfd fds[2 + UDP_MAX_FLOWS];
        int flow_slot[UDP_MAX_FLOWS];
        int nfds = 0;
        fds[nfds++] = (struct pollfd){ .fd = a.udp_fd, .events = POLLIN };
        fds[nfds++] = (struct pollfd){ .fd = cfd,
            .events = (short)(POLLIN | POLLHUP | POLLERR) };
        for (int i = 0; i < UDP_MAX_FLOWS; i++) {
            flow_slot[i] = -1;
            udp_flow_t *f = &a.flows[i];
            if (f->state != 1 || (!f->tls && !f->direct)) continue;
            int tfd = f->direct ? f->direct_fd : tls13_get_fd(f->tls);
            int write_wanted = !f->direct && tfd >= 0 && tls13_needs_write(f->tls);
            flow_slot[i] = nfds;
            fds[nfds++] = (struct pollfd){ .fd = tfd,
                .events = (short)(POLLIN | (write_wanted ? POLLOUT : 0)) };
        }

        uint64_t now = core_now_ms();
        int tmo = UDP_ASSOCIATE_IDLE_MS - (int)(now - last_activity);
        if (tmo < 0) tmo = 0;
        for (int i = 0; i < UDP_MAX_FLOWS; i++) {
            udp_flow_t *f = &a.flows[i];
            if (f->state != 1 || (!f->tls && !f->direct)) continue;
            if (f->tls) {
                int it = tls13_idle_timeout(f->tls);
                if (it >= 0 && it < tmo) tmo = it;
            }
            if (f->response_pending) {
                int64_t left = (int64_t)(f->response_deadline - now);
                if (left < 0) left = 0;
                if ((uint64_t)left < (uint64_t)tmo) tmo = (int)left;
            }
            int64_t fleft = (int64_t)(UDP_FLOW_IDLE_MS - (now - f->last_activity));
            if (fleft < 0) fleft = 0;
            if ((uint64_t)fleft < (uint64_t)tmo) tmo = (int)fleft;
        }
        int s = core_poll(fds, nfds, tmo);
        if (s < 0) {
            if (errno == EINTR) continue;
            break;
        }
        now = core_now_ms();
        if (now - last_activity >= (uint64_t)UDP_ASSOCIATE_IDLE_MS) break;
        if (fds[1].revents) break; /* TCP control connection closed */

        /* Per-flow housekeeping and upstream reads. */
        for (int i = 0; i < UDP_MAX_FLOWS; i++) {
            udp_flow_t *f = &a.flows[i];
            if (f->state != 1) continue;
            if (f->response_pending && now >= f->response_deadline) {
                connection_log_failure("VLESS UDP response deadline expired", NULL,
                                       core_connection_error(CORE_TRACE_PROTOCOL, CORE_FAILURE_DEADLINE, ETIMEDOUT));
                udp_flow_close(f, a.use_mux);
                continue;
            }
            if (now - f->last_activity >= (uint64_t)UDP_FLOW_IDLE_MS ||
                (!f->tls && !f->direct)) {
                udp_flow_close(f, a.use_mux);
                continue;
            }
            int slot = flow_slot[i];
            if (slot < 0) continue;
            if (f->direct) {
                if (!(fds[slot].revents & (POLLIN | POLLHUP | POLLERR))) continue;
                last_activity = now;
                for (;;) {
                    ssize_t dn = recv(f->direct_fd, rbuf, sizeof(rbuf), MSG_DONTWAIT);
                    if (dn <= 0) break;
                    f->last_activity = now;
                    size_t hlen = udp_socks5_header(a.down_buf, f->target_host, f->target_port);
                    if ((size_t)dn > UDP_FRAME_MAX - hlen) continue;
                    memcpy(a.down_buf + hlen, rbuf, (size_t)dn);
                    if (sendto(a.udp_fd, a.down_buf, hlen + (size_t)dn, 0,
                               (struct sockaddr *)&a.client_addr,
                               a.client_addr_len) < 0) {
                        connection_log_failure("UDP client send failed", NULL,
                                               connection_failure(errno));
                        udp_flow_close(f, a.use_mux);
                        break;
                    }
                }
                continue;
            }
            if (tls13_tick(f->tls) || tls13_flush(f->tls)) {
                connection_log_failure("UDP upstream transport failure", NULL, connection_failure(errno));
                udp_flow_close(f, a.use_mux);
                continue;
            }
            int raw_upstream = f->downstream_direct || f->downstream_enc_direct;
            int flow_ready = (raw_upstream ? tls13_has_pending_raw(f->tls)
                               : (tls13_has_pending_app(f->tls) ||
                                  vless_encryption_has_pending_input(f->encryption))) ||
                             (fds[slot].revents & (POLLIN | POLLHUP | POLLERR));
            if (!flow_ready) continue;
            last_activity = now;
            f->last_activity = now;
            for (;;) {
                size_t got = 0;
                int rc;
                if (f->downstream_direct) {
                    rc = tls13_read_raw(f->tls, rbuf, sizeof(rbuf), &got);
                } else if (f->downstream_enc_direct) {
                    rc = vless_encryption_read_raw(f->encryption, rbuf, sizeof(rbuf), &got);
                } else {
                    rc = upstream_read(f->tls, f->encryption, NULL, rbuf, sizeof(rbuf), &got);
                }
                if (rc < 0) {
                    connection_log_failure("UDP upstream read failed", NULL, connection_failure(errno));
                    udp_flow_close(f, a.use_mux);
                    break;
                }
                if (rc > 0 || !got) {
                    if (!got && rc == 0) {
                        if (a.use_mux && !vision_unpad_complete(&f->vunpad)) {
                            vc_log_error("connection", "truncated Vision UDP response");
                        }
                        connection_log_failure("UDP upstream closed", NULL, connection_failure(0));
                        udp_flow_close(f, a.use_mux);
                    }
                    break;
                }
                if (f->response_pending) {
                    size_t consumed = 0;
                    int parsed = vless_consume_response(&f->response, rbuf, got, &consumed);
                    if (parsed < 0) {
                        connection_log_failure("VLESS UDP response read failed", "invalid version",
                                               core_connection_error(CORE_TRACE_PROTOCOL, CORE_FAILURE_PROTOCOL, EPROTO));
                        udp_flow_close(f, a.use_mux);
                        break;
                    }
                    got -= consumed;
                    if (got) memmove(rbuf, rbuf + consumed, got);
                    if (!parsed) break;
                    f->response_pending = 0;
                    core_trace_stage(CORE_TRACE_CARRY);
                    if (!got) break;
                }
                int feed_rc = a.use_mux ? udp_vision_feed(&a, f, rbuf, got)
                                        : (udp_flow_rx_append(f, rbuf, got), 0);
                vc_log_debug("udp", "upstream read %zu bytes (rx_len=%zu)", got, f->rx_len);
                if (feed_rc) {
                    udp_flow_close(f, a.use_mux);
                    break;
                }
                int drc = udp_assoc_rx_drain(&a, f);
                if (drc == -2) {
                    vc_log_info("udp", "VLESS mux session ended by server");
                    udp_flow_close(f, a.use_mux);
                    break;
                }
                if (drc) {
                    connection_log_failure("UDP client send failed", NULL, connection_failure(errno));
                    udp_flow_close(f, a.use_mux);
                    break;
                }
                if (f->rx_len >= UDP_STREAM_MAX - sizeof(rbuf)) break;
            }
        }

        if (!(fds[0].revents & POLLIN)) continue;
        for (;;) {
            struct sockaddr_in src;
            socklen_t src_len = sizeof(src);
            ssize_t n = recvfrom(a.udp_fd, a.udp_buf, UDP_RECV_BUF_SIZE, MSG_DONTWAIT,
                                 (struct sockaddr *)&src, &src_len);
            if (n <= 0) break;
            last_activity = core_now_ms();
            if (!a.have_client) {
                a.client_addr = src;
                a.client_addr_len = src_len;
                a.have_client = 1;
            } else if (src.sin_addr.s_addr != a.client_addr.sin_addr.s_addr ||
                       src.sin_port != a.client_addr.sin_port) {
                continue;
            }

            char host[256];
            uint16_t port = 0;
            size_t data_off = 0;
            if (udp_parse_request(a.udp_buf, (size_t)n, host, sizeof(host), &port, &data_off) != 0) {
                continue;
            }
            size_t data_len = (size_t)n - data_off;
            if (data_len > 65535) continue;

            const uint8_t *payload = a.udp_buf + data_off;
            udp_flow_t *f = udp_flow_find(&a, host, port);

            if (!f) {
                char routed_host[256];
                int matched_rule = -1;
                route_action_t route = routing_decide(&g_routing, host, port, NULL,
                                                      routed_host, sizeof(routed_host),
                                                      &matched_rule);
                f = udp_flow_alloc(&a);
                if (!f) {
                    vc_log_debug("udp", "UDP flow table full, dropping %s:%u",
                                 host, (unsigned)port);
                    continue;
                }
                snprintf(f->target_host, sizeof(f->target_host), "%s", host);
                f->target_port = port;
                if (route == ROUTE_ACTION_DIRECT) {
                    if (udp_direct_open(f, host, port) != 0 ||
                        send(f->direct_fd, payload, data_len, 0) != (ssize_t)data_len) {
                        vc_log_error("routing", "UDP direct send failed for %s:%u",
                                     host, (unsigned)port);
                        udp_flow_close(f, a.use_mux);
                    }
                    continue;
                }
                if (route != ROUTE_ACTION_PROXY) {
                    vc_log_error("routing", "UDP associate target %s:%u action=%s unsupported",
                                 host, (unsigned)port, routing_action_name(route));
                    memset(f, 0, sizeof(*f));
                    continue;
                }
                size_t frame_len = 0;
                if (a.use_mux) {
                    if (data_len > XUDP_MAX_PAYLOAD) {
                        vc_log_debug("udp", "dropping oversized UDP datagram %zu > %d for %s:%u",
                                     data_len, XUDP_MAX_PAYLOAD, host, (unsigned)port);
                        continue;
                    }
                    if (xudp_encode_new(a.tx_frame, UDP_STREAM_MAX, host, port,
                                        payload, data_len, &frame_len) != 0) continue;
                } else {
                    if (data_len + 2 > UDP_STREAM_MAX) continue;
                    a.tx_frame[0] = (uint8_t)(data_len >> 8);
                    a.tx_frame[1] = (uint8_t)data_len;
                    memcpy(a.tx_frame + 2, payload, data_len);
                    frame_len = data_len + 2;
                }
                int crc = a.use_mux
                    ? udp_upstream_connect(&a, f, cfg, "v1.mux.cool", 666, 0x03,
                                           a.tx_frame, frame_len)
                    : udp_upstream_connect(&a, f, cfg, host, port, 0x02,
                                           a.tx_frame, frame_len);
                if (crc != 0) {
                    udp_flow_close(f, a.use_mux);
                    continue;
                }
                continue;
            }

            if (f->state != 1 || (!f->tls && !f->direct)) continue;
            if (f->direct) {
                if (data_len > 65507) continue;
                if (send(f->direct_fd, payload, data_len, 0) != (ssize_t)data_len) {
                    connection_log_failure("UDP direct send failed", NULL,
                                           connection_failure(errno));
                    udp_flow_close(f, a.use_mux);
                } else {
                    f->last_activity = core_now_ms();
                }
                continue;
            }
            size_t frame_len = 0;
            if (a.use_mux) {
                if (data_len > XUDP_MAX_PAYLOAD) {
                    vc_log_debug("udp", "dropping oversized UDP datagram %zu > %d for %s:%u",
                                 data_len, XUDP_MAX_PAYLOAD, f->target_host, (unsigned)f->target_port);
                    continue;
                }
                if (xudp_encode_keep(a.tx_frame, UDP_STREAM_MAX, payload, data_len, &frame_len) != 0) continue;
            } else {
                if (data_len + 2 > UDP_STREAM_MAX) continue;
                a.tx_frame[0] = (uint8_t)(data_len >> 8);
                a.tx_frame[1] = (uint8_t)data_len;
                memcpy(a.tx_frame + 2, payload, data_len);
                frame_len = data_len + 2;
            }
            if (udp_upstream_send(&a, f, a.tx_frame, frame_len) != 0) {
                connection_log_failure("UDP upstream write failed", NULL, connection_failure(errno));
                udp_flow_close(f, a.use_mux);
            } else {
                f->last_activity = core_now_ms();
            }
        }
    }

    for (int i = 0; i < UDP_MAX_FLOWS; i++) {
        udp_flow_close(&a.flows[i], a.use_mux);
    }
    free(a.udp_buf); free(a.tx_frame); free(a.down_buf);
    close(a.udp_fd);
    close(cfd);
}

static void *client_worker_run(void *arg,core_relay_memory_t *memory,uint8_t first_payload[CORE_RELAY_MINIMUM]) {
    client_ctx_t *ctx = (client_ctx_t *)arg;
    int cfd = ctx->client_fd;
    vless_config_t *cfg = &ctx->cfg;

    char target_host[512];
    uint16_t target_port = 0;
    int negotiation_result = socks5_negotiate_and_get_target(cfd, target_host, sizeof(target_host), &target_port);
    if (negotiation_result == SOCKS5_UDP_ASSOCIATE) {
        udp_associate_run(ctx, cfd);
        return NULL;
    }
    if (negotiation_result != 0) {
        if (negotiation_result != SOCKS5_NEGOTIATION_REJECTED) socks5_send_failure(cfd,socks5_request_reply(negotiation_result));
        close(cfd);
        return NULL;
    }

    int socks_success_sent = 0;
    ssize_t first_payload_len = 0;
    char sniffed_domain[256];
    sniffed_domain[0] = '\0';

    if (is_ip_literal(target_host) && routing_has_domain_rules(&g_routing)) {
        if (socks5_send_success(cfd) != 0) {
            close(cfd);
            return NULL;
        }
        socks_success_sent = 1;
        first_payload_len = read_sniff_payload(cfd, first_payload, CORE_RELAY_MINIMUM);
        if (first_payload_len < 0) {
            vc_log_error("routing", "initial payload read failed for %s:%u",
                         target_host, (unsigned)target_port);
            close(cfd);
            return NULL;
        }
        if (first_payload_len > 0 &&
            sniff_domain(first_payload,
                         (size_t)first_payload_len,
                         sniffed_domain,
                         sizeof(sniffed_domain)) == 0) {
            vc_log_debug("routing", "sniffed target=%s:%u domain=%s",
                         target_host, (unsigned)target_port, sniffed_domain);
        }
    }

    char routed_host[256];
    int matched_rule = -1;
    route_action_t route = routing_decide(&g_routing,
                                          target_host,
                                          target_port,
                                          sniffed_domain[0] != '\0' ? sniffed_domain : NULL,
                                          routed_host,
                                          sizeof(routed_host),
                                          &matched_rule);
    if (g_routing.enabled) {
        const char *route_source = "default";
        if (matched_rule >= 0) route_source = "rule";
        else if (matched_rule == -2) route_source = "lan";
        else if (matched_rule == -3) route_source = "dns";
        vc_log_info("routing", "target=%s:%u%s%s action=%s source=%s",
                    target_host,
                    (unsigned)target_port,
                    routed_host[0] != '\0' ? " domain=" : "",
                    routed_host[0] != '\0' ? routed_host : "",
                    routing_action_name(route),
                    route_source);
    }

    if (route == ROUTE_ACTION_BLOCK) {
        if (!socks_success_sent) {
            socks5_send_failure(cfd, 0x02);
        }
        close(cfd);
        return NULL;
    }

    if (route == ROUTE_ACTION_DIRECT) {
        core_deadline_begin(g_connect_timeout_ms);
        char direct_err[256] = {0};
        routing_direct_lease_t direct_lease;
        int direct_fd = routing_open_direct(target_host,
                                            target_port,
                                            g_route_control_port,
                                            g_route_control_socket,
                                            &direct_lease,
                                            direct_err,
                                            sizeof(direct_err));
        if (direct_fd < 0) {
            uint8_t failure=socks5_error_reply(errno);
            core_trace_error_set(connection_failure(errno));
            vc_log_error("routing", "direct connect failed for %s:%u: %s id=%llu",
                         target_host, (unsigned)target_port, direct_err,(unsigned long long)core_trace_id());
            if (!socks_success_sent) {
                socks5_send_failure(cfd,failure);
            }
            close(cfd);
            return NULL;
        }
        if (!socks_success_sent && socks5_send_success(cfd) != 0) {
            if (routing_close_direct(direct_fd, g_route_control_port,
                                     g_route_control_socket, &direct_lease) != 0)
                vc_log_error("routing", "direct bypass release failed");
            close(cfd);
            return NULL;
        }
        if (first_payload_len > 0 &&
            write_all(direct_fd, first_payload, (size_t)first_payload_len) != 0) {
            if (routing_close_direct(direct_fd, g_route_control_port,
                                     g_route_control_socket, &direct_lease) != 0)
                vc_log_error("routing", "direct bypass release failed");
            close(cfd);
            return NULL;
        }
        core_trace_stage(CORE_TRACE_CARRY);
        core_deadline_end();
        relay_tcp_pair(cfd, direct_fd);
        if (routing_close_direct(direct_fd, g_route_control_port,
                                 g_route_control_socket, &direct_lease) != 0)
            vc_log_error("routing", "direct bypass release failed");
        close(cfd);
        return NULL;
    }

    if (cfg->protocol == CORE_PROTOCOL_SOCKS5) {
        char err[256] = {0};
        char upstream_target[512];
        snprintf(upstream_target, sizeof(upstream_target), "%s", target_host);

        int delayed_connect = (target_port == 443 && is_ip_literal(target_host));

        if (delayed_connect && first_payload_len == 0) {
            if (!socks_success_sent && socks5_send_success(cfd) != 0) {
                close(cfd);
                return NULL;
            }
            socks_success_sent = 1;

            first_payload_len = read_initial_payload(cfd, first_payload, CORE_RELAY_MINIMUM);
            if (first_payload_len < 0) {
                vc_log_error("socks5", "first client payload read failed for %s:%u",
                             target_host, (unsigned)target_port);
                close(cfd);
                return NULL;
            }
        }

        char sni[256];
        if (first_payload_len > 0 &&
            parse_tls_sni(first_payload, (size_t)first_payload_len, sni, sizeof(sni)) == 0) {
            snprintf(upstream_target, sizeof(upstream_target), "%s", sni);
            vc_log_info("socks5", "remapped transparent TLS target=%s:%u to sni=%s",
                        target_host, (unsigned)target_port, upstream_target);
        }

        core_deadline_begin(g_connect_timeout_ms);
        uint8_t failure=1;
        int upstream_fd = socks5_upstream_connect(cfg,upstream_target,target_port,err,sizeof(err),&failure);
        if (upstream_fd < 0) {
            core_trace_error_set(connection_failure(errno));
            vc_log_error("socks5", "upstream connect failed for %s:%u via %s:%u: %s id=%llu",
                         upstream_target, (unsigned)target_port,
                         cfg->server_host, (unsigned)cfg->server_port, err,(unsigned long long)core_trace_id());
            if (!socks_success_sent) {
                socks5_send_failure(cfd,failure);
            }
            close(cfd);
            return NULL;
        }

        if (!socks_success_sent && socks5_send_success(cfd) != 0) {
            close(upstream_fd);
            close(cfd);
            return NULL;
        }
        if (first_payload_len > 0 && write_all(upstream_fd, first_payload, (size_t)first_payload_len) != 0) {
            close(upstream_fd);
            close(cfd);
            return NULL;
        }

        vc_log_info("socks5", "connected target=%s:%u upstream_target=%s:%u via=%s:%u auth=%s",
                    target_host,
                    (unsigned)target_port,
                    upstream_target,
                    (unsigned)target_port,
                    cfg->server_host,
                    (unsigned)cfg->server_port,
                    (cfg->socks5_user[0] != '\0' ? "userpass" : "none"));
        core_deadline_end();
        relay_tcp_pair(cfd, upstream_fd);
        close(upstream_fd);
        close(cfd);
        return NULL;
    }

    char err[256] = {0};
    tls13_conn_t *tls = NULL;
    core_deadline_begin(g_connect_timeout_ms);
    if (tls13_reality_connect(cfg, &tls, err, sizeof(err)) != 0) {
        core_connection_error_t result=connection_failure(errno);
        uint8_t failure=result.kind == CORE_FAILURE_SYSTEM ? socks5_error_reply(result.system_error) : 1;
        connection_log_failure("upstream connect failed",err,result);
        if (!socks_success_sent) {
            socks5_send_failure(cfd,failure);
        }
        close(cfd);
        return NULL;
    }

    vless_encryption_conn_t *encryption = NULL;
    core_protocol_stream_t protocol={0},*stream=NULL;
    core_trace_stage(CORE_TRACE_PROTOCOL);
    errno=0;
    if (cfg->encryption_enabled &&
        vless_encryption_connect(cfg, tls, &encryption, err,
                                 sizeof(err)) != 0) {
        connection_log_failure("VLESS encryption handshake failed",err,core_connection_error(CORE_TRACE_PROTOCOL,CORE_FAILURE_PROTOCOL,errno ? errno : EPROTO));
        if (!socks_success_sent) {
            socks5_send_failure(cfd, 0x01);
        }
        upstream_close(tls, encryption, stream);
        close(cfd);
        return NULL;
    }

    int use_vision = (strcmp(cfg->flow, "xtls-rprx-vision") == 0);
    if (relay_prepare_memory(memory,tls,cfd,use_vision || cfg->transport_mode == TRANSPORT_WS)) {
        connection_log_failure("relay buffer preparation failed","resources unavailable",connection_failure(errno));
        if (!socks_success_sent) socks5_send_failure(cfd,1);
        upstream_close(tls, encryption, stream); close(cfd); return NULL;
    }
    int allow_raw_vision =
        (cfg->transport_mode == TRANSPORT_VISION && encryption == NULL);
    if (cfg->protocol == CORE_PROTOCOL_VMESS || cfg->protocol == CORE_PROTOCOL_SHADOWSOCKS) {
        core_relay_buffer_t *buffers[]={&memory->input,&memory->output,&memory->wrapped,&memory->plain,&memory->packet};
        for (size_t i=0;i<sizeof(buffers)/sizeof(*buffers);i++) buffers[i]->cleanse=1;
    }
    vision_wrap_t vwrap;
    vision_unpad_t vunpad;
    if (use_vision) {
        vision_wrap_init(&vwrap, cfg->uuid);
        vision_unpad_init(&vunpad, cfg->uuid);
        vunpad.memory=&memory->temporary;
    }

    if (cfg->protocol == CORE_PROTOCOL_VMESS || cfg->protocol == CORE_PROTOCOL_SHADOWSOCKS) {
        if (!socks_success_sent && socks5_send_success(cfd)) { upstream_close(tls,encryption,stream); close(cfd); return NULL; }
        socks_success_sent=1;
        if (!first_payload_len) {
            do { first_payload_len=core_recv(cfd,first_payload,CORE_RELAY_MINIMUM,MSG_DONTWAIT); } while (first_payload_len < 0 && errno == EINTR && core_deadline_remaining());
            if (first_payload_len < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) first_payload_len=0;
            if (first_payload_len < 0) { upstream_close(tls,encryption,stream); close(cfd); return NULL; }
        }
        int result;
        for (;;) {
            result=core_protocol_open(cfg,tls,target_host,target_port,first_payload,(size_t)first_payload_len,&protocol);
            if (result != -2) break;
            if (core_relay_memory_watch(memory,3)) { result=-1; break; }
            result=core_protocol_open(cfg,tls,target_host,target_port,first_payload,(size_t)first_payload_len,&protocol);
            if (result != -2) break;
            struct pollfd wait[]={{.fd=core_relay_memory_fd(memory),.events=POLLIN},{.fd=cfd}};
            int ready=core_poll(wait,2,core_deadline_remaining());
            if (ready <= 0 || wait[1].revents&(POLLHUP|POLLERR|POLLNVAL)) { if (!ready) errno=ETIMEDOUT; result=-1; break; }
            if (wait[0].revents&POLLIN) core_relay_memory_ack(memory);
        }
        core_relay_memory_unwatch(memory,3);
        OPENSSL_cleanse(first_payload,CORE_RELAY_MINIMUM);
        if (!result) stream=&protocol;
        if (result) {
            connection_log_failure(cfg->protocol == CORE_PROTOCOL_VMESS ? "VMess request send failed" : "Shadowsocks request send failed",NULL,connection_failure(errno));
            upstream_close(tls,encryption,stream); close(cfd); return NULL;
        }
    } else if (cfg->protocol == CORE_PROTOCOL_TROJAN) {
        uint8_t request[CORE_TROJAN_HEADER_MAX]; size_t request_length=0;
        if (core_trojan_request(request,sizeof(request),&request_length,cfg->trojan_hash,target_host,target_port)) {
            OPENSSL_cleanse(request,sizeof(request));
            connection_log_failure("Trojan request build failed",NULL,core_connection_error(CORE_TRACE_PROTOCOL,CORE_FAILURE_PROTOCOL,errno));
            if (!socks_success_sent) socks5_send_failure(cfd,1);
            upstream_close(tls, encryption, stream); close(cfd); return NULL;
        }
        if (!socks_success_sent && socks5_send_success(cfd)) {
            OPENSSL_cleanse(request,sizeof(request)); upstream_close(tls, encryption, stream); close(cfd); return NULL;
        }
        socks_success_sent=1;
        if (!first_payload_len) {
            do { first_payload_len=core_recv(cfd,first_payload,CORE_RELAY_MINIMUM,MSG_DONTWAIT); } while (first_payload_len < 0 && errno == EINTR && core_deadline_remaining());
            if (first_payload_len < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) first_payload_len=0;
            if (first_payload_len < 0) {
                OPENSSL_cleanse(request,sizeof(request)); upstream_close(tls, encryption, stream); close(cfd); return NULL;
            }
        }
        size_t length=request_length+(size_t)first_payload_len;
        if (core_relay_buffer_reserve(&memory->packet,length) != 1) {
            OPENSSL_cleanse(request,sizeof(request));
            connection_log_failure("Trojan request preparation failed","resources unavailable",connection_failure(errno));
            upstream_close(tls, encryption, stream); close(cfd); return NULL;
        }
        memcpy(memory->packet.data,request,request_length);
        if (first_payload_len) memcpy(memory->packet.data+request_length,first_payload,(size_t)first_payload_len);
        OPENSSL_cleanse(request,sizeof(request));
        int result=tls13_start_relay(tls);
        if (!result) result=upstream_write(tls, encryption, stream,memory->packet.data,length);
        OPENSSL_cleanse(memory->packet.data,memory->packet.capacity); core_relay_buffer_clear(&memory->packet);
        if (result) {
            connection_log_failure("Trojan request send failed",NULL,connection_failure(errno));
            upstream_close(tls, encryption, stream); close(cfd); return NULL;
        }
        tls13_set_request_fence(tls);
    } else if (use_vision) {
        uint8_t vless_req[2048];
        size_t vless_req_len = 0;
        uint8_t *vision_first = NULL;
        size_t vision_first_len = 0;
        uint8_t *first_packet = NULL;
        size_t first_packet_len = 0;

        if (!socks_success_sent && socks5_send_success(cfd) != 0) {
            vision_unpad_free(&vunpad);
            upstream_close(tls, encryption, stream);
            close(cfd);
            return NULL;
        }
        socks_success_sent = 1;

        if (first_payload_len == 0) {
            first_payload_len = read_initial_payload(cfd, first_payload, CORE_RELAY_MINIMUM);
            if (first_payload_len < 0) {
                vc_log_error("connection", "first client payload read failed for %s:%u",
                             target_host, (unsigned)target_port);
                vision_unpad_free(&vunpad);
                upstream_close(tls, encryption, stream);
                close(cfd);
                return NULL;
            }
        }

        if (vless_build_request(vless_req, sizeof(vless_req), &vless_req_len, cfg, target_host, target_port) != 0) {
            vc_log_error("connection", "VLESS/Vision request build failed for %s:%u",
                         target_host, (unsigned)target_port);
            vision_unpad_free(&vunpad);
            upstream_close(tls, encryption, stream);
            close(cfd);
            return NULL;
        }

        if (first_payload_len > 0) {
            if (vision_wrap_payload_buffer(&vwrap, first_payload, (size_t)first_payload_len, &memory->wrapped) != 0) {
                vc_log_error("connection", "first Vision payload wrap failed for %s:%u",
                             target_host, (unsigned)target_port);
                vision_unpad_free(&vunpad);
                upstream_close(tls, encryption, stream);
                close(cfd);
                return NULL;
            }
        } else if (vision_wrap_bootstrap_buffer(&vwrap, &memory->wrapped) != 0) {
            vc_log_error("connection", "Vision bootstrap build failed for %s:%u",
                         target_host, (unsigned)target_port);
            vision_unpad_free(&vunpad);
            upstream_close(tls, encryption, stream);
            close(cfd);
            return NULL;
        }

        vision_first=memory->wrapped.data; vision_first_len=memory->wrapped.length;
        first_packet_len = vless_req_len + vision_first_len;
        if (core_relay_buffer_reserve(&memory->packet,first_packet_len) != 1) {
            core_relay_buffer_clear(&memory->wrapped);
            vc_log_error("connection", "VLESS/Vision request alloc failed for %s:%u",
                         target_host, (unsigned)target_port);
            vision_unpad_free(&vunpad);
            upstream_close(tls, encryption, stream);
            close(cfd);
            return NULL;
        }
        first_packet=memory->packet.data;

        memcpy(first_packet, vless_req, vless_req_len);
        if (vision_first_len > 0) {
            memcpy(first_packet + vless_req_len, vision_first, vision_first_len);
        }
        core_relay_buffer_clear(&memory->wrapped);

        if (upstream_write(tls, encryption, stream, first_packet,
                           first_packet_len) != 0) {
            core_relay_buffer_clear(&memory->packet);
            vc_log_error("connection", "VLESS/Vision request send failed for %s:%u",
                         target_host, (unsigned)target_port);
            vision_unpad_free(&vunpad);
            upstream_close(tls, encryption, stream);
            close(cfd);
            return NULL;
        }
        core_relay_buffer_clear(&memory->packet);

    } else if (cfg->transport_mode == TRANSPORT_WS) {
        uint8_t vless_req[2048];
        size_t vless_req_len = 0;
        uint8_t *first_packet = NULL;
        size_t first_packet_len = 0;

        if (!socks_success_sent && socks5_send_success(cfd) != 0) {
            upstream_close(tls, encryption, stream);
            close(cfd);
            return NULL;
        }
        socks_success_sent = 1;

        if (first_payload_len == 0) {
            first_payload_len = read_initial_payload(cfd, first_payload, CORE_RELAY_MINIMUM);
            if (first_payload_len < 0) {
                vc_log_error("connection", "first client payload read failed for %s:%u",
                             target_host, (unsigned)target_port);
                upstream_close(tls, encryption, stream);
                close(cfd);
                return NULL;
            }
        }

        if (vless_build_request(vless_req, sizeof(vless_req), &vless_req_len, cfg, target_host, target_port) != 0) {
            vc_log_error("connection", "VLESS/WS request build failed for %s:%u",
                         target_host, (unsigned)target_port);
            upstream_close(tls, encryption, stream);
            close(cfd);
            return NULL;
        }

        first_packet_len = vless_req_len + ((first_payload_len > 0) ? (size_t)first_payload_len : 0);
        if (core_relay_buffer_reserve(&memory->packet,first_packet_len) != 1) {
            vc_log_error("connection", "VLESS/WS request alloc failed for %s:%u",
                         target_host, (unsigned)target_port);
            upstream_close(tls, encryption, stream);
            close(cfd);
            return NULL;
        }
        first_packet=memory->packet.data;

        memcpy(first_packet, vless_req, vless_req_len);
        if (first_payload_len > 0) {
            memcpy(first_packet + vless_req_len, first_payload, (size_t)first_payload_len);
        }

        if (upstream_write(tls, encryption, stream, first_packet,
                           first_packet_len) != 0) {
            core_relay_buffer_clear(&memory->packet);
            vc_log_error("connection", "VLESS/WS request send failed for %s:%u",
                         target_host, (unsigned)target_port);
            upstream_close(tls, encryption, stream);
            close(cfd);
            return NULL;
        }
        core_relay_buffer_clear(&memory->packet);
    } else {
        if (vless_send_request(tls, encryption, cfg, target_host,
                               target_port) != 0) {
            vc_log_error("connection", "VLESS request send failed for %s:%u",
                         target_host, (unsigned)target_port);
            if (!socks_success_sent) {
                socks5_send_failure(cfd, 0x01);
            }
            upstream_close(tls, encryption, stream);
            close(cfd);
            return NULL;
        }
        if (first_payload_len > 0 &&
            upstream_write(tls, encryption, stream, first_payload,
                           (size_t)first_payload_len) != 0) {
            vc_log_error("connection", "initial payload send failed for %s:%u",
                         target_host, (unsigned)target_port);
            upstream_close(tls, encryption, stream);
            close(cfd);
            return NULL;
        }
    }

    if (!socks_success_sent && socks5_send_success(cfd) != 0) {
        if (use_vision) {
            vision_unpad_free(&vunpad);
        }
        upstream_close(tls, encryption, stream);
        close(cfd);
        return NULL;
    }

    int tfd = tls13_get_fd(tls);
    vc_log_debug("connection", "upstream fd=%d target=%s:%u", tfd, target_host, (unsigned)target_port);
    (void)core_relay_memory_credit(memory,0);
    if (tls13_start_relay(tls)) {
        if (use_vision) {
            vision_unpad_free(&vunpad);
        }
        upstream_close(tls, encryption, stream);
        close(cfd);
        return NULL;
    }
    int trojan=cfg->protocol == CORE_PROTOCOL_TROJAN;
    if (cfg->transport_mode==TRANSPORT_HTTPUPGRADE && !trojan && !stream) tls13_set_request_fence(tls);
    int waiting_initial_payload=first_payload_len == 0 && !trojan;
    int waiting_request_fence=waiting_initial_payload && (stream || cfg->transport_mode==TRANSPORT_HTTPUPGRADE);
    if (waiting_initial_payload && !waiting_request_fence) core_deadline_pause();
    uint8_t tbuf[8192];
    int protocol_ready = 0;
    int received_reply = 0;
    int upstream_direct = 0;
    int downstream_direct = 0;
    int upstream_encryption_direct = 0;
    int downstream_encryption_direct = 0;
    int client_eof=0,upstream_eof=0,upstream_failed=0;
    int client_send_closed=0,client_hup=0; size_t output_length=0;
    vless_response_t response={0};

    while (1) {
        (void)core_relay_memory_credit(memory,0);
        if (core_relay_buffer_trim(&memory->input) != 1) break;
        memory->output.length=output_length;
        if (core_relay_buffer_trim(&memory->output) != 1) break;
        uint8_t *output=memory->output.data;
        if (stream && client_eof && waiting_initial_payload) { waiting_initial_payload=waiting_request_fence=0; core_deadline_resume(); }
        if (!protocol_ready && core_deadline_active() && !core_deadline_remaining()) break;
        if (!upstream_failed && (tls13_flush(tls) || tls13_tick(tls) || core_protocol_tick(stream))) {
            if (stream) connection_log_failure(core_protocol_error(stream),NULL,connection_failure(errno));
            else if (!protocol_ready) protocol_failure(cfg,&response,1,errno);
            upstream_failed=client_eof=upstream_eof=1;
        }
        if (!upstream_failed && waiting_request_fence && !tls13_request_pending(tls)) {
            if (!core_deadline_remaining()) break;
            waiting_request_fence=0;
            if (waiting_initial_payload && !client_eof) core_deadline_pause();
        }
        if (!upstream_failed && trojan && !protocol_ready && !tls13_request_pending(tls)) {
            protocol_ready=1; core_deadline_end(); core_trace_stage(CORE_TRACE_CARRY);
        }
        if (!upstream_failed && stream && !protocol_ready && core_protocol_response_ready(stream)) {
            if (!core_deadline_remaining()) break;
            protocol_ready=1; core_deadline_end(); core_trace_stage(CORE_TRACE_CARRY);
        }
        if (!client_eof && tls13_send_stopped(tls)) {
            client_eof=1; tls13_release_write(tls);
            core_relay_memory_unwatch(memory,CORE_RELAY_INPUT_WAIT);
            if (upstream_finish(tls,stream,upstream_direct)) break;
        }
        if (output_length) {
            ssize_t sent=core_send(cfd,output,output_length,MSG_DONTWAIT);
            if (sent > 0) {
                output_length-=(size_t)sent; memmove(output,output+sent,output_length);
                if (stream) OPENSSL_cleanse(output+output_length,(size_t)sent);
                memory->output.length=output_length; core_relay_memory_unwatch(memory,CORE_RELAY_OUTPUT_WAIT);
            }
            else if (!sent || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) break;
        }
        if (upstream_eof && !output_length && !client_send_closed) {
            if (shutdown(cfd,SHUT_WR)) break;
            client_send_closed=1;
        }
        int finishing=upstream_failed ? 0 : stream ? core_protocol_finish_pending(stream) : tls13_finish_pending(tls);
        if (finishing < 0) { upstream_failed=client_eof=upstream_eof=1; finishing=0; }
        if (client_eof && upstream_eof && !finishing && !output_length && (upstream_failed || !core_protocol_drain_pending(stream))) break;
        int receive_open=!upstream_eof || core_protocol_drain_pending(stream);
        int client_ready = 0;
        size_t receive_read_capacity=0;
        int client_writable = (!trojan || protocol_ready) && !client_eof && !(memory->waiting&CORE_RELAY_INPUT_WAIT) && tls13_write_capacity(tls) >= 128U*1024U;
        size_t extra=use_vision && !vision_unpad_is_raw(&vunpad) ? vunpad.stash_len : 0;
        int receive_capacity=output_length+extra < memory->output.limit && !(memory->waiting&CORE_RELAY_OUTPUT_WAIT);
        int upstream_ready = receive_open && receive_capacity &&
                             (downstream_direct ? tls13_has_pending_raw(tls) : tls13_has_pending_input(tls) || vless_encryption_has_pending_input(encryption) || core_protocol_pending(stream));
        if (upstream_ready) {
            int s = client_writable ? core_wait_socket(cfd, POLLIN, 0) : 0;
            if (s < 0 && errno != EINTR) {
                break;
            }
            client_ready = s > 0;
        } else {
            struct pollfd fds[3] = {{.fd=client_writable || output_length || (!client_eof && !client_hup) ? cfd : -1,.events=(short)((client_writable ? POLLIN : 0)|(output_length ? POLLOUT : 0))},
                {.fd=(receive_open && receive_capacity) || finishing || tls13_needs_write(tls) ? tfd : -1,.events=(short)(((receive_open && receive_capacity) || finishing ? POLLIN : 0) | (tls13_needs_write(tls) ? POLLOUT : 0))},
                {.fd=core_relay_memory_fd(memory),.events=POLLIN}};
            int s = core_poll(fds, 3, tls13_idle_timeout(tls));
            if (s < 0 || (!upstream_failed && tls13_tick(tls))) {
                break;
            }
            if (s == 0) continue;
            if (fds[2].revents&(POLLIN|POLLHUP|POLLERR)) { core_relay_memory_ack(memory); continue; }
            if (fds[0].revents&(POLLHUP|POLLERR|POLLNVAL)) {
                uint8_t byte; ssize_t pending=core_recv(cfd,&byte,1,MSG_PEEK|MSG_DONTWAIT);
                if (pending < 0 && errno != EAGAIN && errno != EWOULDBLOCK) break;
                if (!pending) {
                    client_eof=1; core_relay_memory_unwatch(memory,CORE_RELAY_INPUT_WAIT);
                    if (upstream_finish(tls,stream,upstream_direct)) break;
                } else client_hup=1;
            }
            client_ready = (fds[0].revents & (POLLIN | POLLHUP | POLLERR)) != 0;
            upstream_ready = receive_capacity && (fds[1].revents & (POLLIN | POLLHUP | POLLERR | (tls13_uses_async_io(tls) ? POLLOUT : 0))) != 0;
        }

        if (client_ready && !client_eof && tls13_reserve_write(tls, 128U*1024U)) {
            int available=0; size_t requested=tls13_write_batch_size(tls),read_capacity=0;
            if (stream && requested > 65536) requested=65536;
            if (requested > CORE_RELAY_MINIMUM && !ioctl(cfd,FIONREAD,&available) && available < (int)CORE_RELAY_MINIMUM) requested=CORE_RELAY_MINIMUM;
            if (stream && core_protocol_prepare_write(stream,requested)) { tls13_release_write(tls); break; }
            int transform=use_vision && vwrap.padding_active && !upstream_direct;
            int room=relay_input_room(memory,requested,transform,&read_capacity);
            if (!room) {
                if (core_relay_memory_watch(memory,CORE_RELAY_INPUT_WAIT)) break;
                room=relay_input_room(memory,requested,transform,&read_capacity);
            }
            if (room < 0) break;
            if (!room) { tls13_release_write(tls); goto receive_upstream; }
            core_relay_memory_unwatch(memory,CORE_RELAY_INPUT_WAIT);
            uint8_t *cbuf=memory->input.data;
            if (waiting_initial_payload) { core_deadline_resume(); waiting_initial_payload=waiting_request_fence=0; }
            ssize_t n = recv_coalesced(cfd, cbuf, read_capacity, read_capacity > 8192 ? 2000 : 0);
            if (n <= 0) {
                tls13_release_write(tls);
                if (n < 0) break;
                client_eof=1;
                if (upstream_finish(tls,stream,upstream_direct)) break;
                continue;
            }
            if (upstream_direct) {
                if (tls13_write_raw(tls, cbuf, (size_t)n) != 0) {
                    break;
                }
            } else if (transform) {
                if (vision_wrap_payload_buffer(&vwrap, cbuf, (size_t)n, &memory->wrapped) != 0) {
                    break;
                }
                uint8_t *wrapped=memory->wrapped.data; size_t wrapped_len=memory->wrapped.length;
                if (wrapped_len > 0) {
                    int write_rc = upstream_encryption_direct
                                       ? vless_encryption_write_raw(
                                             encryption, wrapped, wrapped_len)
                                       : upstream_write(tls, encryption, stream,
                                                        wrapped, wrapped_len);
                    if (write_rc != 0) {
                        core_relay_buffer_clear(&memory->wrapped);
                        if (errno == EPIPE && tls13_send_stopped(tls)) {
                            client_eof=1; tls13_release_write(tls); goto receive_upstream;
                        }
                        break;
                    }
                }
                core_relay_buffer_clear(&memory->wrapped);
                if (vwrap.direct_sent) {
                    if (encryption != NULL) {
                        upstream_encryption_direct = 1;
                    } else if (allow_raw_vision) {
                        upstream_direct = 1;
                    }
                }
            } else {
                int written=upstream_encryption_direct ? vless_encryption_write_raw(encryption,cbuf,(size_t)n) : upstream_write(tls, encryption, stream,cbuf,(size_t)n);
                if (stream) OPENSSL_cleanse(cbuf,(size_t)n);
                if (written != 0) {
                    if (stream) connection_log_failure(core_protocol_error(stream),NULL,core_connection_error(CORE_TRACE_PROTOCOL,CORE_FAILURE_PROTOCOL,errno));
                    if (errno == EPIPE && tls13_send_stopped(tls)) {
                        client_eof=1; tls13_release_write(tls); goto receive_upstream;
                    }
                    break;
                }
            }
            tls13_release_write(tls);
        }

receive_upstream:
        (void)core_relay_memory_credit(memory,0);
        if (core_relay_buffer_trim(&memory->input) != 1) break;
        if (upstream_ready) {
            const vision_unpad_t *transformation=use_vision && !vision_unpad_is_raw(&vunpad) && !(allow_raw_vision && tls13_reality_is_raw_direct(tls)) ? &vunpad : NULL;
            memory->output.length=output_length;
            int room=relay_output_room(memory,transformation,sizeof(tbuf),&receive_read_capacity);
            if (!room) {
                if (core_relay_memory_watch(memory,CORE_RELAY_OUTPUT_WAIT)) break;
                room=relay_output_room(memory,transformation,sizeof(tbuf),&receive_read_capacity);
            }
            if (room < 0) break;
            if (!room) continue;
            core_relay_memory_unwatch(memory,CORE_RELAY_OUTPUT_WAIT);
            output=memory->output.data;
            int drained = tls13_drain_h2_input(tls);
            if (drained < 0) {
                if (!protocol_ready) protocol_failure(cfg,&response,1,errno);
                upstream_failed=client_eof=upstream_eof=1; continue;
            }
            if (tls13_uses_h2(tls) || tls13_uses_async_io(tls)) {
                upstream_ready = tls13_has_pending_app(tls) || vless_encryption_has_pending_input(encryption) || core_protocol_pending(stream);
            }
            if (upstream_eof && !core_protocol_drain_pending(stream)) upstream_ready=0;
        }

        if (upstream_ready) {
            if (downstream_direct) {
                size_t got=0; int result=tls13_read_raw(tls,tbuf,receive_read_capacity,&got);
                if (result < 0) { upstream_failed=client_eof=upstream_eof=1; continue; }
                if (result > 0) continue;
                if (!got) {
                    upstream_eof=1;
                    continue;
                }
                if (!received_reply) { received_reply = 1; core_trace_complete(1); }
                memcpy(output+output_length,tbuf,got); output_length+=got;
                continue;
            }

            size_t got = 0;
            int read_rc = downstream_encryption_direct
                              ? vless_encryption_read_raw(
                                    encryption, tbuf, receive_read_capacity, &got)
                              : upstream_read(tls, encryption, stream, tbuf,
                                              receive_read_capacity, &got);
            if (stream && core_protocol_response_started(stream) && waiting_initial_payload) {
                core_deadline_resume(); waiting_initial_payload=waiting_request_fence=0;
            }
            if (stream && core_protocol_response_ready(stream) && !protocol_ready) {
                protocol_ready=1; core_deadline_end(); core_trace_stage(CORE_TRACE_CARRY);
            }
            if (read_rc < 0) {
                if (stream) connection_log_failure(core_protocol_error(stream),NULL,core_connection_error(CORE_TRACE_PROTOCOL,CORE_FAILURE_PROTOCOL,errno));
                else if (!protocol_ready) protocol_failure(cfg,&response,1,errno);
                upstream_failed=client_eof=upstream_eof=1; continue;
            }
            if (read_rc > 0) {
                continue;
            }
            if (!got) {
                if (!trojan && !stream && !protocol_ready) {
                    protocol_failure(cfg,&response,0,0); break;
                }
                if (use_vision && !vision_unpad_complete(&vunpad)) { vc_log_error("connection","truncated Vision response"); break; }
                upstream_eof=1;
                if (tls13_full_close(tls)) {
                    client_eof=1;
                    if (upstream_finish(tls,stream,0)) break;
                }
                continue;
            }
            if (!trojan && !stream && !protocol_ready) {
                if (waiting_initial_payload) { core_deadline_resume(); waiting_initial_payload=0; }
                size_t consumed=0;
                int parsed=vless_consume_response(&response,tbuf,got,&consumed);
                if (parsed < 0) { connection_log_failure("VLESS response read failed","invalid version",core_connection_error(CORE_TRACE_PROTOCOL,CORE_FAILURE_PROTOCOL,EPROTO)); break; }
                got-=consumed;
                if (got) memmove(tbuf,tbuf+consumed,got);
                if (!parsed) continue;
                protocol_ready=1; core_deadline_end(); core_trace_stage(CORE_TRACE_CARRY);
                if (!got) continue;
            }

            if (use_vision) {
                if (allow_raw_vision && tls13_reality_is_raw_direct(tls)) {
                    vision_observe_tls(&vwrap,1,tbuf,got);
                    if (!received_reply) { received_reply = 1; core_trace_complete(1); }
                    memcpy(output+output_length,tbuf,got); output_length+=got;
                    if (!downstream_direct) {
                        downstream_direct = 1;
                        vc_log_warning("connection", "switched to authenticated Vision downstream direct mode for %s:%u",
                                       target_host, (unsigned)target_port);
                    }
                    continue;
                }

                int switch_to_direct = 0;
                if (vision_unpad_is_raw(&vunpad)) {
                    vision_observe_tls(&vwrap,1,tbuf,got);
                    if (!received_reply) { received_reply = 1; core_trace_complete(1); }
                    memcpy(output+output_length,tbuf,got); output_length+=got;
                    continue;
                }
                if (vision_unpad_feed_buffer(&vunpad, tbuf, got, &memory->plain, &switch_to_direct) != 0) {
                    break;
                }
                uint8_t *plain=memory->plain.data; size_t plain_len=memory->plain.length;
                if (plain_len > 0 && !received_reply) { received_reply = 1; core_trace_complete(1); }
                if (plain_len > memory->output.capacity-output_length) break;
                vision_observe_tls(&vwrap,1,plain,plain_len);
                if (plain_len) { memcpy(output+output_length,plain,plain_len); output_length+=plain_len; }
                core_relay_buffer_clear(&memory->plain);

                if (switch_to_direct) {
                    if (encryption != NULL) {
                        downstream_encryption_direct = 1;
                    } else if (allow_raw_vision) {
                        downstream_direct = 1;
                        tls13_mark_raw_direct(tls);
                    }
                }
            } else {
                if (!received_reply) { received_reply = 1; core_trace_complete(1); }
                memcpy(output+output_length,tbuf,got); output_length+=got;
            }
        }
    }

    if (!protocol_ready && core_deadline_active() && !core_deadline_remaining()) {
        core_connection_error_t failure;
        if (!core_trace_error_get(&failure) || failure.kind != CORE_FAILURE_DEADLINE) protocol_failure(cfg,&response,0,ETIMEDOUT);
    }
    if (use_vision) {
        vision_unpad_free(&vunpad);
    }
    if (stream) OPENSSL_cleanse(tbuf,sizeof(tbuf));
    upstream_close(tls, encryption, stream);
    close(cfd);
    return NULL;
}

static void *client_worker(void *arg) {
    core_connection_trace_t trace;
    core_deadline_t deadline;
    if (core_deadline_attach(&deadline) != 0) {
        client_ctx_t *ctx = arg;
        close(ctx->client_fd); OPENSSL_cleanse(ctx,sizeof(*ctx)); free(ctx); release_client_slot();
        return NULL;
    }
    int attached = core_trace_attach(&trace) == 0;
    core_relay_memory_t memory={0};
    uint8_t first_payload[CORE_RELAY_MINIMUM];
    void *result = client_worker_run(arg,&memory,first_payload);
    if (((client_ctx_t *)arg)->cfg.protocol == CORE_PROTOCOL_SHADOWSOCKS || ((client_ctx_t *)arg)->cfg.protocol == CORE_PROTOCOL_VMESS) OPENSSL_cleanse(first_payload,CORE_RELAY_MINIMUM);
    OPENSSL_cleanse(arg,sizeof(client_ctx_t)); free(arg);
    core_relay_memory_clear(&memory);
    if (attached) {
        core_trace_complete(0);
        core_trace_detach();
    }
    release_client_slot();
    core_deadline_detach();
    return result;
}

static void usage(const char *argv0) {
    fprintf(stderr, "Usage: %s (--uri <uri> | --uri-fd <fd> | --connection-fd <fd>) --listen-port <port>\n", argv0);
    fprintf(stderr, "\nOptions:\n");
    fprintf(stderr, "  --uri <uri>              VLESS, VMess, Trojan, Shadowsocks, or SOCKS5 upstream URI\n");
    fprintf(stderr, "  --uri-fd <fd>            Read the URI from a file descriptor\n");
    fprintf(stderr, "  --connection-fd <fd>     Read URI and pre-resolved server IPs from a file descriptor\n");
    fprintf(stderr, "  --inspect-config        Validate --uri-fd and print server endpoints without connecting\n");
    fprintf(stderr, "  --download-server-ips <list> Pre-resolved download-channel addresses\n");
    fprintf(stderr, "  --listen-port <port>     Local SOCKS5 listen port (127.0.0.1)\n");
    fprintf(stderr, "  --connect-timeout-ms <n> Connection budget, 1-300000 ms (default 30000)\n");
    fprintf(stderr, "  --routing <rules>        Optional Proxy, Direct and Block rules\n");
    fprintf(stderr, "  --route-control-port <p> Direct-route controller port\n");
    fprintf(stderr, "  --route-control-socket <path> Direct-route controller Unix socket\n");
    fprintf(stderr, "  --server-ips <list>      Pre-resolved primary-server IPv4/IPv6 addresses\n");
    fprintf(stderr, "  --xray-version <x.y.z>   Xray version reported by vless-core-cli\n");
    fprintf(stderr, "  -h, --help               Show help\n");
    fprintf(stderr, "  -v, --version            Show version\n");
    fprintf(stderr, "  --openssl-patch-status   Show OpenSSL patch status\n");
}

static int read_uri_from_fd(int fd, char out[CORE_URI_MAX_LENGTH + 1]) {
    size_t used = 0;
    for (;;) {
        uint8_t buffer[1024];
        ssize_t count = read(fd, buffer, sizeof(buffer));
        if (count <= 0) {
            OPENSSL_cleanse(buffer,sizeof(buffer));
            if (count < 0 && errno == EINTR) continue;
            if (count < 0) return -1;
            break;
        }
        if ((size_t)count > CORE_URI_MAX_LENGTH - used || memchr(buffer, '\0', (size_t)count) != NULL) {
            OPENSSL_cleanse(buffer,sizeof(buffer)); return -1;
        }
        memcpy(out + used, buffer, (size_t)count);
        OPENSSL_cleanse(buffer,sizeof(buffer));
        used += (size_t)count;
    }
    out[used] = '\0';
    return used > 0 ? 0 : -1;
}

static int read_connection_from_fd(int fd, char uri[CORE_URI_MAX_LENGTH + 1],
                                   char server_ips[SERVER_IP_LIST_MAX_LENGTH + 1]) {
    char input[CORE_URI_MAX_LENGTH + SERVER_IP_LIST_MAX_LENGTH + 3];
    int result=-1;
    size_t used = 0;
    for (;;) {
        ssize_t count = read(fd, input + used, sizeof(input) - 1 - used);
        if (count < 0 && errno == EINTR) continue;
        if (count < 0) goto input_cleanup;
        if (count == 0) break;
        if ((size_t)count > sizeof(input) - 1 - used) goto input_cleanup;
        used += (size_t)count;
        if (used == sizeof(input) - 1) {
            char extra;
            do {
                count = read(fd, &extra, 1);
            } while (count < 0 && errno == EINTR);
            OPENSSL_cleanse(&extra,sizeof(extra));
            if (count != 0) goto input_cleanup;
            break;
        }
    }
    if (used == 0 || memchr(input, '\0', used) != NULL) goto input_cleanup;
    input[used] = '\0';

    char *separator = memchr(input, '\n', used);
    if (separator == NULL || separator == input || separator == input + used - 1 ||
        memchr(separator + 1, '\n', (size_t)((input + used) - (separator + 1))) != NULL ||
        memchr(input, '\r', used) != NULL) {
        goto input_cleanup;
    }

    size_t uri_length = (size_t)(separator - input);
    size_t server_ips_length = (size_t)((input + used) - (separator + 1));
    if (uri_length > CORE_URI_MAX_LENGTH || server_ips_length > SERVER_IP_LIST_MAX_LENGTH) goto input_cleanup;

    memcpy(uri, input, uri_length);
    uri[uri_length] = '\0';
    memcpy(server_ips, separator + 1, server_ips_length);
    server_ips[server_ips_length] = '\0';
    result=0;
input_cleanup:
    OPENSSL_cleanse(input,sizeof(input));
    return result;
}

static const char *tls_mode_startup_label(int allow_insecure) {
    if (allow_insecure) return "insecure";
    const char *v = getenv("VLESS_TLS_MODE");
    if (v == NULL || v[0] == '\0') v = getenv("VLESS_XHTTP_TLS_MODE");
    if (v == NULL || v[0] == '\0') return "strict";
    if (strcmp(v, "insecure") == 0) {
        return "insecure";
    }
    if (strcmp(v, "tofu") == 0) {
        return "tofu";
    }
    return "strict";
}

int main(int argc, char **argv) {
    if (signal(SIGPIPE, SIG_IGN) == SIG_ERR) {
        core_cli_args_scrub(argc,argv);
        vc_log_error("startup", "failed to ignore SIGPIPE: %s", strerror(errno));
        return 1;
    }
    setvbuf(stderr, NULL, _IONBF, 0);

    const char *prog = strrchr(argv[0], '/');
    prog = (prog != NULL) ? (prog + 1) : argv[0];

    char uri_storage[CORE_URI_MAX_LENGTH + 1];
    memset(uri_storage, 0, sizeof(uri_storage));
    char server_ips_storage[SERVER_IP_LIST_MAX_LENGTH + 1];
    memset(server_ips_storage, 0, sizeof(server_ips_storage));
    vless_config_t cfg={0};
    core_cli_args_t arguments;
    char argument_error[160]={0};
    if (core_cli_args_parse(argc,argv,&arguments,argument_error,sizeof(argument_error))) {
        vc_log_error("startup","%s",argument_error); goto startup_failure;
    }
    if (arguments.action && arguments.action != CORE_CLI_INSPECT) {
        core_cli_args_scrub(argc,argv);
        if (arguments.action == CORE_CLI_HELP) usage(prog);
        else if (arguments.action == CORE_CLI_VERSION) printf("vless-core %s (%s)\n",VLESS_CORE_VERSION,VLESS_CORE_COMMIT);
        else printf("%s\n",VLESS_OPENSSL_PATCH_STATUS);
        return 0;
    }
    const char *routing_text=arguments.routing;
    const char *xray_ver=arguments.xray_version ? arguments.xray_version : getenv("XRAY_VER");
    const char *server_ips=arguments.server_ips;
    int listen_port=arguments.listen_port;
    routing_config_init(&g_routing);
    g_connect_timeout_ms=arguments.connect_timeout;
    g_route_control_port=arguments.route_port; g_route_control_socket=arguments.route_socket;
    if (arguments.source == CORE_CLI_URI_ARGUMENT) {
        size_t length=strlen(arguments.uri);
        if (length > CORE_URI_MAX_LENGTH) { vc_log_error("startup","invalid URI: URI is too long"); goto startup_failure; }
        memcpy(uri_storage,arguments.uri,length+1); core_cli_args_scrub(argc,argv);
    }
    if (g_route_control_port > 0 && g_route_control_socket != NULL) {
        vc_log_error("startup","only one route control endpoint may be configured"); goto startup_failure;
    }
    if (g_route_control_socket != NULL) {
        size_t path_length = strlen(g_route_control_socket);
        if (path_length == 0 || path_length >= ROUTING_CONTROL_SOCKET_PATH_MAX ||
            g_route_control_socket[0] != '/') {
            vc_log_error("startup", "invalid route control socket path");
            goto startup_failure;
        }
        for (size_t i = 0; i < path_length; i++) {
            unsigned char c = (unsigned char)g_route_control_socket[i];
            if (c < 0x20 || c == 0x7f) {
                vc_log_error("startup", "invalid route control socket path");
                goto startup_failure;
            }
        }
    }
    if (xray_ver != NULL && tls13_reality_set_xray_version(xray_ver) != 0) {
        vc_log_error("startup", "invalid Xray version (expected x.y.z, each component 0-255)");
        goto startup_failure;
    }

    char routing_err[256] = {0};
    if (routing_config_parse(routing_text, &g_routing, routing_err, sizeof(routing_err)) != 0) {
        vc_log_error("startup", "invalid routing policy: %s", routing_err);
        goto startup_failure;
    }

    if (arguments.source == CORE_CLI_URI_FD || arguments.source == CORE_CLI_CONNECTION_FD) {
        int read_result=arguments.source == CORE_CLI_URI_FD ? read_uri_from_fd(arguments.source_fd,uri_storage) :
            read_connection_from_fd(arguments.source_fd,uri_storage,server_ips_storage);
        close(arguments.source_fd);
        if (read_result) { vc_log_error("startup","failed to read configuration from %s",arguments.source == CORE_CLI_URI_FD ? "--uri-fd" : "--connection-fd"); goto startup_failure; }
        if (arguments.source == CORE_CLI_CONNECTION_FD) server_ips=server_ips_storage;
    }
    char err[256] = {0};
    if (parse_core_uri(uri_storage, &cfg, err, sizeof(err)) != 0) {
        vc_log_error("startup", "invalid URI: %s", err);
        OPENSSL_cleanse(uri_storage,sizeof(uri_storage));
        goto startup_failure;
    }
    OPENSSL_cleanse(uri_storage,sizeof(uri_storage));
    if (arguments.action == CORE_CLI_INSPECT) {
        char output[1024];
        if (core_config_inspect(&cfg,output,sizeof(output),err,sizeof(err))) {
            vc_log_error("startup","configuration inspection failed: %s",err); goto startup_failure;
        }
        OPENSSL_cleanse(&cfg,sizeof(cfg));
        int result=fputs(output,stdout) < 0 || fflush(stdout) != 0;
        OPENSSL_cleanse(output,sizeof(output));
        return result;
    }
    if (arguments.download_server_ips && (!cfg.xhttp_download_settings[0] || strlen(arguments.download_server_ips) > SERVER_IP_LIST_MAX_LENGTH || core_set_download_server_ips(arguments.download_server_ips))) {
        vc_log_error("startup","invalid --download-server-ips or missing downloadSettings"); goto startup_failure;
    }
    if (core_fingerprint_resolve(cfg.fp_mode,&cfg.fp_mode)) {
        vc_log_error("startup","failed to select TLS fingerprint"); goto startup_failure;
    }
    if (server_ips != NULL) {
        if (core_set_server_ips(server_ips) != 0) {
            vc_log_error("startup", "invalid pre-resolved server IP list");
            goto startup_failure;
        }
    }
    OPENSSL_cleanse(server_ips_storage,sizeof(server_ips_storage));

    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) {
        int error_number = errno;
        vc_log_error("startup", "socket failed: %s", strerror(error_number));
        goto startup_failure;
    }

    int one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)listen_port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int error_number = errno;
        vc_log_error("startup", "bind failed: %s", strerror(error_number));
        close(lfd);
        goto startup_failure;
    }

    if (listen(lfd, 128) != 0) {
        int error_number = errno;
        vc_log_error("startup", "listen failed: %s", strerror(error_number));
        close(lfd);
        goto startup_failure;
    }

    if (core_resolver_init() != 0) {
        vc_log_error("startup", "failed to start DNS workers"); close(lfd); goto startup_failure;
    }

    if (cfg.protocol == CORE_PROTOCOL_TROJAN) vc_log_info("core","upstream protocol=trojan");
    if (cfg.protocol == CORE_PROTOCOL_VMESS) vc_log_info("core","upstream protocol=vmess");
    if (cfg.protocol == CORE_PROTOCOL_SHADOWSOCKS) vc_log_info("core","upstream protocol=shadowsocks");
    if (cfg.protocol == CORE_PROTOCOL_SOCKS5) {
        vc_log_info("core", "%s listening on 127.0.0.1:%d (upstream=socks5://%s:%u, auth=%s)",
                    prog,
                    listen_port,
                    cfg.server_host,
                    (unsigned)cfg.server_port,
                    (cfg.socks5_user[0] != '\0' ? "userpass" : "none"));
    } else {
        const char *transport_label = strcmp(cfg.flow, "xtls-rprx-vision") == 0 ? "vision" : "tcp";
        if (cfg.transport_mode == TRANSPORT_XHTTP) {
            transport_label = "xhttp";
        } else if (cfg.transport_mode == TRANSPORT_WS) {
            transport_label = "ws";
        } else if (cfg.transport_mode == TRANSPORT_GRPC) {
            transport_label = "grpc";
        } else if (cfg.transport_mode == TRANSPORT_HTTPUPGRADE) {
            transport_label = "httpupgrade";
        }
        vc_log_info("core", "%s listening on 127.0.0.1:%d (server=%s:%u, sni=%s, security=%s, transport=%s, fp=%s)",
                    prog, listen_port, cfg.server_host, (unsigned)cfg.server_port,
                    cfg.sni, cfg.security, transport_label, cfg.fp_name);
        if ((cfg.transport_mode == TRANSPORT_XHTTP || cfg.transport_mode == TRANSPORT_GRPC) && strcmp(cfg.security, "tls") == 0) {
            vc_log_info(transport_label, "tls_mode=%s", tls_mode_startup_label(cfg.allow_insecure));
        }
    }
    if (g_routing.enabled) {
        vc_log_info("routing", "enabled default=%s bypass_lan=%s rules=%lu",
                    routing_action_name(g_routing.default_action),
                    g_routing.bypass_lan ? "yes" : "no",
                    (unsigned long)g_routing.rule_count);
    }

    uint64_t last_accept_warning = 0;
    int listener_result = 0;
    while (1) {
        int cfd = accept(lfd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR) {
                continue;
            }
            int error_number = errno;
            if (error_number == ECONNABORTED || error_number == EAGAIN || error_number == EWOULDBLOCK) continue;
#ifdef __linux__
            if (error_number == ENETDOWN || error_number == EPROTO || error_number == ENOPROTOOPT ||
                error_number == EHOSTDOWN || error_number == ENONET || error_number == EHOSTUNREACH ||
                error_number == EOPNOTSUPP || error_number == ENETUNREACH) continue;
#endif
            if (error_number == EMFILE || error_number == ENFILE || error_number == ENOBUFS || error_number == ENOMEM) {
                uint64_t now = core_now_ms();
                if (last_accept_warning == 0 || now - last_accept_warning >= 1000) {
                    vc_log_warning("core", "accept temporarily unavailable: %s", strerror(error_number));
                    last_accept_warning = now;
                }
                (void)core_poll(NULL, 0, 100);
                continue;
            }
            vc_log_error("core", "accept failed: %s", strerror(error_number));
            listener_result = 1;
            break;
        }
        core_tune_tcp_socket(cfd);
        if (!acquire_client_slot()) {
            close(cfd);
            continue;
        }

        client_ctx_t *ctx = (client_ctx_t *)calloc(1, sizeof(*ctx));
        if (ctx == NULL) {
            release_client_slot();
            close(cfd);
            continue;
        }
        ctx->client_fd = cfd;
        ctx->cfg = cfg;

        pthread_t th;
        if (pthread_create(&th, NULL, client_worker, ctx) != 0) {
            OPENSSL_cleanse(ctx,sizeof(*ctx)); free(ctx);
            release_client_slot();
            close(cfd);
            continue;
        }
        pthread_detach(th);
    }

    close(lfd);
    OPENSSL_cleanse(&cfg,sizeof(cfg));
    return listener_result;
startup_failure:
    core_cli_args_scrub(argc,argv);
    OPENSSL_cleanse(uri_storage,sizeof(uri_storage)); OPENSSL_cleanse(server_ips_storage,sizeof(server_ips_storage));
    OPENSSL_cleanse(&cfg,sizeof(cfg));
    return 1;
}
