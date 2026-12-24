#define _GNU_SOURCE

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define DEFAULT_GROUP "239.1.1.1"
#define DEFAULT_PORT 5000
#define DEFAULT_MAX_ITERATIONS 10000000U
#define DEFAULT_DURATION_SEC 60U
#define WARMUP_ITERATIONS 100U
#define MAX_NODES 10U
#define WINDOW_SIZE 64U
#define START_DELAY_SECONDS 10U
#define RECEIVE_TIMEOUT_SECONDS 5U
#define PACKET_SIZE 2048U
#define LATENCY_LIMIT_US 200ULL

#define CONFIG_LINE_MAX 512U
#define CONFIG_FILE_MAX (1024U * 1024U)
#define CONFIG_GROUP_MAX 64U
#define CONFIG_IFACE_MAX 64U

typedef struct {
    uint32_t node_id;
    uint32_t node_count;
    char group[CONFIG_GROUP_MAX];
    uint32_t port;
    uint32_t max_iterations;
    char interface_ip[CONFIG_IFACE_MAX];
    uint32_t duration_sec;
    uint32_t crash_test;
} Config;

typedef struct __attribute__((packed)) {
    uint8_t data[PACKET_SIZE];
} Packet;

typedef struct {
    uint32_t sequence;
    uint64_t value;
    uint8_t stop_flag;
    int valid;
} CachedPacket;

_Static_assert(sizeof(Packet) == PACKET_SIZE, "Packet must be 2048 bytes");

static uint64_t now_us(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC_RAW, &ts) != 0) {
        perror("clock_gettime");
        exit(EXIT_FAILURE);
    }
    return (uint64_t)ts.tv_sec * 1000000ULL +
           (uint64_t)ts.tv_nsec / 1000ULL;
}

static uint64_t random_value(uint64_t *state) {
    uint64_t x = *state;
    if (x == 0) x = 0x9E3779B97F4A7C15ULL;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    return x;
}

static void write_u32_be(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)(v >> 24);
    dst[1] = (uint8_t)(v >> 16);
    dst[2] = (uint8_t)(v >> 8);
    dst[3] = (uint8_t)(v);
}

static uint32_t read_u32_be(const uint8_t *src) {
    return ((uint32_t)src[0] << 24) |
           ((uint32_t)src[1] << 16) |
           ((uint32_t)src[2] << 8)  |
           ((uint32_t)src[3]);
}

static void write_u64_be(uint8_t *dst, uint64_t v) {
    for (int i = 0; i < 8; i++) {
        dst[i] = (uint8_t)(v >> ((7 - i) * 8));
    }
}

static uint64_t read_u64_be(const uint8_t *src) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) {
        v = (v << 8) | (uint64_t)src[i];
    }
    return v;
}

static void pack_zero_packet(
    Packet *pkt,
    uint32_t node_id,
    uint32_t sequence,
    uint64_t value,
    uint8_t stop_flag
) {
    memset(pkt->data, 0, sizeof(pkt->data));
    write_u32_be(pkt->data, node_id);
    write_u32_be(pkt->data + 4, sequence);
    write_u64_be(pkt->data + 8, value);
    pkt->data[16] = stop_flag ? 1U : 0U;
}

static void unpack_packet(
    const Packet *pkt,
    uint32_t *node_id,
    uint32_t *sequence,
    uint64_t *value,
    uint8_t *stop_flag
) {
    *node_id = read_u32_be(pkt->data);
    *sequence = read_u32_be(pkt->data + 4);
    *value = read_u64_be(pkt->data + 8);
    *stop_flag = pkt->data[16] ? 1U : 0U;
}

static int compare_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a;
    uint64_t y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

#define HISTOGRAM_BUCKETS 8

static void print_histogram(const uint64_t *latencies, uint32_t count) {
    if (count == 0) {
        printf("\nNo latency samples recorded.\n");
        return;
    }

    static const uint64_t upper_bounds[HISTOGRAM_BUCKETS - 1] = {
        10, 25, 50, 100, 200, 500, 1000
    };
    static const char *labels[HISTOGRAM_BUCKETS] = {
        "<=10", "11-25", "26-50", "51-100",
        "101-200", "201-500", "501-1000", ">1000"
    };

    uint32_t bins[HISTOGRAM_BUCKETS] = {0};
    uint32_t max_bin = 0;

    for (uint32_t i = 0; i < count; i++) {
        uint32_t bin = 0;
        while (bin < HISTOGRAM_BUCKETS - 1 &&
               latencies[i] > upper_bounds[bin]) {
            bin++;
        }
        bins[bin]++;
        if (bins[bin] > max_bin) max_bin = bins[bin];
    }

    printf("\nRound-duration histogram (microseconds)\n");
    printf("Range       Count   Percent  Distribution\n");
    printf("------------------------------------------------\n");

    for (uint32_t i = 0; i < HISTOGRAM_BUCKETS; i++) {
        uint32_t bar_width = 0;
        if (max_bin > 0) {
            bar_width = (uint32_t)(((uint64_t)bins[i] * 40ULL) / max_bin);
        }

        printf("%-10s %7" PRIu32 " %7.2f%%  ",
               labels[i], bins[i],
               100.0 * (double)bins[i] / (double)count);

        for (uint32_t j = 0; j < bar_width; j++) putchar('#');
        putchar('\n');
    }
}

static void die_with_sock(int sock, const char *message) {
    if (sock >= 0) close(sock);
    perror(message);
    exit(EXIT_FAILURE);
}

static int create_multicast_socket(
    const char *group,
    int port,
    const char *interface_ip,
    struct sockaddr_in *destination
) {
    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) die_with_sock(-1, "socket");

    int reuse = 1;
    if (setsockopt(sock, SOL_SOCKET, SO_REUSEADDR,
                   &reuse, sizeof(reuse)) < 0) {
        die_with_sock(sock, "setsockopt(SO_REUSEADDR)");
    }

    int receive_buffer = 4 * 1024 * 1024;
    if (setsockopt(sock, SOL_SOCKET, SO_RCVBUF,
                   &receive_buffer, sizeof(receive_buffer)) < 0) {
        die_with_sock(sock, "setsockopt(SO_RCVBUF)");
    }

    struct timeval timeout = {
        .tv_sec = (time_t)RECEIVE_TIMEOUT_SECONDS,
        .tv_usec = 0
    };
    if (setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO,
                   &timeout, sizeof(timeout)) < 0) {
        die_with_sock(sock, "setsockopt(SO_RCVTIMEO)");
    }

    struct sockaddr_in local;
    memset(&local, 0, sizeof(local));
    local.sin_family = AF_INET;
    local.sin_port = htons((uint16_t)port);
    local.sin_addr.s_addr = htonl(INADDR_ANY);

    if (bind(sock, (struct sockaddr *)&local, sizeof(local)) < 0) {
        die_with_sock(sock, "bind");
    }

    struct ip_mreq membership;
    memset(&membership, 0, sizeof(membership));

    if (inet_pton(AF_INET, group, &membership.imr_multiaddr) != 1) {
        fprintf(stderr, "Invalid multicast group address: %s\n", group);
        close(sock);
        exit(EXIT_FAILURE);
    }

    if (!IN_MULTICAST(ntohl(membership.imr_multiaddr.s_addr))) {
        fprintf(stderr, "%s is not an IPv4 multicast address\n", group);
        close(sock);
        exit(EXIT_FAILURE);
    }

    if (interface_ip != NULL) {
        if (inet_pton(AF_INET, interface_ip,
                      &membership.imr_interface) != 1) {
            fprintf(stderr, "Invalid interface IPv4 address: %s\n",
                    interface_ip);
            close(sock);
            exit(EXIT_FAILURE);
        }
    } else {
        membership.imr_interface.s_addr = htonl(INADDR_ANY);
    }

    if (setsockopt(sock, IPPROTO_IP, IP_ADD_MEMBERSHIP,
                   &membership, sizeof(membership)) < 0) {
        die_with_sock(sock, "setsockopt(IP_ADD_MEMBERSHIP)");
    }

    unsigned char loop = 1;
    if (setsockopt(sock, IPPROTO_IP, IP_MULTICAST_LOOP,
                   &loop, sizeof(loop)) < 0) {
        die_with_sock(sock, "setsockopt(IP_MULTICAST_LOOP)");
    }

    unsigned char ttl = 1;
    if (setsockopt(sock, IPPROTO_IP, IP_MULTICAST_TTL,
                   &ttl, sizeof(ttl)) < 0) {
        die_with_sock(sock, "setsockopt(IP_MULTICAST_TTL)");
    }

    if (interface_ip != NULL) {
        struct in_addr outgoing_interface;
        if (inet_pton(AF_INET, interface_ip, &outgoing_interface) != 1) {
            fprintf(stderr, "Invalid outgoing interface IPv4 address\n");
            close(sock);
            exit(EXIT_FAILURE);
        }

        if (setsockopt(sock, IPPROTO_IP, IP_MULTICAST_IF,
                       &outgoing_interface,
                       sizeof(outgoing_interface)) < 0) {
            die_with_sock(sock, "setsockopt(IP_MULTICAST_IF)");
        }
    }

    memset(destination, 0, sizeof(*destination));
    destination->sin_family = AF_INET;
    destination->sin_port = htons((uint16_t)port);
    destination->sin_addr = membership.imr_multiaddr;

    return sock;
}

static int run_round(
    int sock,
    const struct sockaddr_in *destination,
    uint32_t node_id,
    uint32_t node_count,
    uint32_t sequence,
    uint64_t own_value,
    uint8_t send_stop,
    CachedPacket cache[MAX_NODES][WINDOW_SIZE],
    uint64_t *sum_out,
    uint64_t *latency_out,
    uint8_t *stop_out
) {
    uint8_t received[MAX_NODES] = {0};
    uint64_t values[MAX_NODES] = {0};
    uint32_t received_count = 0;
    uint8_t stop_seen = send_stop ? 1U : 0U;

    Packet outgoing;
    pack_zero_packet(&outgoing, node_id, sequence, own_value, send_stop);

    uint64_t start = now_us();

    ssize_t sent = sendto(
        sock,
        &outgoing,
        sizeof(outgoing),
        0,
        (const struct sockaddr *)destination,
        sizeof(*destination)
    );

    if (sent != (ssize_t)sizeof(outgoing)) {
        if (sent < 0) perror("sendto");
        else fprintf(stderr, "sendto: incomplete datagram\n");
        return -1;
    }

    while (received_count < node_count) {
        for (uint32_t sender = 0; sender < node_count; sender++) {
            CachedPacket *slot = &cache[sender][sequence % WINDOW_SIZE];
            if (!received[sender] && slot->valid &&
                slot->sequence == sequence) {
                received[sender] = 1;
                values[sender] = slot->value;
                if (slot->stop_flag) stop_seen = 1U;
                slot->valid = 0;
                received_count++;
            }
        }

        if (received_count == node_count) break;

        Packet incoming;
        ssize_t bytes = recvfrom(sock, &incoming, sizeof(incoming),
                                 0, NULL, NULL);

        if (bytes < 0) {
            if (errno == EINTR) continue;

            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                fprintf(stderr,
                        "\nTimeout on node %" PRIu32
                        ", round %" PRIu32
                        ": received %" PRIu32 "/%" PRIu32
                        " nodes\n",
                        node_id, sequence, received_count, node_count);
                return -1;
            }

            perror("recvfrom");
            return -1;
        }

        if (bytes != (ssize_t)sizeof(Packet)) continue;

        uint32_t sender = 0;
        uint32_t packet_sequence = 0;
        uint64_t value = 0;
        uint8_t pkt_stop = 0;
        unpack_packet(&incoming, &sender, &packet_sequence, &value, &pkt_stop);

        if (sender >= node_count) continue;
        if (pkt_stop) stop_seen = 1U;
        if (packet_sequence < sequence) continue;

        uint64_t diff = (uint64_t)packet_sequence - (uint64_t)sequence;
        if (diff >= WINDOW_SIZE) {
            fprintf(stderr,
                    "Node %" PRIu32 ": packet window exceeded "
                    "(current=%" PRIu32 ", received=%" PRIu32 ")\n",
                    node_id, sequence, packet_sequence);
            return -1;
        }

        CachedPacket *slot = &cache[sender][packet_sequence % WINDOW_SIZE];

        if (packet_sequence == sequence) {
            if (!received[sender]) {
                received[sender] = 1;
                values[sender] = value;
                received_count++;
            }
        } else {
            if (!slot->valid || slot->sequence < packet_sequence) {
                slot->sequence = packet_sequence;
                slot->value = value;
                slot->stop_flag = pkt_stop;
                slot->valid = 1;
            } else if (pkt_stop) {
                slot->stop_flag = 1U;
            }
        }
    }

    uint64_t sum = 0;
    for (uint32_t i = 0; i < node_count; i++) {
        sum += values[i];
    }

    uint64_t end = now_us();

    *sum_out = sum;
    *latency_out = end - start;
    *stop_out = stop_seen;
    return 0;
}

static int parse_u32_range(
    const char *s,
    unsigned long min_val,
    unsigned long max_val,
    uint32_t *out
) {
    if (s == NULL || *s == '\0') return -1;
    errno = 0;
    char *end = NULL;
    unsigned long val = strtoul(s, &end, 10);
    if (errno != 0 || *end != '\0' || val < min_val || val > max_val) {
        return -1;
    }
    *out = (uint32_t)val;
    return 0;
}

#if defined(__GNUC__)
__attribute__((noinline))
#endif
static void trigger_crash(void) {
    volatile uintptr_t addr = 0;
    volatile int *bad_pointer = (volatile int *)addr;
    *bad_pointer = 42;
}

static void config_defaults(Config *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    cfg->node_id = 0;
    cfg->node_count = 3;
    snprintf(cfg->group, sizeof(cfg->group), "%s", DEFAULT_GROUP);
    cfg->port = DEFAULT_PORT;
    cfg->max_iterations = DEFAULT_MAX_ITERATIONS;
    cfg->interface_ip[0] = '\0';
    cfg->duration_sec = DEFAULT_DURATION_SEC;
    cfg->crash_test = 0;
}

static char *trim_ws(char *s) {
    while (*s != '\0' && isspace((unsigned char)*s)) {
        s++;
    }
    size_t len = strlen(s);
    while (len > 0 && isspace((unsigned char)s[len - 1])) {
        s[--len] = '\0';
    }
    return s;
}

static int parse_bool_flag(const char *s, uint32_t *out) {
    if (s == NULL || out == NULL) return -1;
    if (strcmp(s, "1") == 0 || strcmp(s, "true") == 0 ||
        strcmp(s, "yes") == 0 || strcmp(s, "on") == 0) {
        *out = 1;
        return 0;
    }
    if (strcmp(s, "0") == 0 || strcmp(s, "false") == 0 ||
        strcmp(s, "no") == 0 || strcmp(s, "off") == 0) {
        *out = 0;
        return 0;
    }
    return -1;
}

static int config_validate(
    const Config *cfg,
    char *err,
    size_t err_len
) {
    if (cfg->node_id >= MAX_NODES) {
        if (err != NULL && err_len > 0) snprintf(err, err_len, "node_id out of range (0..9)");
        return -1;
    }
    if (cfg->node_count < 2 || cfg->node_count > MAX_NODES) {
        if (err != NULL && err_len > 0) snprintf(err, err_len, "node_count out of range (2..10)");
        return -1;
    }
    if (cfg->node_id >= cfg->node_count) {
        if (err != NULL && err_len > 0) snprintf(err, err_len, "node_id must be less than node_count");
        return -1;
    }
    if (cfg->port < 1 || cfg->port > 65535U) {
        if (err != NULL && err_len > 0) snprintf(err, err_len, "port out of range (1..65535)");
        return -1;
    }
    if (cfg->max_iterations < 1 || cfg->max_iterations > 10000000U) {
        if (err != NULL && err_len > 0) snprintf(err, err_len, "max_iterations out of range (1..10000000)");
        return -1;
    }
    if (cfg->duration_sec < 1 || cfg->duration_sec > 86400U) {
        if (err != NULL && err_len > 0) snprintf(err, err_len, "duration_sec out of range (1..86400)");
        return -1;
    }
    struct in_addr group_addr;
    if (inet_pton(AF_INET, cfg->group, &group_addr) != 1) {
        if (err != NULL && err_len > 0) snprintf(err, err_len, "invalid multicast group address");
        return -1;
    }
    if (!IN_MULTICAST(ntohl(group_addr.s_addr))) {
        if (err != NULL && err_len > 0) snprintf(err, err_len, "group is not an IPv4 multicast address");
        return -1;
    }
    if (cfg->interface_ip[0] != '\0') {
        struct in_addr iface_addr;
        if (inet_pton(AF_INET, cfg->interface_ip, &iface_addr) != 1) {
            if (err != NULL && err_len > 0) snprintf(err, err_len, "invalid interface_ipv4 address");
            return -1;
        }
    }
    if (cfg->crash_test > 1U) {
        if (err != NULL && err_len > 0) snprintf(err, err_len, "crash_test must be 0 or 1");
        return -1;
    }
    return 0;
}

static int config_parse(
    const char *data,
    size_t len,
    Config *cfg,
    char *err,
    size_t err_len
) {
    if (data == NULL || cfg == NULL) {
        if (err != NULL && err_len > 0) snprintf(err, err_len, "invalid parser arguments");
        return -1;
    }

    Config tmp;
    config_defaults(&tmp);

    size_t pos = 0;
    unsigned line_no = 0;
    char line[CONFIG_LINE_MAX];

    while (pos < len) {
        line_no++;
        size_t start = pos;
        while (pos < len && data[pos] != '\n') pos++;
        size_t end = pos;
        if (pos < len && data[pos] == '\n') pos++;
        if (end > start && data[end - 1] == '\r') end--;
        size_t line_len = end - start;
        if (line_len >= sizeof(line)) {
            if (err != NULL && err_len > 0) {
                snprintf(err, err_len, "line %u: line too long", line_no);
            }
            return -1;
        }
        memcpy(line, data + start, line_len);
        line[line_len] = '\0';
        if (memchr(line, '\0', line_len) != NULL) {
            if (err != NULL && err_len > 0) {
                snprintf(err, err_len, "line %u: NUL byte is not allowed", line_no);
            }
            return -1;
        }

        char *comment = strchr(line, '#');
        if (comment != NULL) *comment = '\0';

        char *s = trim_ws(line);
        if (*s == '\0') continue;

        char *eq = strchr(s, '=');
        if (eq == NULL) {
            if (err != NULL && err_len > 0) {
                snprintf(err, err_len, "line %u: expected key=value", line_no);
            }
            return -1;
        }
        *eq = '\0';
        char *key = trim_ws(s);
        char *val = trim_ws(eq + 1);
        if (*key == '\0') {
            if (err != NULL && err_len > 0) {
                snprintf(err, err_len, "line %u: empty key", line_no);
            }
            return -1;
        }

        if (strcmp(key, "node_id") == 0) {
            if (parse_u32_range(val, 0, MAX_NODES - 1, &tmp.node_id) != 0) {
                if (err != NULL && err_len > 0) snprintf(err, err_len, "line %u: invalid node_id", line_no);
                return -1;
            }
        } else if (strcmp(key, "node_count") == 0) {
            if (parse_u32_range(val, 2, MAX_NODES, &tmp.node_count) != 0) {
                if (err != NULL && err_len > 0) snprintf(err, err_len, "line %u: invalid node_count", line_no);
                return -1;
            }
        } else if (strcmp(key, "group") == 0) {
            size_t vlen = strlen(val);
            if (vlen == 0 || vlen >= sizeof(tmp.group)) {
                if (err != NULL && err_len > 0) snprintf(err, err_len, "line %u: invalid group", line_no);
                return -1;
            }
            memcpy(tmp.group, val, vlen + 1);
        } else if (strcmp(key, "port") == 0) {
            if (parse_u32_range(val, 1, 65535, &tmp.port) != 0) {
                if (err != NULL && err_len > 0) snprintf(err, err_len, "line %u: invalid port", line_no);
                return -1;
            }
        } else if (strcmp(key, "max_iterations") == 0) {
            if (parse_u32_range(val, 1, 10000000, &tmp.max_iterations) != 0) {
                if (err != NULL && err_len > 0) snprintf(err, err_len, "line %u: invalid max_iterations", line_no);
                return -1;
            }
        } else if (strcmp(key, "interface_ipv4") == 0 || strcmp(key, "interface_ip") == 0) {
            size_t vlen = strlen(val);
            if (vlen >= sizeof(tmp.interface_ip)) {
                if (err != NULL && err_len > 0) snprintf(err, err_len, "line %u: interface_ipv4 too long", line_no);
                return -1;
            }
            memcpy(tmp.interface_ip, val, vlen + 1);
        } else if (strcmp(key, "duration_sec") == 0) {
            if (parse_u32_range(val, 1, 86400, &tmp.duration_sec) != 0) {
                if (err != NULL && err_len > 0) snprintf(err, err_len, "line %u: invalid duration_sec", line_no);
                return -1;
            }
        } else if (strcmp(key, "crash_test") == 0 || strcmp(key, "crash") == 0) {
            if (parse_bool_flag(val, &tmp.crash_test) != 0) {
                if (err != NULL && err_len > 0) snprintf(err, err_len, "line %u: invalid crash_test", line_no);
                return -1;
            }
        } else {
            if (err != NULL && err_len > 0) {
                snprintf(err, err_len, "line %u: unknown key '%s'", line_no, key);
            }
            return -1;
        }
    }

    if (config_validate(&tmp, err, err_len) != 0) {
        return -1;
    }
    *cfg = tmp;
    return 0;
}

static int config_load_file(
    const char *path,
    Config *cfg,
    char *err,
    size_t err_len
) {
    if (path == NULL || *path == '\0') {
        if (err != NULL && err_len > 0) snprintf(err, err_len, "empty config path");
        return -1;
    }
    FILE *f = fopen(path, "rb");
    if (f == NULL) {
        if (err != NULL && err_len > 0) {
            snprintf(err, err_len, "cannot open config '%s': %s", path, strerror(errno));
        }
        return -1;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        if (err != NULL && err_len > 0) snprintf(err, err_len, "cannot seek config file");
        fclose(f);
        return -1;
    }
    long size = ftell(f);
    if (size < 0) {
        if (err != NULL && err_len > 0) snprintf(err, err_len, "cannot determine config size");
        fclose(f);
        return -1;
    }
    if ((unsigned long)size > CONFIG_FILE_MAX) {
        if (err != NULL && err_len > 0) snprintf(err, err_len, "config file is too large");
        fclose(f);
        return -1;
    }
    if (fseek(f, 0, SEEK_SET) != 0) {
        if (err != NULL && err_len > 0) snprintf(err, err_len, "cannot rewind config file");
        fclose(f);
        return -1;
    }
    char *buf = malloc((size_t)size + 1U);
    if (buf == NULL) {
        if (err != NULL && err_len > 0) snprintf(err, err_len, "out of memory while reading config");
        fclose(f);
        return -1;
    }
    size_t n = fread(buf, 1, (size_t)size, f);
    int read_error = ferror(f);
    fclose(f);
    if (read_error) {
        if (err != NULL && err_len > 0) snprintf(err, err_len, "cannot read config file");
        free(buf);
        return -1;
    }
    int rc = config_parse(buf, n, cfg, err, err_len);
    free(buf);
    return rc;
}

static void print_usage(const char *program) {
    printf(
        "Usage:\n"
        "  %s <node_id> <node_count> [group] [port] "
        "[max_iterations] [interface_ipv4] [duration_sec]\n"
        "  %s --config <file> [node_id node_count ...]\n"
        "  %s <config_file>\n\n"
        "Options:\n"
        "  -c, --config <file>   read parameters from file (CLI arguments override)\n"
        "  --crash               call trigger_crash() for core dump demonstration\n\n"
        "Config keys:\n"
        "  node_id, node_count, group, port, max_iterations,\n"
        "  interface_ipv4, duration_sec, crash_test\n\n"
        "Example (3 nodes, 600 seconds):\n"
        "  %s 0 3 239.1.1.1 5000 10000000 192.168.1.10 600\n",
        program, program, program, program
    );
}

#ifndef MULT_NO_MAIN
int main(int argc, char **argv) {
    Config cfg;
    config_defaults(&cfg);

    const char *config_path = NULL;
    int crash_requested = 0;
    char *pos[16];
    int npos = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-c") == 0 || strcmp(argv[i], "--config") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Missing value for %s\n", argv[i]);
                return EXIT_FAILURE;
            }
            config_path = argv[++i];
        } else if (strncmp(argv[i], "--config=", 9) == 0) {
            config_path = argv[i] + 9;
        } else if (strcmp(argv[i], "--crash") == 0) {
            crash_requested = 1;
        } else {
            if (npos >= (int)(sizeof(pos) / sizeof(pos[0]))) {
                print_usage(argv[0]);
                return EXIT_FAILURE;
            }
            pos[npos++] = argv[i];
        }
    }

    if (config_path == NULL && npos == 1) {
        uint32_t dummy = 0;
        if (parse_u32_range(pos[0], 0, MAX_NODES - 1, &dummy) != 0) {
            config_path = pos[0];
            npos = 0;
        }
    }

    if (config_path != NULL) {
        char err[256];
        if (config_load_file(config_path, &cfg, err, sizeof(err)) != 0) {
            fprintf(stderr, "Config error: %s\n", err);
            return EXIT_FAILURE;
        }
    }

    if (npos > 0) {
        if (npos < 2 || npos > 7) {
            print_usage(argv[0]);
            return EXIT_FAILURE;
        }
        if (parse_u32_range(pos[0], 0, MAX_NODES - 1, &cfg.node_id) != 0) {
            fprintf(stderr, "Invalid node_id (allowed: 0..9)\n");
            return EXIT_FAILURE;
        }
        if (parse_u32_range(pos[1], 2, MAX_NODES, &cfg.node_count) != 0) {
            fprintf(stderr, "Invalid node_count or node_id\n");
            return EXIT_FAILURE;
        }
        if (npos >= 3) {
            size_t vlen = strlen(pos[2]);
            if (vlen == 0 || vlen >= sizeof(cfg.group)) {
                fprintf(stderr, "Invalid multicast group\n");
                return EXIT_FAILURE;
            }
            memcpy(cfg.group, pos[2], vlen + 1);
        }
        if (npos >= 4 && parse_u32_range(pos[3], 1, 65535, &cfg.port) != 0) {
            fprintf(stderr, "Invalid UDP port\n");
            return EXIT_FAILURE;
        }
        if (npos >= 5 &&
            parse_u32_range(pos[4], 1, 10000000, &cfg.max_iterations) != 0) {
            fprintf(stderr, "Invalid max_iterations count\n");
            return EXIT_FAILURE;
        }
        if (npos >= 6) {
            size_t vlen = strlen(pos[5]);
            if (vlen >= sizeof(cfg.interface_ip)) {
                fprintf(stderr, "Invalid interface IPv4 address\n");
                return EXIT_FAILURE;
            }
            memcpy(cfg.interface_ip, pos[5], vlen + 1);
        }
        if (npos >= 7 &&
            parse_u32_range(pos[6], 1, 86400, &cfg.duration_sec) != 0) {
            fprintf(stderr, "Invalid duration_sec (allowed: 1..86400)\n");
            return EXIT_FAILURE;
        }
    } else if (config_path == NULL && !crash_requested) {
        print_usage(argv[0]);
        return EXIT_FAILURE;
    }

    if (crash_requested) {
        cfg.crash_test = 1;
    }

    {
        char err[256];
        if (config_validate(&cfg, err, sizeof(err)) != 0) {
            fprintf(stderr, "Config error: %s\n", err);
            return EXIT_FAILURE;
        }
    }

    uint32_t node_id = cfg.node_id;
    uint32_t node_count = cfg.node_count;
    uint32_t port = cfg.port;
    uint32_t max_iterations = cfg.max_iterations;
    uint32_t duration_sec = cfg.duration_sec;
    const char *group = cfg.group;
    const char *interface_ip =
        cfg.interface_ip[0] != '\0' ? cfg.interface_ip : NULL;

    if (cfg.crash_test) {
        fprintf(stderr, "Crash test: calling trigger_crash()...\n");
        fflush(stderr);
        trigger_crash();
    }

    struct sockaddr_in destination;
    int sock = create_multicast_socket(
        group, (int)port, interface_ip, &destination
    );

    printf("\nUDP Multicast node\n");
    printf("------------------\n");
    printf("Node ID:      %" PRIu32 "\n", node_id);
    printf("Node count:   %" PRIu32 "\n", node_count);
    printf("Group:        %s:%" PRIu32 "\n", group, port);
    printf("Packet size:  %zu bytes (zero-filled payload)\n", sizeof(Packet));
    printf("Limit target: <= %" PRIu64 " us per round\n", (uint64_t)LATENCY_LIMIT_US);
    printf("Warmup:       %" PRIu32 " rounds\n", WARMUP_ITERATIONS);
    printf("Max iters:    %" PRIu32 " rounds\n", max_iterations);
    printf("Duration:     %" PRIu32 " seconds\n", duration_sec);
    printf("Start delay:  %" PRIu32 " seconds\n", START_DELAY_SECONDS);
    if (interface_ip != NULL) {
        printf("Interface:    %s\n", interface_ip);
    }

    CachedPacket cache[MAX_NODES][WINDOW_SIZE] = {{{0}}};

    printf("\nSocket ready. Start all other nodes now.\n");
    printf("Benchmark starts in %" PRIu32 " seconds...\n",
           START_DELAY_SECONDS);
    sleep(START_DELAY_SECONDS);

    uint64_t rng_state =
        0x9E3779B97F4A7C15ULL ^
        ((uint64_t)node_id + 1ULL) * 0xD1B54A32D192ED03ULL;
    if (rng_state == 0) rng_state = 1;

    uint64_t result = 0;
    uint64_t latency = 0;
    uint8_t stop_seen = 0;

    printf("Warmup started...\n");

    for (uint32_t i = 0; i < WARMUP_ITERATIONS; i++) {
        uint64_t value = random_value(&rng_state);

        if (run_round(sock, &destination, node_id, node_count,
                      i, value, 0, cache, &result, &latency, &stop_seen) != 0) {
            fprintf(stderr, "Warmup failed at round %" PRIu32 "\n", i);
            close(sock);
            return EXIT_FAILURE;
        }
    }

    uint64_t *latencies = calloc(max_iterations, sizeof(*latencies));
    if (latencies == NULL) {
        perror("calloc");
        close(sock);
        return EXIT_FAILURE;
    }

    printf("Warmup completed. Benchmark started for %" PRIu32 " s...\n",
           duration_sec);

    uint64_t duration_us = (uint64_t)duration_sec * 1000000ULL;
    uint64_t bench_start = now_us();
    uint64_t total = 0;
    uint32_t recorded = 0;
    uint32_t over_limit = 0;
    stop_seen = 0;

    for (uint32_t i = 0; i < max_iterations; i++) {
        uint8_t local_stop = 0;
        if (now_us() - bench_start >= duration_us || i + 1U == max_iterations) {
            local_stop = 1U;
        }

        uint64_t value = random_value(&rng_state);
        uint32_t sequence = WARMUP_ITERATIONS + i;

        if (run_round(sock, &destination, node_id, node_count,
                      sequence, value, local_stop, cache,
                      &result, &latency, &stop_seen) != 0) {
            fprintf(stderr,
                    "Benchmark failed at round %" PRIu32 "\n",
                    sequence);
            free(latencies);
            close(sock);
            return EXIT_FAILURE;
        }

        if (latency > LATENCY_LIMIT_US) {
            over_limit++;
        }

        latencies[recorded] = latency;
        total += latency;
        recorded++;

        if (stop_seen || local_stop) {
            break;
        }
    }

    if (recorded == 0) {
        fprintf(stderr, "No rounds completed within %" PRIu32 " seconds\n",
                duration_sec);
        free(latencies);
        close(sock);
        return EXIT_FAILURE;
    }

    qsort(latencies, recorded, sizeof(*latencies), compare_u64);

    uint64_t min = latencies[0];
    uint64_t max = latencies[recorded - 1];

    double median;
    if (recorded % 2 == 0) {
        median = ((double)latencies[recorded / 2 - 1] +
                  (double)latencies[recorded / 2]) / 2.0;
    } else {
        median = (double)latencies[recorded / 2];
    }

    uint64_t p95_index = ((uint64_t)recorded * 95ULL + 99ULL) / 100ULL - 1ULL;
    uint64_t p99_index = ((uint64_t)recorded * 99ULL + 99ULL) / 100ULL - 1ULL;
    uint64_t p95 = latencies[p95_index];
    uint64_t p99 = latencies[p99_index];
    double average = (double)total / (double)recorded;
    double over_pct = 100.0 * (double)over_limit / (double)recorded;

    printf("\nResults for node %" PRIu32 " (%" PRIu32 " rounds)\n",
           node_id, recorded);
    printf("---------------------------------------\n");
    printf("Average:       %.2f us\n", average);
    printf("Median:        %.2f us\n", median);
    printf("P95:           %" PRIu64 " us\n", p95);
    printf("P99:           %" PRIu64 " us\n", p99);
    printf("Min:           %" PRIu64 " us\n", min);
    printf("Max:           %" PRIu64 " us\n", max);
    printf("Over 200 us:   %" PRIu32 " (%.2f%%)\n", over_limit, over_pct);
    printf("Last sum:      %" PRIu64 "\n", result);
    printf("200 us limit:  %s\n",
           over_limit == 0 ? "PASS (all <= 200 us)" : "FAIL");

    print_histogram(latencies, recorded);

    free(latencies);
    close(sock);
    return EXIT_SUCCESS;
}
#endif
