#define MULT_NO_MAIN
#include "mult.c"

#include <inttypes.h>

static uint64_t fuzz_rng_state = 0x123456789ABCDEF0ULL;

static uint32_t fuzz_rnd(void) {
    uint64_t x = fuzz_rng_state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    fuzz_rng_state = x;
    return (uint32_t)(x >> 32);
}

static const char *seed_corpus[] = {
    "node_id=0\nnode_count=3\ngroup=239.1.1.1\nport=5000\n"
    "max_iterations=10000000\ninterface_ipv4=192.168.1.10\n"
    "duration_sec=600\ncrash_test=0\n",
    "# comment\nnode_id = 1\nnode_count = 3\ngroup = 239.1.1.1\n"
    "port = 5000\nmax_iterations = 10000000\n"
    "interface_ipv4 = 192.168.1.11\nduration_sec = 600\n",
    "\r\nnode_id=2\r\nnode_count=10\r\ngroup=239.255.255.250\r\n"
    "port=65535\r\nmax_iterations=1\r\ninterface_ipv4=0.0.0.0\r\n"
    "duration_sec=86400\r\n",
    "node_id=9\nnode_count=2\n",
    "group=239.1.1.1\n",
    "",
    "node_id=0\nnode_count=3\ncrash_test=true\n",
    "node_id=-1\nnode_count=999999999999999999999\n",
    "node_id=1\nnode_count=3\nunknown_key=1\n",
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
};

#define FUZZ_BUF_MAX 4096U

static int run_one(const char *data, size_t len, unsigned long *accepted, unsigned long *rejected) {
    Config cfg;
    char err[256];
    err[0] = '\0';
    int rc = config_parse(data, len, &cfg, err, sizeof(err));
    if (rc == 0) {
        (*accepted)++;
        return 0;
    }
    if (rc == -1) {
        (*rejected)++;
        return 0;
    }
    fprintf(stderr, "config_parse returned unexpected code %d\n", rc);
    return -1;
}

int main(int argc, char **argv) {
    unsigned long iterations = 1000000UL;
    if (argc >= 2) {
        char *end = NULL;
        errno = 0;
        unsigned long value = strtoul(argv[1], &end, 10);
        if (errno != 0 || end == argv[1] || *end != '\0' || value < 1) {
            fprintf(stderr, "Usage: %s [iterations]\n", argv[0]);
            return EXIT_FAILURE;
        }
        iterations = value;
    }

    unsigned long accepted = 0;
    unsigned long rejected = 0;
    const size_t seed_count = sizeof(seed_corpus) / sizeof(seed_corpus[0]);
    char buf[FUZZ_BUF_MAX];

    for (size_t i = 0; i < seed_count; i++) {
        if (run_one(seed_corpus[i], strlen(seed_corpus[i]), &accepted, &rejected) != 0) {
            return EXIT_FAILURE;
        }
    }

    for (unsigned long iter = 0; iter < iterations; iter++) {
        size_t len = 0;
        if ((fuzz_rnd() % 10U) == 0U) {
            len = 1U + (fuzz_rnd() % 256U);
            for (size_t i = 0; i < len; i++) {
                buf[i] = (char)(fuzz_rnd() % 256U);
            }
        } else {
            size_t si = fuzz_rnd() % seed_count;
            const char *seed = seed_corpus[si];
            len = strlen(seed);
            if (len >= sizeof(buf)) len = sizeof(buf) - 1;
            memcpy(buf, seed, len);
            unsigned mutations = 1U + (fuzz_rnd() % 12U);
            for (unsigned m = 0; m < mutations; m++) {
                uint32_t op = fuzz_rnd() % 6U;
                if (op == 0U && len > 0) {
                    size_t pos = fuzz_rnd() % len;
                    buf[pos] ^= (char)(1U << (fuzz_rnd() % 8U));
                } else if (op == 1U && len > 0) {
                    size_t pos = fuzz_rnd() % len;
                    buf[pos] = (char)(fuzz_rnd() % 256U);
                } else if (op == 2U && len + 1U < sizeof(buf)) {
                    size_t pos = fuzz_rnd() % (len + 1U);
                    memmove(buf + pos + 1U, buf + pos, len - pos);
                    buf[pos] = (char)(fuzz_rnd() % 256U);
                    len++;
                } else if (op == 3U && len > 0) {
                    size_t pos = fuzz_rnd() % len;
                    memmove(buf + pos, buf + pos + 1U, len - pos - 1U);
                    len--;
                } else if (op == 4U && len > 0) {
                    size_t src = fuzz_rnd() % len;
                    size_t n = 1U + (fuzz_rnd() % (len - src));
                    if (len + n < sizeof(buf)) {
                        memcpy(buf + len, buf + src, n);
                        len += n;
                    }
                } else if (op == 5U) {
                    size_t add = 1U + (fuzz_rnd() % 16U);
                    if (len + add < sizeof(buf)) {
                        for (size_t i = 0; i < add; i++) {
                            buf[len++] = (char)(fuzz_rnd() % 256U);
                        }
                    }
                }
            }
        }
        buf[len] = '\0';
        if (run_one(buf, len, &accepted, &rejected) != 0) {
            return EXIT_FAILURE;
        }
    }

    printf("fuzz_config: iterations=%lu accepted=%lu rejected=%lu crashes=0\n",
           iterations, accepted, rejected);
    return EXIT_SUCCESS;
}
