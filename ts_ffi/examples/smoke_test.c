/*
 * Checks the C library without a tailnet: it starts a device whose control server never answers.
 * `make check` runs it.
 */

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "tailscale.h"

#define CHECK(cond)                                                      \
    do {                                                                 \
        if (!(cond)) {                                                   \
            fprintf(stderr, "line %d: failed: %s\n", __LINE__, #cond);   \
            exit(EXIT_FAILURE);                                          \
        }                                                                \
    } while (0)

static void addresses(void) {
    struct ts_sockaddr addr = {0};

    CHECK(ts_parse_sockaddr("100.64.0.1:80", &addr) >= 0);
    CHECK(addr.sa_family == TS_AF_INET);
    CHECK(ts_parse_ip("fd7a:115c:a1e0::1", &addr) >= 0);
    CHECK(addr.sa_family == TS_AF_INET6);
    char text[INET6_ADDRSTRLEN] = {0};
    CHECK(inet_ntop(AF_INET6, &addr.sa_data.sockaddr_in6.sin6_addr, text, sizeof(text)));
    CHECK(strcmp(text, "fd7a:115c:a1e0::1") == 0);
    CHECK(ts_parse_sockaddr("no address", &addr) < 0);
}

static void key_file(void) {
    char dir[] = "/tmp/ts_ffi_smoke_XXXXXX";
    char path[64];
    struct ts_persisted_key_state created = {0}, loaded = {0}, zero = {0};

    CHECK(mkdtemp(dir));
    snprintf(path, sizeof(path), "%s/keys.json", dir);

    CHECK(ts_load_key_file(path, true, &created) >= 0);
    CHECK(memcmp(&created, &zero, sizeof(zero)) != 0);
    CHECK(ts_load_key_file(path, false, &loaded) >= 0);
    CHECK(memcmp(&created, &loaded, sizeof(loaded)) == 0);

    CHECK(unlink(path) == 0);
    CHECK(rmdir(dir) == 0);
}

static void offline_device(void) {
    /* This socket accepts connections and never answers them. */
    int control = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t addr_len = sizeof(addr);
    CHECK(control >= 0);
    CHECK(bind(control, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    CHECK(listen(control, 8) == 0);
    CHECK(getsockname(control, (struct sockaddr *)&addr, &addr_len) == 0);

    char url[64];
    snprintf(url, sizeof(url), "http://127.0.0.1:%d", ntohs(addr.sin_port));
    struct ts_config config = {
        .control_server_url = url,
        .hostname = "smoke-test",
        .peerapi_port = 41641,
    };

    struct ts_device *dev = ts_init(&config, NULL);
    CHECK(dev);

    char *metrics = ts_metrics(dev);
    CHECK(metrics);
    CHECK(strstr(metrics, "# TYPE "));
    ts_string_free(metrics);

    struct ts_sockaddr any = {0};
    CHECK(ts_parse_sockaddr("0.0.0.0:8080", &any) >= 0);
    struct ts_tcp_listener *listener = ts_tcp_listen(dev, &any);
    CHECK(listener);
    CHECK(ts_tcp_listener_local_addr(listener).sa_family == TS_AF_INET);
    ts_tcp_close_listener(listener);

    /* It cannot return a listener, so it must not report one. */
    struct ts_serve_config serve = {.name = "a.b.ts.net", .port = 443, .kind = Accept};
    CHECK(ts_listen_tls(dev, &serve) == -1);

    ts_deinit(dev);
    close(control);
}

int main(void) {
    addresses();
    key_file();
    offline_device();
    puts("ok");
    return EXIT_SUCCESS;
}
