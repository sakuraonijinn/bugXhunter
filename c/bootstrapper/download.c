// Download frida-server from the operator's server.
//
// Usage: download <host> <port> <token-file> <sha256> [--tls-ca file] [--insecure-http]
//
// The auth token is read from a protected file (never argv), TLS with peer
// verification is the default, and the body is hashed *as it streams* before
// being published. HTTP response headers are never included in the hash.

#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <ctype.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>   /* struct timeval for SO_RCVTIMEO/SO_SNDTIMEO */
#include <netdb.h>
#include <openssl/sha.h>
#include <openssl/ssl.h>
#include <openssl/err.h>

#define SHA256_HEX_LEN (SHA256_DIGEST_LENGTH * 2)
#define MAX_DOWNLOAD (64u * 1024u * 1024u)
#define HEADER_MAX 16384u
#define DEST_PATH "/data/local/tmp/frida-server"
#define TMP_PATH "/data/local/tmp/frida-server.download"

static int read_token_file(const char *path, char *out, size_t cap) {
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) return -1;
    ssize_t n = read(fd, out, cap - 1);
    close(fd);
    if (n <= 0) return -1;
    out[n] = '\0';
    while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == '\r')) out[--n] = '\0';
    if (n < 8) return -1;
    return 0;
}

static int is_loopback(const char *host) {
    return strcmp(host, "127.0.0.1") == 0 || strcmp(host, "localhost") == 0 ||
           strcmp(host, "::1") == 0;
}

static ssize_t sock_read(SSL *ssl, int fd, void *buf, size_t len) {
    return ssl ? SSL_read(ssl, buf, (int)len) : read(fd, buf, len);
}

static ssize_t sock_write(SSL *ssl, int fd, const void *buf, size_t len) {
    return ssl ? SSL_write(ssl, buf, (int)len) : write(fd, buf, len);
}

static void hex_digest(const unsigned char *digest, char *hex) {
    for (int i = 0; i < SHA256_DIGEST_LENGTH; i++)
        snprintf(hex + i * 2, 3, "%02x", digest[i]);
}

int download_frida_server(const char *host, const char *port,
                          const char *token_file, const char *expected_sha256,
                          const char *ca_file, int allow_http) {
    char token[256];
    if (read_token_file(token_file, token, sizeof(token)) != 0) {
        fprintf(stderr, "could not read a valid auth token from %s\n", token_file);
        return -1;
    }
    int tls = !allow_http;
    if (!tls && !is_loopback(host)) {
        fprintf(stderr, "refusing plaintext download to a non-loopback host\n");
        return -1;
    }

    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &res) != 0) {
        perror("getaddrinfo");
        return -1;
    }
    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0 || connect(fd, res->ai_addr, res->ai_addrlen) < 0) {
        perror("connect");
        if (fd >= 0) close(fd);
        freeaddrinfo(res);
        return -1;
    }
    freeaddrinfo(res);
    /* A stalled peer must not hang the bootstrapper indefinitely. 60s is
     * generous for a gadget download but finite for a headless operator. */
    struct timeval tv = { .tv_sec = 60, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    if (tls) {
        ctx = SSL_CTX_new(TLS_client_method());
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
        if (ca_file && !SSL_CTX_load_verify_locations(ctx, ca_file, NULL)) {
            fprintf(stderr, "could not load CA file %s\n", ca_file);
            SSL_CTX_free(ctx); close(fd); return -1;
        }
        if (!ca_file && !SSL_CTX_set_default_verify_paths(ctx)) {
            fprintf(stderr, "no default CA bundle; pass --tls-ca\n");
            SSL_CTX_free(ctx); close(fd); return -1;
        }
        ssl = SSL_new(ctx);
        SSL_set_fd(ssl, fd);
        SSL_set_tlsext_host_name(ssl, host);   // SNI
        SSL_set1_host(ssl, host);              // hostname verification
        if (SSL_connect(ssl) != 1 ||
            SSL_get_verify_result(ssl) != X509_V_OK) {
            fprintf(stderr, "TLS handshake/certificate verification failed\n");
            ERR_print_errors_fp(stderr);
            SSL_free(ssl); SSL_CTX_free(ctx); close(fd); return -1;
        }
    }

    size_t req_len = strlen(host) + strlen(port) + strlen(token) + 256;
    char *request = malloc(req_len);
    if (!request) {
        if (ssl) SSL_free(ssl);
        if (ctx) SSL_CTX_free(ctx);
        close(fd);
        return -1;
    }
    int n = snprintf(request, req_len,
        "GET /frida-server/arm64 HTTP/1.1\r\n"
        "Host: %s:%s\r\n"
        "X-Auth-Token: %s\r\n"
        "Connection: close\r\n\r\n", host, port, token);
    int rc = -1;
    if (n < 0 || (size_t)n >= req_len ||
        sock_write(ssl, fd, request, (size_t)n) != (ssize_t)n) {
        fprintf(stderr, "could not send request\n");
        goto done;
    }

    unsigned char header[HEADER_MAX];
    size_t hlen = 0;
    ssize_t got;
    while (hlen < sizeof(header)) {
        got = sock_read(ssl, fd, header + hlen, sizeof(header) - hlen);
        if (got <= 0) break;
        hlen += (size_t)got;
        if (memmem(header, hlen, "\r\n\r\n", 4)) break;
    }
    unsigned char *end = hlen ? memmem(header, hlen, "\r\n\r\n", 4) : NULL;
    if (!end) { fprintf(stderr, "no HTTP response headers\n"); goto done; }
    if (hlen < 12 || memcmp(header, "HTTP/", 5) != 0 ||
        memcmp(header + 9, "200", 3) != 0) {
        fprintf(stderr, "server did not return 200\n");
        goto done;
    }

    size_t body_off = (size_t)(end + 4 - header);
    size_t declared = 0;
    unsigned char *cl = memmem(header, body_off, "Content-Length:", 15);
    if (cl) {
        declared = strtoul((const char *)(cl + 15), NULL, 10);
        if (declared > MAX_DOWNLOAD) { fprintf(stderr, "body too large\n"); goto done; }
    }

    int out = open(TMP_PATH, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    if (out < 0) { perror("open temp"); goto done; }
    SHA256_CTX sha;
    SHA256_Init(&sha);
    unsigned char buf[8192];
    size_t total = body_off < hlen ? hlen - body_off : 0;
    if (total) {
        SHA256_Update(&sha, header + body_off, total);
        if (write(out, header + body_off, total) != (ssize_t)total) goto close_out;
    }
    while (total < MAX_DOWNLOAD && (got = sock_read(ssl, fd, buf, sizeof(buf))) > 0) {
        size_t take = (size_t)got;
        if (total + take > MAX_DOWNLOAD) take = MAX_DOWNLOAD - total;
        SHA256_Update(&sha, buf, take);
        size_t off = 0;
        while (off < take) {
            ssize_t w = write(out, buf + off, take - off);
            if (w <= 0) goto close_out;
            off += (size_t)w;
        }
        total += take;
    }
    if (close(out) != 0) goto done;

    if (declared && total != declared) {
        fprintf(stderr, "truncated download: got %zu of %zu bytes\n", total, declared);
        unlink(TMP_PATH);
        goto done;
    }
    unsigned char digest[SHA256_DIGEST_LENGTH];
    SHA256_Final(digest, &sha);
    char hex[SHA256_HEX_LEN + 1];
    hex_digest(digest, hex);
    if (strcasecmp(hex, expected_sha256) != 0) {
        fprintf(stderr, "SHA-256 mismatch! expected %s, got %s\n", expected_sha256, hex);
        unlink(TMP_PATH);
        goto done;
    }
    if (chmod(TMP_PATH, 0755) != 0 || rename(TMP_PATH, DEST_PATH) != 0) {
        unlink(TMP_PATH);
        goto done;
    }
    printf("frida-server verified (%zu bytes, SHA-256 %s)\n", total, hex);
    rc = 0;
    goto done;

close_out:
    close(out);
    unlink(TMP_PATH);
done:
    free(request);
    if (ssl) SSL_free(ssl);
    if (ctx) SSL_CTX_free(ctx);
    close(fd);
    return rc;
}

int main(int argc, char *argv[]) {
    const char *ca = getenv("SSL_CERT_FILE");
    int allow_http = 0;
    if (argc < 5) {
        fprintf(stderr, "usage: %s <host> <port> <token-file> <sha256> "
                        "[--tls-ca file] [--insecure-http]\n", argv[0]);
        return 2;
    }
    for (int i = 5; i < argc; i++) {
        if (strcmp(argv[i], "--tls-ca") == 0 && i + 1 < argc) ca = argv[++i];
        else if (strcmp(argv[i], "--insecure-http") == 0) allow_http = 1;
        else { fprintf(stderr, "unknown arg: %s\n", argv[i]); return 2; }
    }
    return download_frida_server(argv[1], argv[2], argv[3], argv[4], ca, allow_http) == 0 ? 0 : 1;
}
