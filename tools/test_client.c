/* A test client for the server, speaking the same protocol and encryption as the game (src/netplay_proto.h, netplay_crypto.h).
     test-client smoke [host] [port]                 two players, a wrong password, a pose relayed with its sender, save chunks
                                                     merged (only changes sent), a late joiner, ping, leave
     test-client peer LOBBY PASSWORD MAP [seconds] [host] [port]   a stand-in player in MAP (the game's map name, as its log
                                                     says): joins, sends a still pose at the tick while anyone shares the map,
                                                     and says what it hears (who joins, its audience, how many poses, where).
                                                     TEST_CLIENT_FOLLOW=1: its pose is the last one it heard, 1.5 m aside, and
                                                     the animations it hears are sent back as its own (a puppet that follows
                                                     and moves as the game's own Link), wearing what it hears they wear. Their
                                                     gear is printed as heard; stdin (not on Windows), a line each, gives it
                                                     its own instead: "off KIND", "on KIND NAME" (an equip slot kind and its
                                                     actor), "age 0|1"; "copy" theirs again from their next change
     test-client flags LOBBY PASSWORD SYNC_BIN [bit...] [-- host port]   the save's shared flags (the game's netplay/sync.bin):
                                                     joins, sends the list's digest and a page for each bit given (an index in
                                                     the list: its Bools, then its keys, then its quests' step bits), then for 5 s says the lobby's merged
                                                     pages (how many flags each holds) */
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET Sock;
#define sock_close closesocket
#define poll WSAPoll
#else
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
typedef int Sock;
#define sock_close close
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/netplay_proto.h"
#include "../src/netplay_crypto.h"

typedef struct {
    Sock fd;
    NpSession ses;
    uint8_t in[2 + NP_SEALED_MAX];
    size_t in_n;
    uint8_t id;
} Client;

static const char *host = "127.0.0.1", *port = "27620";

static void die(const char *what) {
    fprintf(stderr, "FAIL: %s\n", what);
    exit(1);
}
#define CHECK(c, what) do { if (!(c)) die(what); } while (0)

static long long now_ms(void) {
#ifdef _WIN32
    return (long long)GetTickCount64();
#else
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (long long)t.tv_sec * 1000 + t.tv_nsec / 1000000;
#endif
}

static void send_raw(Client *c, const uint8_t *p, size_t n) {
    while (n) {
        const long w = (long)send(c->fd, (const char *)p, (int)n, 0);
        CHECK(w > 0, "send");
        p += w, n -= (size_t)w;
    }
}
static void send_frame(Client *c, uint8_t type, const void *p, size_t n) {
    uint8_t buf[2 + NP_SEALED_MAX];
    send_raw(c, buf, np_seal(&c->ses.tx, buf, type, p, n, NULL, 0));
}

/* the next frame within ms: 1 and its type and payload (in c->in, good until the next call); 0 none in time */
static uint8_t frame_buf[NP_MAX_PAYLOAD];
static int recv_frame(Client *c, int ms, uint8_t *type, uint8_t **payload, size_t *size) {
    const long long until = now_ms() + ms;
    for (;;) {
        if (c->in_n >= 2) {
            const size_t n = c->in[0] | (size_t)c->in[1] << 8;
            CHECK(n <= NP_SEALED_MAX, "a frame too large");
            if (c->in_n >= 2 + n) {
                uint8_t *pl;
                CHECK(np_open(&c->ses.rx, c->in, c->in + 2, n, type, &pl, size), "a frame that does not open");
                memcpy(frame_buf, pl, *size);
                memmove(c->in, c->in + 2 + n, c->in_n - 2 - n);
                c->in_n -= 2 + n;
                *payload = frame_buf;
                return 1;
            }
        }
        const long long left = until - now_ms();
        if (left <= 0) return 0;
        struct pollfd pf = {c->fd, POLLIN, 0};
        if (poll(&pf, 1, (int)left) <= 0) continue;
        const long r = (long)recv(c->fd, (char *)c->in + c->in_n, (int)(sizeof c->in - c->in_n), 0);
        CHECK(r > 0, "the server closed the connection");
        c->in_n += (size_t)r;
    }
}

static void connect_to(Client *c) {
    memset(c, 0, sizeof *c);
    struct addrinfo hints, *res;
    memset(&hints, 0, sizeof hints);
    hints.ai_socktype = SOCK_STREAM;
    CHECK(!getaddrinfo(host, port, &hints, &res), "resolve");
    c->fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    CHECK(c->fd >= 0 && !connect(c->fd, res->ai_addr, (int)res->ai_addrlen), "connect");
    freeaddrinfo(res);
    uint8_t secret[32], pub[32], hello[NP_HEADER + 2 + 32];
    CHECK(np_keypair(secret, pub), "random");
    hello[0] = 34, hello[1] = 0, hello[2] = NP_KEY, hello[3] = NP_PROTO_VERSION & 0xff, hello[4] = NP_PROTO_VERSION >> 8;
    memcpy(hello + 5, pub, 32);
    send_raw(c, hello, sizeof hello);
    uint8_t reply[NP_HEADER + 32];
    size_t got = 0;
    while (got < sizeof reply) {
        const long r = (long)recv(c->fd, (char *)reply + got, (int)(sizeof reply - got), 0);
        CHECK(r > 0, "no key from the server");
        got += (size_t)r;
    }
    CHECK(reply[2] == NP_KEY && reply[0] == 32, "the server's key frame");
    CHECK(np_session(&c->ses, secret, pub, reply + 3, 1), "the session");
    crypto_wipe(secret, sizeof secret);
}

static void hello(Client *c, const char *name) {
    uint8_t p[NP_NAME] = {0}, t, *pl;
    size_t n;
    memcpy(p, name, strlen(name));
    send_frame(c, NP_HELLO, p, sizeof p);
    CHECK(recv_frame(c, 3000, &t, &pl, &n) && t == NP_WELCOME, "WELCOME");
}

/* JOIN (and CREATE when asked): the frame that ends it (JOINED or ERROR), its payload in frame_buf */
static uint8_t join(Client *c, const char *lobby, const char *password, size_t *size) {
    uint8_t verifier[32], p[NP_NAME + 32] = {0}, t, *pl;
    CHECK(np_verifier(verifier, lobby, password), "verifier");
    memcpy(p, lobby, strlen(lobby));
    np_proof(p + NP_NAME, verifier, c->ses.transcript);
    send_frame(c, NP_JOIN, p, sizeof p);
    CHECK(recv_frame(c, 3000, &t, &pl, size), "an answer to JOIN");
    if (t == NP_CREATE_ASK) {
        memcpy(p + NP_NAME, verifier, 32);
        send_frame(c, NP_CREATE, p, sizeof p);
        CHECK(recv_frame(c, 3000, &t, &pl, size), "an answer to CREATE");
    }
    if (t == NP_JOINED) c->id = pl[NP_NAME];
    return t;
}

static void expect_none(Client *c) {
    uint8_t t, *pl;
    size_t n;
    if (recv_frame(c, 300, &t, &pl, &n)) {
        fprintf(stderr, "FAIL: an unexpected frame %d\n", t);
        exit(1);
    }
}

static void scene(Client *c, const char *map) {
    const uint32_t id = map ? np_scene_id(map) : 0;
    const uint8_t p[4] = {(uint8_t)id, (uint8_t)(id >> 8), (uint8_t)(id >> 16), (uint8_t)(id >> 24)};
    send_frame(c, NP_SCENE, p, 4);
}
static uint32_t audience(Client *c) {   /* (the next frame must be NP_AUDIENCE) */
    uint8_t t, *pl;
    size_t n;
    CHECK(recv_frame(c, 3000, &t, &pl, &n) && t == NP_AUDIENCE && n == 4, "NP_AUDIENCE");
    return (uint32_t)(pl[0] | pl[1] << 8 | pl[2] << 16 | (uint32_t)pl[3] << 24);
}

static void save(Client *c, uint16_t chunk, const uint8_t *d, size_t n) {
    uint8_t p[2 + NP_MAX_CHUNK];
    p[0] = (uint8_t)chunk, p[1] = (uint8_t)(chunk >> 8);
    memcpy(p + 2, d, n);
    send_frame(c, NP_SAVE, p, 2 + n);
}

static int smoke(void) {
    Client a, b, m, late;
    uint8_t t, *pl;
    size_t n;
    connect_to(&a), hello(&a, "Amber");
    CHECK(join(&a, "hyrule", "a long secret", &n) == NP_JOINED && a.id == 1 && frame_buf[NP_NAME + 1] == 0, "Amber makes the lobby");
    connect_to(&b), hello(&b, "Tyler");
    CHECK(join(&b, "hyrule", "a long secret", &n) == NP_JOINED && b.id == 2 && frame_buf[NP_NAME + 1] == 1, "Tyler joins it");
    CHECK(recv_frame(&a, 3000, &t, &pl, &n) && t == NP_PEER_IN && pl[0] == 2 && !memcmp(pl + 1, "Tyler", 5), "Amber hears Tyler");
    connect_to(&m), hello(&m, "Mallory");
    CHECK(join(&m, "hyrule", "guess", &n) == NP_ERROR && frame_buf[0] == NP_ERR_PASSWORD, "a wrong password refused");

    NpMotion pose;
    memset(&pose, 0, sizeof pose);
    pose.tick = 7, pose.pos[0] = 1, pose.pos[1] = 2, pose.pos[2] = 3, pose.rot[3] = 1;
    send_frame(&b, NP_MOTION, &pose, sizeof pose);   /* (no scene yet: nobody sees it) */
    expect_none(&a);
    scene(&a, "KakarikoVillage");
    expect_none(&a);   /* (alone there: its audience is still none, nothing to say) */
    scene(&b, "KakarikoVillage");
    CHECK(audience(&a) == 1u << 2 && audience(&b) == 1u << 1, "both told they share Kakariko");
    send_frame(&b, NP_MOTION, &pose, sizeof pose);
    CHECK(recv_frame(&a, 3000, &t, &pl, &n) && t == NP_MOTION && pl[0] == 2 && n == 1 + sizeof pose && !memcmp(pl + 1, &pose, sizeof pose),
          "a motion relayed with its sender, in the same scene");
    expect_none(&b);
    scene(&b, "Graveyard");
    CHECK(audience(&a) == 0 && audience(&b) == 0, "both told nobody shares their scene");
    send_frame(&b, NP_MOTION, &pose, sizeof pose);
    expect_none(&a);
    scene(&b, "KakarikoVillage");
    CHECK(audience(&a) == 1u << 2 && audience(&b) == 1u << 1, "together again");

    const NpAppear child = {1, 1, 0, 0};   /* (an appearance: to everyone in the lobby whatever their scene, kept for joiners) */
    send_frame(&b, NP_APPEAR, &child, sizeof child);
    CHECK(recv_frame(&a, 3000, &t, &pl, &n) && t == NP_APPEAR && pl[0] == 2 && n == 1 + sizeof child && pl[2] == 1, "an appearance relayed");
    expect_none(&b);

    const uint8_t one[4] = {1, 0, 0, 0}, two[4] = {0, 2, 0, 0}, both[4] = {1, 2, 0, 0};
    save(&a, 5, one, 4);
    CHECK(recv_frame(&a, 3000, &t, &pl, &n) && t == NP_SAVE && pl[0] == NP_SERVER_ID && !memcmp(pl + 3, one, 4), "a chunk back");
    CHECK(recv_frame(&b, 3000, &t, &pl, &n) && t == NP_SAVE && !memcmp(pl + 3, one, 4), "a chunk to the other");
    save(&b, 5, one, 4);   /* (nothing new: nobody told) */
    expect_none(&a), expect_none(&b);
    save(&b, 5, two, 4);
    CHECK(recv_frame(&a, 3000, &t, &pl, &n) && t == NP_SAVE && !memcmp(pl + 3, both, 4), "chunks merged");
    CHECK(recv_frame(&b, 3000, &t, &pl, &n) && t == NP_SAVE && !memcmp(pl + 3, both, 4), "chunks merged, to the sender too");

    connect_to(&late), hello(&late, "Late");
    CHECK(join(&late, "hyrule", "a long secret", &n) == NP_JOINED && frame_buf[NP_NAME + 1] == 2, "a late joiner");
    CHECK(recv_frame(&late, 3000, &t, &pl, &n) && t == NP_APPEAR && pl[0] == 2 && pl[2] == 1, "the late joiner gets the kept appearance");
    CHECK(recv_frame(&late, 3000, &t, &pl, &n) && t == NP_SAVE && (pl[1] | pl[2] << 8) == 5 && !memcmp(pl + 3, both, 4),
          "the late joiner gets the save");

    const uint8_t stamp[4] = {1, 2, 3, 4};
    send_frame(&b, NP_PING, stamp, 4);
    do CHECK(recv_frame(&b, 3000, &t, &pl, &n), "PONG");
    while (t == NP_PEER_IN);
    CHECK(t == NP_PONG && n == 4 && !memcmp(pl, stamp, 4), "PONG's stamp");

    /* a frame tampered with: the server closes */
    uint8_t buf[2 + NP_SEALED_MAX];
    const size_t sealed = np_seal(&b.ses.tx, buf, NP_PING, stamp, 4, NULL, 0);
    buf[4] ^= 1;
    send_raw(&b, buf, sealed);
    {
        int closed = 0;
        for (long long until = now_ms() + 2000; now_ms() < until && !closed;) {
            struct pollfd pf = {b.fd, POLLIN, 0};
            if (poll(&pf, 1, 100) > 0) {
                char x[256];
                closed = recv(b.fd, x, sizeof x, 0) <= 0;
            }
        }
        CHECK(closed, "a tampered frame closes the connection");
    }
    int out = 0;
    for (int k = 0; k < 4 && !out; k++) out = recv_frame(&a, 1000, &t, &pl, &n) && t == NP_PEER_OUT && pl[0] == 2;
    CHECK(out, "the others told Tyler left");
    printf("ok: key exchange, join with a proof, a wrong password, scenes and audiences, motion relay by scene, appearances kept and "
           "relayed, save merge, late join, ping, a tampered frame, leave\n");
    return 0;
}

/* an appearance's gear (NP_APPEAR_GEAR) read into names by slot kind, and written back: 0 none */
static int look_read(const uint8_t *p, size_t n, NpAppear *a, char gear[32][64]) {
    if (n < sizeof *a) return 0;
    memcpy(a, p, sizeof *a), memset(gear, 0, 32 * 64);
    size_t at = sizeof *a;
    for (int s = 0; s < a->sections && at + 3 <= n; s++) {
        const size_t len = p[at + 1] | (size_t)p[at + 2] << 8, body = at + 3;
        if (body + len > n) return 0;
        if (p[at] == NP_APPEAR_GEAR && len) {
            size_t g = body + 1;
            for (int i = 0; i < p[body] && g + 2 <= body + len; i++) {
                const uint8_t kind = p[g], l = p[g + 1];
                if (g + 2 + l > body + len) return 0;
                if (kind < 32) snprintf(gear[kind], 64, "%.*s", (int)l, (const char *)p + g + 2);
                g += 2 + l;
            }
        }
        at = body + len;
    }
    return 1;
}
static size_t look_write(uint8_t *p, const NpAppear *a, char gear[32][64]) {
    NpAppear h = *a;
    h.sections = 1;
    memcpy(p, &h, sizeof h);
    size_t at = sizeof h + 3, count = at++;
    p[count] = 0;
    for (int k = 0; k < 32; k++)
        if (gear[k][0]) {
            const size_t l = strlen(gear[k]);
            p[at] = (uint8_t)k, p[at + 1] = (uint8_t)l, memcpy(p + at + 2, gear[k], l), at += 2 + l, p[count]++;
        }
    const size_t len = at - (sizeof h + 3);
    p[sizeof h] = NP_APPEAR_GEAR, p[sizeof h + 1] = (uint8_t)len, p[sizeof h + 2] = (uint8_t)(len >> 8);
    return at;
}
static void look_print(const char *who, const NpAppear *a, char gear[32][64]) {
    printf("%s look: %s", who, a->age ? "child" : "adult");
    for (int k = 0; k < 32; k++)
        if (gear[k][0]) printf(", %d %s", k, gear[k]);
    printf("\n");
    fflush(stdout);
}

static int peer(const char *lobby, const char *password, const char *map, int seconds) {
    Client c;
    uint8_t t, *pl;
    size_t n;
    connect_to(&c), hello(&c, "Tyler (test)");
    if (join(&c, lobby, password, &n) != NP_JOINED) {
        printf("refused: %.*s\n", (int)(n > 1 ? n - 1 : 0), (const char *)frame_buf + 1);
        return 1;
    }
    printf("joined '%s' as player %d with %d others, in %s\n", lobby, c.id, frame_buf[NP_NAME + 1], map);
    fflush(stdout);
    scene(&c, map);
    uint32_t heard_by = 0;
    long long next = now_ms(), report = now_ms() + 10000, end = now_ms() + seconds * 1000LL;
    unsigned poses = 0;
    float at[3] = {0, 0, 0};
    NpMotion me;
    memset(&me, 0, sizeof me);
    me.rot[3] = 1;
    const int follow = getenv("TEST_CLIENT_FOLLOW") && atoi(getenv("TEST_CLIENT_FOLLOW")) == 1;
    /* (stdin, a line each: "off KIND", "on KIND NAME", "age 0|1" wear our own look from then; "copy" theirs again) */
    NpAppear look = {1, 0, 0, 1};
    static char gear[32][64];
    int own_look = 0, has_look = 0;
    char line[256];
    size_t line_n = 0;
    while (now_ms() < end) {
        while (recv_frame(&c, 10, &t, &pl, &n)) {
            if (t == NP_MOTION && n >= 1 + sizeof(NpMotion)) {
                poses++, memcpy(at, pl + 1 + 4, sizeof at);
                if (follow && heard_by) {   /* (theirs as ours, 1.5 m aside: a puppet that moves as they do) */
                    uint8_t back[NP_MAX_PAYLOAD];
                    memcpy(back, pl + 1, n - 1);
                    float x;
                    memcpy(&x, back + 4, 4), x += 1.5f, memcpy(back + 4, &x, 4);
                    send_frame(&c, NP_MOTION, back, n - 1);
                }
            } else if (t == NP_APPEAR && n > 1) {   /* (and looks as they do, until stdin says otherwise) */
                NpAppear a;
                char g[32][64];
                if (look_read(pl + 1, n - 1, &a, g)) {
                    look_print("their", &a, g);
                    if (!own_look) look = a, memcpy(gear, g, sizeof gear), has_look = 1;
                }
                if (follow && !own_look) send_frame(&c, NP_APPEAR, pl + 1, n - 1);
            }
            else if (t == NP_AUDIENCE && n == 4) {
                heard_by = (uint32_t)(pl[0] | pl[1] << 8 | pl[2] << 16 | (uint32_t)pl[3] << 24);
                printf("audience: %s\n", heard_by ? "someone shares the map" : "nobody in the map: no poses sent");
            }
            else if (t == NP_PEER_IN) printf("%.*s joined\n", NP_NAME, (const char *)pl + 1);
            else if (t == NP_PEER_OUT) printf("player %d left\n", pl[0]);
        }
#ifndef _WIN32
        struct pollfd in = {0, POLLIN, 0};
        while (poll(&in, 1, 0) > 0 && (in.revents & POLLIN)) {
            char ch;
            if (read(0, &ch, 1) != 1) break;
            if (ch != '\n') {
                if (line_n + 1 < sizeof line) line[line_n++] = ch;
                continue;
            }
            line[line_n] = 0, line_n = 0;
            int k = -1;
            char name[64] = "";
            if (!strcmp(line, "copy")) own_look = 0, printf("copying their look again\n");
            else if (sscanf(line, "off %d", &k) == 1 && k >= 0 && k < 32) gear[k][0] = 0, own_look = has_look = 1;
            else if (sscanf(line, "on %d %63s", &k, name) == 2 && k >= 0 && k < 32) snprintf(gear[k], 64, "%s", name), own_look = has_look = 1;
            else if (sscanf(line, "age %d", &k) == 1) look.age = (uint8_t)(k ? 1 : 0), own_look = has_look = 1;
            else printf("? %s\n", line);
            if (own_look && has_look) {
                uint8_t ap[NP_APPEAR_MAX];
                send_frame(&c, NP_APPEAR, ap, look_write(ap, &look, gear));
                look_print("our", &look, gear);
            }
            fflush(stdout);
        }
#endif
        if (now_ms() >= next) {
            next += 1000 / NP_TICK_HZ;
            if (heard_by && !follow) me.tick++, send_frame(&c, NP_MOTION, &me, sizeof me);
        }
        if (now_ms() >= report) {
            report += 10000;
            printf("poses heard: %u, last at %.1f %.1f %.1f\n", poses, at[0], at[1], at[2]);
            fflush(stdout);
        }
    }
    send_frame(&c, NP_LEAVE, NULL, 0);
    printf("done: %u poses heard\n", poses);
    return 0;
}

static int flags(const char *lobby, const char *password, const char *path, int nbits, char **bits) {
    FILE *f = fopen(path, "rb");
    CHECK(f, "the sync list");
    static uint8_t d[8 << 20];
    const size_t size = fread(d, 1, sizeof d, f);
    fclose(f);
    uint32_t head[4];
    CHECK(size > 16 && (memcpy(head, d, 16), !memcmp(head, "TFSY", 4)), "a sync list");
    uint32_t digest = 2166136261u;
    for (size_t i = 0; i < size; i++) digest = (digest ^ d[i]) * 16777619u;
    if (!digest) digest = 1;
    uint32_t total = head[2] + head[3], quests = 0, n_start = 0;   /* (and the quests' step bits after them, version 4) */
    size_t at = 16 + 5ULL * head[2] + 9ULL * head[3];
    if (head[1] >= 4 && at + 4 <= size) {
        memcpy(&n_start, d + at, 4), at += 4 + 4ULL * n_start;
        if (at + 4 <= size) memcpy(&quests, d + at, 4), at += 4;
        for (uint32_t k = 0, n; k < quests && at + 8 <= size; k++) memcpy(&n, d + at + 4, 4), total += n - 1, at += 8 + 4ULL * n;
    }
    printf("list: %u flags, %u keys, %u quests (bits %u to %u), digest %08x\n", head[2], head[3], quests, head[2] + head[3], total, digest);
    Client c;
    uint8_t t, *pl;
    size_t n;
    connect_to(&c), hello(&c, "Flags (test)");
    if (join(&c, lobby, password, &n) != NP_JOINED) {
        printf("refused: %.*s\n", (int)(n > 1 ? n - 1 : 0), (const char *)frame_buf + 1);
        return 1;
    }
    save(&c, 0, (const uint8_t *)&digest, 4);
    static uint8_t pages[NP_MAX_CHUNKS][32];
    for (int i = 0; i < nbits; i++) {
        const uint32_t g = (uint32_t)strtoul(bits[i], NULL, 0);
        CHECK(g < total, "a bit inside the list");
        pages[g >> 8][(g >> 3) & 31] |= (uint8_t)(1u << (g & 7));
        save(&c, (uint16_t)(1 + (g >> 8)), pages[g >> 8], 32);
        printf("sent bit %u (%s, page %u)\n", g, g < head[2] ? "a flag" : "a key", g >> 8);
    }
    static uint8_t lobby_pages[NP_MAX_CHUNKS][32];
    static int seen[NP_MAX_CHUNKS];
    uint32_t theirs = 0;
    for (long long end = now_ms() + 5000; now_ms() < end;)
        while (recv_frame(&c, 10, &t, &pl, &n))
            if (t == NP_SAVE && n >= 3) {
                const unsigned k = pl[1] | (unsigned)pl[2] << 8;
                if (k == 0 && n == 7) memcpy(&theirs, pl + 3, 4);
                else if (k && k - 1 < NP_MAX_CHUNKS && n == 3 + 32) memcpy(lobby_pages[k - 1], pl + 3, 32), seen[k - 1] = 1;
            }
    printf("the lobby's digest: %08x (%s)\n", theirs, theirs == digest ? "the same list" : "ANOTHER list");
    unsigned all = 0;
    for (unsigned k = 0; k < (total + 255) / 256; k++) {
        unsigned on = 0;
        for (int i = 0; i < 32; i++) on += (unsigned)__builtin_popcount(lobby_pages[k][i]);
        all += on;
        if (seen[k]) printf("page %u: %u on\n", k, on);
        if (getenv("TEST_CLIENT_BITS"))
            for (unsigned b = 0; b < 256; b++)
                if (lobby_pages[k][b >> 3] & (1u << (b & 7))) printf("bit %u\n", k * 256 + b);
    }
    printf("the lobby's flags on: %u\n", all);
    send_frame(&c, NP_LEAVE, NULL, 0);
    return 0;
}

int main(int argc, char **argv) {
#ifdef _WIN32
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
    if (argc >= 2 && !strcmp(argv[1], "smoke")) {
        if (argc > 2) host = argv[2];
        if (argc > 3) port = argv[3];
        return smoke();
    }
    if (argc >= 5 && !strcmp(argv[1], "peer")) {
        if (argc > 6) host = argv[6];
        if (argc > 7) port = argv[7];
        return peer(argv[2], argv[3], argv[4], argc > 5 ? atoi(argv[5]) : 60);
    }
    if (argc >= 5 && !strcmp(argv[1], "flags")) {
        int nb = argc - 5;
        for (int i = 5; i < argc; i++)
            if (!strcmp(argv[i], "--")) {
                nb = i - 5;
                if (i + 1 < argc) host = argv[i + 1];
                if (i + 2 < argc) port = argv[i + 2];
                break;
            }
        return flags(argv[2], argv[3], argv[4], nb, argv + 5);
    }
    fprintf(stderr, "usage: %s smoke [host] [port] | peer LOBBY PASSWORD MAP [seconds] [host] [port] | flags LOBBY PASSWORD "
                    "SYNC_BIN [bit...] [-- host port]\n", argv[0]);
    return 2;
}
