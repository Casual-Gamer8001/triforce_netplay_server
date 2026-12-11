/* A test client for the server, speaking the same protocol and encryption as the game (src/netplay_proto.h, netplay_crypto.h).
     test-client smoke [host] [port]                 two players, a wrong password, a pose relayed with its sender, save items
                                                     kept (only what is new sent on, a quest's furthest step), a late joiner,
                                                     ping, leave
     test-client objs [host] [port]                  the enemies' owners: the first to have one owns it, samples from its owner
                                                     alone, hits to the owner, its owner leaving hands it over, the dead given to
                                                     a late player, a nearer player asked for, a paused owner's ask answered by
                                                     its last sample
     test-client boss [host] [port]                  the bosses' owners (NP_OBJ_BOSS, GROUP; about 40 s): a link taken only from
                                                     a game that has both (a chain cut short), a fresh part at once to its root's
                                                     owner, a part asked over to it, the group moved whole (a part the new
                                                     owner's game has not left), no nearer player, a hit that takes life kept, a
                                                     stun's hand-over (not by a paused player, nor within 6 s of the owner's own
                                                     hit on the boss or that part, nor 8 s of the last change; never Twinrova's
                                                     battle manager's group), a paused owner 2 s, a dead one at once, the finish
                                                     kept, an owner's own event (not while the boss attacks or its pose changes),
                                                     the 60 s fight a part's hit marks for its group, a root linked under another
                                                     taking its parts along
     test-client seed [host] [port]                  a randomizer lobby's seed: none at first, the first whole one kept (its hash
                                                     checked) and told to all, a second refused, a late joiner fetching it a part
                                                     at a time; a vanilla lobby has none
     test-client seed-put LOBBY PASSWORD FILE [seconds] [host] [port]   a stand-in player who gives a randomizer lobby (made
                                                     so if there is none) the seed file FILE (OOTRR's seed.ootrr) when it has
                                                     none, then stays (who comes and goes printed)
     test-client seed-get LOBBY PASSWORD OUT [host] [port]   a stand-in player who fetches a randomizer lobby's seed into OUT
     test-client peer LOBBY PASSWORD MAP [seconds] [host] [port]   a stand-in player in MAP (the game's map name, as its log
                                                     says: GoronCity_Adult; its place's scene and the name sent, NP_WHERE):
                                                     joins, sends a still pose at the tick while anyone shares the map,
                                                     and says what it hears (who joins, its audience, how many poses, where).
                                                     TEST_CLIENT_HERO=<id>: it plays that character (NP_APPEAR_LOOK)
                                                     TEST_CLIENT_POS="x y z": where it stands (else the map's 0 0 0)
                                                     TEST_CLIENT_FOLLOW=1: its pose is the last one it heard, 1.5 m aside, and
                                                     the animations it hears are sent back as its own (a puppet that follows
                                                     and moves as the game's own Link), wearing what it hears they wear. Their
                                                     gear is printed as heard; stdin (not on Windows), a line each, gives it
                                                     its own instead: "off KIND", "on KIND NAME" (an equip slot kind and its
                                                     actor), "age 0|1"; "copy" theirs again from their next change
     test-client save LOBBY PASSWORD [item...] [-- host port]   the lobby's save: joins (TEST_CLIENT_SYNC: a lobby it makes
                                                     syncs those NP_SYNC_* bits), asks for the save and counts it
                                                     (TEST_CLIENT_ITEMS=1: each item), sends the items given (f:HASH a flag up,
                                                     k:KEY a key opened, d:HASH a flag lowered, s:HASH:STEP a quest's step,
                                                     a:HASH:CHANGE a count's change, v:HASH:VALUE a value; hashes the game's own
                                                     of the names; as the seed when the lobby had none), then for 2 s prints what
                                                     comes back */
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

/* the rules a lobby this client makes gets (TEST_CLIENT_SYNC: NP_SYNC_* bits); the rules of the lobby last joined */
static NpRules make_rules = {1, NP_LOBBY_VANILLA, 0}, joined_rules;

/* JOIN (and CREATE when asked): the frame that ends it (JOINED or ERROR), its payload in frame_buf; the lobby's rules after
   JOINED taken (joined_rules) */
static uint8_t join(Client *c, const char *lobby, const char *password, size_t *size) {
    uint8_t verifier[32], p[NP_NAME + 32 + sizeof(NpRules)] = {0}, t, *pl;
    CHECK(np_verifier(verifier, lobby, password), "verifier");
    memcpy(p, lobby, strlen(lobby));
    np_proof(p + NP_NAME, verifier, c->ses.transcript);
    send_frame(c, NP_JOIN, p, NP_NAME + 32);
    CHECK(recv_frame(c, 3000, &t, &pl, size), "an answer to JOIN");
    if (t == NP_CREATE_ASK) {
        if (getenv("TEST_CLIENT_SYNC")) make_rules.sync = (uint16_t)strtoul(getenv("TEST_CLIENT_SYNC"), NULL, 0);
        memcpy(p + NP_NAME, verifier, 32), memcpy(p + NP_NAME + 32, &make_rules, sizeof make_rules);
        send_frame(c, NP_CREATE, p, sizeof p);
        CHECK(recv_frame(c, 3000, &t, &pl, size), "an answer to CREATE");
    }
    if (t == NP_JOINED) {
        c->id = pl[NP_NAME];
        static uint8_t joined[NP_MAX_PAYLOAD];
        const size_t jn = *size;
        memcpy(joined, pl, jn);
        uint8_t rt, *rp;
        size_t rn;
        CHECK(recv_frame(c, 3000, &rt, &rp, &rn) && rt == NP_RULES && rn == sizeof joined_rules, "the lobby's rules after JOINED");
        memcpy(&joined_rules, rp, sizeof joined_rules), memcpy(frame_buf, joined, jn), *size = jn;
    }
    return t;
}

/* SAVE_ASK, and the lobby's answer: its items (into out, at most cap bytes) up to STATE; the state (SEED or ALL) */
static int save_ask(Client *c, uint8_t *out, size_t cap, size_t *got) {
    uint8_t t, *pl;
    size_t n;
    *got = 0;
    send_frame(c, NP_SAVE_ASK, NULL, 0);
    for (;;) {
        CHECK(recv_frame(c, 3000, &t, &pl, &n), "the lobby's save state");
        if (t == NP_SAVE_STATE && n == 1) return pl[0];
        if (t == NP_SAVE && n > 1 && *got + n - 1 <= cap) memcpy(out + *got, pl + 1, n - 1), *got += n - 1;
    }
}
static int has_item(const uint8_t *items, size_t n, const uint8_t *one, size_t sz) {
    for (size_t at = 0; at < n; at += np_sv_size(items[at]))
        if (!np_sv_size(items[at])) return 0;
        else if (np_sv_size(items[at]) == sz && !memcmp(items + at, one, sz)) return 1;
    return 0;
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
/* (peer's: the scene of map's place, as the game's, and the map's name after it, as protocol 10's: NP_WHERE names it) */
static void scene_map(Client *c, const char *map) {
    char place[96];
    np_place(map, place, sizeof place);
    const uint32_t id = np_scene_id(place);
    uint8_t p[5 + NP_MAP_NAME] = {(uint8_t)id, (uint8_t)(id >> 8), (uint8_t)(id >> 16), (uint8_t)(id >> 24)};
    memcpy(p + 4, map, strlen(map) < NP_MAP_NAME ? strlen(map) : NP_MAP_NAME);
    send_frame(c, NP_SCENE, p, sizeof p);
}
static uint32_t audience(Client *c) {   /* (the next frame must be NP_AUDIENCE) */
    uint8_t t, *pl;
    size_t n;
    CHECK(recv_frame(c, 3000, &t, &pl, &n) && t == NP_AUDIENCE && n == 4, "NP_AUDIENCE");
    return (uint32_t)(pl[0] | pl[1] << 8 | pl[2] << 16 | (uint32_t)pl[3] << 24);
}

/* a save item put in a buffer (NP_SV_*: its name, and a step, a change, a count or a value): its size */
static size_t item(uint8_t *out, uint8_t kind, uint64_t name, uint32_t value) {
    out[0] = kind;
    if (kind == NP_SV_KEY) memcpy(out + 1, &name, 8);
    else {
        const uint32_t h = (uint32_t)name;
        memcpy(out + 1, &h, 4);
        if (kind == NP_SV_STEP) out[5] = (uint8_t)value;
        else if (np_sv_size(kind) == 9) memcpy(out + 5, &value, 4);
    }
    return np_sv_size(kind);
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

    /* (the save: Amber asks first and seeds it; Tyler, asking meanwhile, waits and then gets it whole) */
    static uint8_t got[1 << 16];
    size_t gn, sn;
    uint8_t sv[64], one[16];
    CHECK(save_ask(&a, got, sizeof got, &gn) == NP_SAVE_SEED && !gn, "the first to ask seeds the lobby's save");
    send_frame(&b, NP_SAVE_ASK, NULL, 0);
    expect_none(&b);   /* (waiting for Amber's) */
    sn = item(sv, NP_SV_FLAG, 0x11111111, 0);
    sn += item(sv + sn, NP_SV_STEP, 0x22222222, 3);
    sn += item(sv + sn, NP_SV_ADD, 0x33333333, 5);
    sn += item(sv + sn, NP_SV_SET, 0x44444444, 7);
    send_frame(&a, NP_SAVE, sv, sn);
    expect_none(&b);
    send_frame(&a, NP_SAVE_SEEDED, NULL, 0);
    gn = 0;
    for (;;) {
        CHECK(recv_frame(&b, 3000, &t, &pl, &n), "the seeded save to the one waiting");
        if (t == NP_SAVE_STATE) break;
        if (t == NP_SAVE) memcpy(got + gn, pl + 1, n - 1), gn += n - 1;
    }
    CHECK(pl[0] == NP_SAVE_ALL, "ALL after it");
    CHECK(has_item(got, gn, one, item(one, NP_SV_FLAG, 0x11111111, 0)) && has_item(got, gn, one, item(one, NP_SV_STEP, 0x22222222, 3)) &&
          has_item(got, gn, one, item(one, NP_SV_COUNT, 0x33333333, 5)) && has_item(got, gn, one, item(one, NP_SV_SET, 0x44444444, 7)),
          "the seeder's flag, step, count and value");
    expect_none(&a);
    sn = item(sv, NP_SV_FLAG, 0x11111111, 0);   /* (known, and a step back: nobody told) */
    sn += item(sv + sn, NP_SV_STEP, 0x22222222, 2);
    send_frame(&b, NP_SAVE, sv, sn);
    expect_none(&a), expect_none(&b);
    sn = item(sv, NP_SV_ADD, 0x33333333, 2);   /* (a change: its sum to everyone, the sender too) */
    send_frame(&b, NP_SAVE, sv, sn);
    sn = item(sv, NP_SV_COUNT, 0x33333333, 7);
    CHECK(recv_frame(&a, 3000, &t, &pl, &n) && t == NP_SAVE && n == 1 + sn && !memcmp(pl + 1, sv, sn), "a count's sum to the other");
    CHECK(recv_frame(&b, 3000, &t, &pl, &n) && t == NP_SAVE && n == 1 + sn && !memcmp(pl + 1, sv, sn), "and to the sender");
    sn = item(sv, NP_SV_STEP, 0x22222222, 5);
    sn += item(sv + sn, NP_SV_KEY, 0x123456789abcULL, 0);
    sn += item(sv + sn, NP_SV_SET, 0x44444444, 9);
    send_frame(&b, NP_SAVE, sv, sn);
    CHECK(recv_frame(&a, 3000, &t, &pl, &n) && t == NP_SAVE && n == 1 + sn && !memcmp(pl + 1, sv, sn), "a further step, a key, a new value");
    expect_none(&b);

    connect_to(&late), hello(&late, "Late");
    CHECK(join(&late, "hyrule", "a long secret", &n) == NP_JOINED && frame_buf[NP_NAME + 1] == 2, "a late joiner");
    CHECK(recv_frame(&late, 3000, &t, &pl, &n) && t == NP_APPEAR && pl[0] == 2 && pl[2] == 1, "the late joiner gets the kept appearance");
    CHECK(save_ask(&late, got, sizeof got, &gn) == NP_SAVE_ALL && has_item(got, gn, one, item(one, NP_SV_STEP, 0x22222222, 5)) &&
          has_item(got, gn, one, item(one, NP_SV_COUNT, 0x33333333, 7)) && has_item(got, gn, one, item(one, NP_SV_SET, 0x44444444, 9)) &&
          has_item(got, gn, one, item(one, NP_SV_KEY, 0x123456789abcULL, 0)), "the late joiner gets the save as it is now");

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
           "relayed, save items kept, late join, ping, a tampered frame, leave\n");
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
    const char *hero = getenv("TEST_CLIENT_HERO");   /* (=<character id>: NP_APPEAR_LOOK, the character this player plays) */
    const size_t hl = hero ? strlen(hero) : 0;
    if (hl && hl < NP_LOOK_ID_MAX) {
        p[at] = NP_APPEAR_LOOK, p[at + 1] = (uint8_t)(hl + 1), p[at + 2] = 0, p[at + 3] = (uint8_t)hl;
        memcpy(p + at + 4, hero, hl), at += 4 + hl;
        h.sections = 2, h.hero = 1, memcpy(p, &h, sizeof h);
    }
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
    scene_map(&c, map);
    uint32_t heard_by = 0;
    long long next = now_ms(), report = now_ms() + 10000, end = now_ms() + seconds * 1000LL;
    unsigned poses = 0;
    unsigned long long pose_bytes = 0, pose_most = 0;   /* (their motion frames' payloads, the sender's byte not counted) */
    float at[3] = {0, 0, 0};
    NpMotion me;
    memset(&me, 0, sizeof me);
    me.rot[3] = 1;
    if (getenv("TEST_CLIENT_POS")) sscanf(getenv("TEST_CLIENT_POS"), "%f %f %f", &me.pos[0], &me.pos[1], &me.pos[2]);   /* ("x y z") */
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
                poses++, memcpy(at, pl + 1 + 4, sizeof at), pose_bytes += n - 1;
                if (n - 1 > pose_most) pose_most = n - 1;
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
                if (follow && !own_look && getenv("TEST_CLIENT_HERO") && look_read(pl + 1, n - 1, &a, g)) {   /* (theirs, as the character given) */
                    uint8_t ap[NP_APPEAR_MAX];
                    send_frame(&c, NP_APPEAR, ap, look_write(ap, &a, g));
                } else if (follow && !own_look) send_frame(&c, NP_APPEAR, pl + 1, n - 1);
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
            printf("poses heard: %u, last at %.1f %.1f %.1f; %.1f bytes a pose on average, %llu at most\n", poses, at[0], at[1], at[2],
                   poses ? (double)pose_bytes / poses : 0.0, pose_most);
            fflush(stdout);
        }
    }
    send_frame(&c, NP_LEAVE, NULL, 0);
    printf("done: %u poses heard\n", poses);
    return 0;
}

/* save mode's items: f:HASH a flag up, k:KEY a key opened, d:HASH a flag lowered, s:HASH:STEP a quest's step, a:HASH:CHANGE
   a count's change (a seeder's: its value), v:HASH:VALUE a value */
static void print_items(const uint8_t *p, size_t n, unsigned got[8], int show) {
    static const char *const names[] = {"", "flag", "key", "down", "step", "add", "count", "value"};
    for (size_t at = 0; at < n;) {
        const uint8_t kind = p[at];
        const size_t sz = np_sv_size(kind);
        if (!sz || at + sz > n) break;
        got[kind]++;
        if (show) {
            uint64_t v = 0;
            uint32_t x = 0;
            memcpy(&v, p + at + 1, kind == NP_SV_KEY ? 8 : 4);
            if (kind == NP_SV_STEP) x = p[at + 5];
            else if (sz == 9 && kind != NP_SV_KEY) memcpy(&x, p + at + 5, 4);
            if (kind == NP_SV_STEP || kind >= NP_SV_ADD) printf("%s 0x%08llx %d\n", names[kind], (unsigned long long)v, (int)x);
            else printf("%s 0x%llx\n", names[kind], (unsigned long long)v);
        }
        at += sz;
    }
}
static int save_mode(const char *lobby, const char *password, int count, char **items) {
    uint8_t sv[NP_SAVE_BATCH];
    size_t sn = 0;
    for (int i = 0; i < count; i++) {
        const char *x = items[i];
        const uint8_t kind = x[0] == 'f' ? NP_SV_FLAG : x[0] == 'k' ? NP_SV_KEY : x[0] == 'd' ? NP_SV_DOWN : x[0] == 's' ? NP_SV_STEP
                           : x[0] == 'a' ? NP_SV_ADD : x[0] == 'v' ? NP_SV_SET : 0;
        CHECK(kind && x[1] == ':' && sn + np_sv_size(kind) <= sizeof sv, "an item: f:HASH, k:KEY, d:HASH, s:HASH:STEP, a:HASH:CHANGE, v:HASH:VALUE");
        char *end;
        const uint64_t v = strtoull(x + 2, &end, 0);
        const long val = (kind == NP_SV_STEP || kind >= NP_SV_ADD) && *end == ':' ? strtol(end + 1, NULL, 0) : 0;
        CHECK(kind != NP_SV_STEP || (val > 0 && val < 256), "a step from 1 to 255");
        sn += item(sv + sn, kind, v, (uint32_t)val);
    }
    Client c;
    uint8_t t, *pl;
    size_t n;
    connect_to(&c), hello(&c, "Save (test)");
    if (join(&c, lobby, password, &n) != NP_JOINED) {
        printf("refused: %.*s\n", (int)(n > 1 ? n - 1 : 0), (const char *)frame_buf + 1);
        return 1;
    }
    printf("lobby rules: %s, sync %#x\n", joined_rules.type == NP_LOBBY_RANDOMIZER ? "randomizer" : "vanilla", joined_rules.sync);
    static uint8_t got[1 << 20];
    size_t gn;
    const int state = save_ask(&c, got, sizeof got, &gn);
    unsigned counts[8] = {0};
    const int show = getenv("TEST_CLIENT_ITEMS") != NULL;
    print_items(got, gn, counts, show);
    printf("the lobby's save: %s; %u flags up, %u keys, %u flags down, %u quests, %u counts, %u values\n",
           state == NP_SAVE_SEED ? "none yet (we seed it)" : "whole", counts[1], counts[2], counts[3], counts[4], counts[6], counts[7]);
    if (sn) send_frame(&c, NP_SAVE, sv, sn), printf("sent %d items\n", count);
    if (state == NP_SAVE_SEED) send_frame(&c, NP_SAVE_SEEDED, NULL, 0);
    memset(counts, 0, sizeof counts);
    for (long long end = now_ms() + 2000; now_ms() < end;)
        while (recv_frame(&c, 10, &t, &pl, &n))
            if (t == NP_SAVE && n >= 1) print_items(pl + 1, n - 1, counts, 1);
    send_frame(&c, NP_LEAVE, NULL, 0);
    return 0;
}

/* the enemies (NP_EV_OBJ_*): an event of a kind with these entries (each the kind's size) */
static void objs_send(Client *c, unsigned kind, uint8_t variant, uint8_t status, const void *entries, int count) {
    uint8_t m[NP_MAX_PAYLOAD];
    NpObjs h;
    memset(&h, 0, sizeof h);
    h.scene = np_scene_id("HyruleField"), h.variant = variant, h.version = 1, h.count = (uint16_t)count, h.status = status;
    m[0] = (uint8_t)kind, m[1] = (uint8_t)(kind >> 8), memcpy(m + 2, &h, sizeof h), memcpy(m + 2 + sizeof h, entries, count * np_obj_entry(kind));
    send_frame(c, NP_EVENT, m, 2 + sizeof h + count * np_obj_entry(kind));
}
static NpObj obj_of(uint64_t key, uint16_t epoch, uint8_t who) {
    NpObj e;
    memset(&e, 0, sizeof e);
    e.key = key, e.epoch = epoch, e.who = who;
    return e;
}
/* an entry with a pose (SAMPLE, STATE) */
static void obj_posed(uint8_t *out, uint64_t key, uint16_t epoch, float x, int32_t life) {
    const NpObj e = obj_of(key, epoch, 0);
    NpObjPose s;
    memset(&s, 0, sizeof s);
    s.pos[0] = x, s.rot[3] = 1, s.life = life, s.most = 10;
    memcpy(out, &e, sizeof e), memcpy(out + sizeof e, &s, sizeof s);
}
static void at_place(Client *c, float x) {   /* (our Link's place: a motion) */
    NpMotion m;
    memset(&m, 0, sizeof m);
    m.pos[0] = x, m.rot[3] = 1;
    send_frame(c, NP_MOTION, &m, sizeof m);
}
/* the next enemies' event of a kind within ms (other frames passed over): its sender, and its first entry's NpObj and pose
   (when it has one) (1); 0 none */
static int obj_heard(Client *c, int ms, unsigned kind, uint8_t *from, NpObj *e, NpObjPose *pose, int *count) {
    const long long until = now_ms() + ms;
    uint8_t t, *pl;
    size_t n;
    while (now_ms() < until) {
        if (!recv_frame(c, (int)(until - now_ms()), &t, &pl, &n)) return 0;
        if (t != NP_EVENT || n < 3 + sizeof(NpObjs) || (unsigned)(pl[1] | pl[2] << 8) != kind) continue;
        NpObjs h;
        memcpy(&h, pl + 3, sizeof h);
        if (!h.count || n != 3 + sizeof h + h.count * np_obj_entry(kind)) continue;
        *from = pl[0], memcpy(e, pl + 3 + sizeof h, sizeof *e), *count = h.count;
        if (pose && np_obj_entry(kind) == sizeof(NpObj) + sizeof(NpObjPose)) memcpy(pose, pl + 3 + sizeof h + sizeof *e, sizeof *pose);
        return 1;
    }
    return 0;
}

/* the next enemies' event of a kind about one enemy within ms (others passed over) (1); 0 none */
static int obj_heard_of(Client *c, int ms, unsigned kind, uint64_t key, uint8_t *from, NpObj *e, NpObjPose *pose) {
    const long long until = now_ms() + ms;
    int count;
    while (now_ms() < until)
        if (obj_heard(c, (int)(until - now_ms()), kind, from, e, pose, &count) && e->key == key) return 1;
    return 0;
}

static int objs_check(void) {
    Client a, b, l;
    uint8_t from, buf[sizeof(NpObj) + sizeof(NpObjHit)];
    size_t n;
    int count;
    NpObj e, list[2];
    NpObjPose s;
    const uint64_t e1 = 0x1111111111111111ULL, e2 = 0x2222222222222222ULL, e3 = 0x3333333333333333ULL;
    connect_to(&a), hello(&a, "Amber");
    CHECK(join(&a, "objs", "a long secret", &n) == NP_JOINED, "Amber makes the lobby");
    connect_to(&b), hello(&b, "Tyler");
    CHECK(join(&b, "objs", "a long secret", &n) == NP_JOINED, "Tyler joins it");
    scene(&a, "HyruleField"), scene(&b, "HyruleField");
    list[0] = obj_of(e1, 0, NP_OBJ_AWAKE), list[1] = obj_of(e2, 0, NP_OBJ_AWAKE);
    objs_send(&a, NP_EV_OBJ_HERE, NP_VARIANT_CHILD, 0, list, 2);
    CHECK(obj_heard(&a, 3000, NP_EV_OBJ_OWNER, &from, &e, NULL, &count) && from == NP_SERVER_ID && count == 2 && e.who == a.id && e.epoch == 0,
          "the first to have them owns them, at epoch 0");
    objs_send(&b, NP_EV_OBJ_HERE, NP_VARIANT_CHILD, 0, list, 1);
    CHECK(obj_heard(&b, 3000, NP_EV_OBJ_OWNER, &from, &e, NULL, &count) && e.key == e1 && e.who == a.id, "another who has one is told its owner");
    obj_posed(buf, e1, 0, 0, 10), objs_send(&a, NP_EV_OBJ_SAMPLE, NP_VARIANT_CHILD, 0, buf, 1);
    CHECK(obj_heard(&b, 3000, NP_EV_OBJ_SAMPLE, &from, &e, &s, &count) && from == a.id && e.key == e1 && s.life == 10, "the owner's sample relayed");
    obj_posed(buf, e1, 0, 0, 1), objs_send(&b, NP_EV_OBJ_SAMPLE, NP_VARIANT_CHILD, 0, buf, 1);
    CHECK(!obj_heard(&a, 300, NP_EV_OBJ_SAMPLE, &from, &e, &s, &count), "a sample from one not its owner is not");
    {
        NpObjHit hit;
        memset(&hit, 0, sizeof hit);
        hit.amount = 3;
        e = obj_of(e1, 0, 1), memcpy(buf, &e, sizeof e), memcpy(buf + sizeof e, &hit, sizeof hit);
        objs_send(&b, NP_EV_OBJ_DAMAGE, NP_VARIANT_CHILD, 0, buf, 1);
        NpObj got;
        CHECK(obj_heard(&a, 3000, NP_EV_OBJ_DAMAGE, &from, &got, NULL, &count) && from == b.id && got.key == e1, "a hit on a copy goes to the owner");
    }
    scene(&a, "Graveyard");   /* (its owner leaves the map: to the other, with its last state) */
    CHECK(obj_heard(&b, 3000, NP_EV_OBJ_STATE, &from, &e, &s, &count) && e.key == e1 && e.epoch == 1 && s.life == 10,
          "its owner gone, the other is given its last state at epoch 1");
    CHECK(obj_heard(&b, 3000, NP_EV_OBJ_OWNER, &from, &e, NULL, &count) && e.key == e1 && e.who == b.id && e.epoch == 1, "and told it owns it");
    {
        NpObjWhere w;
        memset(&w, 0, sizeof w);
        e = obj_of(e1, 1, NP_REMOVE_DEAD), memcpy(buf, &e, sizeof e), memcpy(buf + sizeof e, &w, sizeof w);
        objs_send(&b, NP_EV_OBJ_REMOVE, NP_VARIANT_CHILD, 0, buf, 1);
    }
    connect_to(&l), hello(&l, "Late");
    CHECK(join(&l, "objs", "a long secret", &n) == NP_JOINED, "a late player joins");
    scene(&l, "HyruleField");
    objs_send(&l, NP_EV_OBJ_HERE, NP_VARIANT_CHILD, 0, list, 1);
    CHECK(obj_heard(&l, 3000, NP_EV_OBJ_REMOVE, &from, &e, NULL, &count) && e.key == e1 && e.who == NP_REMOVE_DEAD,
          "one killed before a player came: dead for it too");
    /* (a nearer player: Amber back, far; the late one 5 m from it, 3 s: asked over) */
    scene(&a, "HyruleField");
    list[0] = obj_of(e3, 0, NP_OBJ_AWAKE);
    objs_send(&a, NP_EV_OBJ_HERE, NP_VARIANT_CHILD, 0, list, 1);
    CHECK(obj_heard_of(&a, 3000, NP_EV_OBJ_OWNER, e3, &from, &e, NULL) && e.who == a.id, "a new one, Amber's");
    objs_send(&l, NP_EV_OBJ_HERE, NP_VARIANT_CHILD, 0, list, 1);
    at_place(&a, 100), at_place(&l, 5);
    obj_posed(buf, e3, 0, 0, 7), objs_send(&a, NP_EV_OBJ_SAMPLE, NP_VARIANT_CHILD, 0, buf, 1);
    for (int k = 0; k < 6; k++) at_place(&a, 100), at_place(&l, 5), obj_heard(&l, 500, NP_EV_OBJ_STATE, &from, &e, &s, &count);
    CHECK(obj_heard_of(&a, 3000, NP_EV_OBJ_ASK, e3, &from, &e, NULL) && e.who == l.id, "a player 10 m nearer for 3 s: its owner asked");
    obj_posed(buf, e3, 0, 0, 6), objs_send(&a, NP_EV_OBJ_STATE, NP_VARIANT_CHILD, 0, buf, 1);
    CHECK(obj_heard_of(&l, 3000, NP_EV_OBJ_STATE, e3, &from, &e, &s) && e.epoch == 1 && s.life == 6,
          "the owner's answer given to the nearer one, at epoch 1");
    CHECK(obj_heard_of(&a, 3000, NP_EV_OBJ_OWNER, e3, &from, &e, NULL) && e.who == l.id && e.epoch == 1, "everyone told");
    /* (the new owner paused 6 s, no answer to its ask: handed over by its last sample, 500 ms on) */
    obj_posed(buf, e3, 1, 0, 5), objs_send(&l, NP_EV_OBJ_SAMPLE, NP_VARIANT_CHILD, 0, buf, 1);
    objs_send(&l, NP_EV_OBJ_HERE, NP_VARIANT_CHILD, NP_PLAYER_PAUSED, list, 1);
    for (int k = 0; k < 14; k++) at_place(&a, 100), at_place(&l, 5), obj_heard(&l, 500, NP_EV_OBJ_SAMPLE, &from, &e, &s, &count);
    CHECK(obj_heard_of(&a, 3000, NP_EV_OBJ_STATE, e3, &from, &e, &s) && e.epoch == 2 && s.life == 5,
          "a paused owner: its last sample to the next, unanswered");
    printf("ok: enemies owned by the first to have them, samples from the owner alone, hits to the owner, its owner leaving hands it "
           "over with its state, the dead given to a late player, a nearer player asked for, a paused owner's unanswered ask\n");
    return 0;
}

/* (a player's own set of a dungeon's enemies: made ones, kind 1, its maker's id) */
static NpObj made_of(uint64_t key, uint8_t maker, uint16_t epoch, uint8_t who) {
    NpObj e = obj_of(key, epoch, who);
    e.kind = 1, e.maker = maker;
    return e;
}
static int made_check(void) {
    Client a, b, l;
    uint8_t from, buf[sizeof(NpObj) + sizeof(NpObjHit)];
    size_t n;
    int count;
    NpObj e, list[2];
    NpObjPose s;
    const uint64_t e1 = 0x4444444444444444ULL, e2 = 0x5555555555555555ULL;
    connect_to(&a), hello(&a, "Amber");
    CHECK(join(&a, "made", "a long secret", &n) == NP_JOINED, "Amber makes the lobby");
    connect_to(&b), hello(&b, "Tyler");
    CHECK(join(&b, "made", "a long secret", &n) == NP_JOINED, "Tyler joins it");
    scene(&a, "HyruleField"), scene(&b, "HyruleField");
    objs_send(&b, NP_EV_OBJ_HERE, NP_VARIANT_CHILD, 0, NULL, 0);
    list[0] = made_of(e1, a.id, 0, NP_OBJ_AWAKE), list[1] = made_of(e2, a.id, 0, NP_OBJ_AWAKE);
    objs_send(&a, NP_EV_OBJ_HERE, NP_VARIANT_CHILD, 0, list, 2);
    CHECK(obj_heard(&a, 3000, NP_EV_OBJ_OWNER, &from, &e, NULL, &count) && count == 2 && e.kind == 1 && e.maker == a.id && e.who == a.id,
          "a set's enemies are their maker's");
    CHECK(obj_heard(&b, 3000, NP_EV_OBJ_OWNER, &from, &e, NULL, &count) && count == 2 && e.kind == 1 && e.maker == a.id && e.who == a.id,
          "the others in the map are told them (they show copies)");
    list[0] = made_of(e1, a.id, 0, NP_OBJ_AWAKE), list[1] = made_of(e1, b.id, 0, NP_OBJ_AWAKE);
    objs_send(&b, NP_EV_OBJ_HERE, NP_VARIANT_CHILD, 0, list, 2);   /* (another's listed: not its; its own: its) */
    CHECK(obj_heard(&b, 3000, NP_EV_OBJ_OWNER, &from, &e, NULL, &count) && count == 1 && e.maker == b.id && e.who == b.id,
          "a game lists its own set alone: another's in its list is not taken");
    obj_posed(buf, e1, 0, 0, 10);
    {
        NpObj id = made_of(e1, a.id, 0, 0);
        memcpy(buf, &id, sizeof id);
        objs_send(&a, NP_EV_OBJ_SAMPLE, NP_VARIANT_CHILD, 0, buf, 1);
    }
    CHECK(obj_heard(&b, 3000, NP_EV_OBJ_SAMPLE, &from, &e, &s, &count) && from == a.id && e.key == e1 && e.maker == a.id && s.life == 10,
          "its maker's samples relayed");
    for (int k = 0; k < 6; k++) {   /* (Tyler hitting it from 5 m, Amber 100 m off: hits to the maker, never asked over) */
        NpObjHit hit;
        memset(&hit, 0, sizeof hit);
        hit.amount = 1;
        at_place(&a, 100), at_place(&b, 5);
        e = made_of(e1, a.id, 0, 1), memcpy(buf, &e, sizeof e), memcpy(buf + sizeof e, &hit, sizeof hit);
        objs_send(&b, NP_EV_OBJ_DAMAGE, NP_VARIANT_CHILD, 0, buf, 1);
        NpObj got;
        CHECK(obj_heard(&a, 3000, NP_EV_OBJ_DAMAGE, &from, &got, NULL, &count) && from == b.id && got.key == e1 && got.maker == a.id,
              "a hit on a copy of a set's enemy goes to its maker");
    }
    CHECK(!obj_heard_of(&a, 800, NP_EV_OBJ_ASK, e1, &from, &e, NULL), "a set's enemy is never asked over, the hitter nearer or not");
    connect_to(&l), hello(&l, "Late");
    CHECK(join(&l, "made", "a long secret", &n) == NP_JOINED, "a late player joins");
    scene(&l, "HyruleField");
    objs_send(&l, NP_EV_OBJ_HERE, NP_VARIANT_CHILD, 0, NULL, 0);
    {
        int heard = 0;
        for (int k = 0; k < 4 && obj_heard(&l, 1500, NP_EV_OBJ_OWNER, &from, &e, NULL, &count); k++) heard += count;
        CHECK(heard == 3, "a late player is told the sets of everyone in the map (Amber's two, Tyler's one)");
    }
    objs_send(&l, NP_EV_OBJ_HERE, NP_VARIANT_CHILD, 0, NULL, 0);
    CHECK(!obj_heard(&l, 800, NP_EV_OBJ_OWNER, &from, &e, NULL, &count), "and not told again");
    scene(&a, "Graveyard");   /* (its maker leaves the map: its set leaves with it) */
    {
        int gone_b = 0, gone_l = 0;
        NpObj g;
        for (int k = 0; k < 4 && obj_heard(&b, 1500, NP_EV_OBJ_REMOVE, &from, &g, NULL, &count); k++)
            gone_b += from == NP_SERVER_ID && g.maker == a.id && g.who == NP_REMOVE_GONE;
        for (int k = 0; k < 4 && obj_heard(&l, 1500, NP_EV_OBJ_REMOVE, &from, &g, NULL, &count); k++)
            gone_l += from == NP_SERVER_ID && g.maker == a.id && g.who == NP_REMOVE_GONE;
        CHECK(gone_b == 2 && gone_l == 2, "its maker gone from the map, its set is gone for everyone");
    }
    CHECK(!obj_heard(&b, 800, NP_EV_OBJ_STATE, &from, &e, &s, &count), "and not handed over to anyone");
    printf("ok: a player's set owned by its maker for good, told to everyone in its map and a late player once, its samples relayed, "
           "hits to its maker with no hand-over, another's not listed for it, gone for everyone when its maker leaves\n");
    return 0;
}

/* ---- a randomizer lobby's seed (NP_SEED) ---- */
static void seed_part(Client *c, uint8_t op, const uint8_t *file, uint32_t size, const uint8_t hash[32], const char *name, uint32_t at, uint32_t n) {
    uint8_t buf[sizeof(NpSeedHead) + NP_SEED_PART_MOST];
    NpSeedHead h;
    memset(&h, 0, sizeof h);
    h.op = op, h.size = size, h.at = at;
    memcpy(h.hash, hash, 32), memcpy(h.name, name, strlen(name));
    memcpy(buf, &h, sizeof h);
    if (n) memcpy(buf + sizeof h, file + at, n);
    send_frame(c, NP_SEED, buf, sizeof h + n);
}
static void seed_put(Client *c, const uint8_t *file, uint32_t size, const uint8_t hash[32], const char *name) {
    for (uint32_t at = 0; at < size; at += NP_SEED_PART_MOST)
        seed_part(c, NP_SEED_PUT, file, size, hash, name, at, size - at < NP_SEED_PART_MOST ? size - at : NP_SEED_PART_MOST);
}
/* the next NP_SEED of an op within ms (others passed over): 1, its head and its bytes in frame_buf after it; 0 none */
static int seed_heard(Client *c, int ms, uint8_t op, NpSeedHead *h, size_t *bytes) {
    const long long until = now_ms() + ms;
    uint8_t t, *pl;
    size_t n;
    while (now_ms() < until)
        if (recv_frame(c, (int)(until - now_ms()), &t, &pl, &n) && t == NP_SEED && n >= sizeof *h) {
            memcpy(h, pl, sizeof *h);
            if (h->op != op) continue;
            *bytes = n - sizeof *h;
            return 1;
        }
    return 0;
}
static int seed_check(void) {
    Client a, b, late, v;
    NpSeedHead h;
    size_t n, got;
    static uint8_t file[5000], other[300], back[sizeof file];
    for (size_t i = 0; i < sizeof file; i++) file[i] = (uint8_t)("{\"format\":\"ootrr-seed\"}"[i % 23] ^ (i / 23));
    memset(other, 'x', sizeof other);
    uint8_t hash[32], other_hash[32], wrong[32];
    crypto_blake2b(hash, 32, file, sizeof file), crypto_blake2b(other_hash, 32, other, sizeof other);
    memset(wrong, 7, sizeof wrong);

    make_rules.type = NP_LOBBY_RANDOMIZER;
    connect_to(&a), hello(&a, "Amber");
    CHECK(join(&a, "rando", "a long secret", &n) == NP_JOINED && joined_rules.type == NP_LOBBY_RANDOMIZER, "Amber makes a randomizer lobby");
    CHECK(seed_heard(&a, 3000, NP_SEED_HAVE, &h, &got) && h.size == 0, "its maker told it has no seed yet");
    connect_to(&b), hello(&b, "Tyler");
    CHECK(join(&b, "rando", "a long secret", &n) == NP_JOINED, "Tyler joins it");
    CHECK(seed_heard(&b, 3000, NP_SEED_HAVE, &h, &got) && h.size == 0, "a joiner told it has none either");
    /* (a seed whose bytes are not the hash it named: dropped, nobody told) */
    seed_put(&b, other, sizeof other, wrong, "Bad");
    CHECK(!seed_heard(&a, 400, NP_SEED_HAVE, &h, &got), "a seed that does not match its hash is not kept");
    /* (Amber's, in parts; Tyler's sent meanwhile is passed over, Tyler told the lobby has none yet) */
    seed_part(&a, NP_SEED_PUT, file, sizeof file, hash, "Hyrule42", 0, NP_SEED_PART_MOST);
    seed_put(&b, other, sizeof other, other_hash, "Other");
    CHECK(seed_heard(&b, 3000, NP_SEED_HAVE, &h, &got) && h.size == 0, "a seed sent while another is on its way is passed over");
    for (uint32_t at = NP_SEED_PART_MOST; at < sizeof file; at += NP_SEED_PART_MOST)
        seed_part(&a, NP_SEED_PUT, file, sizeof file, hash, "Hyrule42", at, sizeof file - at < NP_SEED_PART_MOST ? (uint32_t)(sizeof file - at) : NP_SEED_PART_MOST);
    CHECK(seed_heard(&a, 3000, NP_SEED_HAVE, &h, &got) && h.size == sizeof file && !memcmp(h.hash, hash, 32) && !strcmp(h.name, "Hyrule42"),
          "the first whole seed is the lobby's: its sender told");
    CHECK(seed_heard(&b, 3000, NP_SEED_HAVE, &h, &got) && h.size == sizeof file && !memcmp(h.hash, hash, 32), "and everyone in it");
    /* (once it has one, another is not taken: its sender told the lobby's again) */
    seed_put(&b, other, sizeof other, other_hash, "Other");
    CHECK(seed_heard(&b, 3000, NP_SEED_HAVE, &h, &got) && !memcmp(h.hash, hash, 32), "a second seed is refused, the lobby's said again");
    /* (a late joiner: told it, fetches it a part at a time) */
    connect_to(&late), hello(&late, "Late");
    CHECK(join(&late, "rando", "a long secret", &n) == NP_JOINED, "a late player joins");
    CHECK(seed_heard(&late, 3000, NP_SEED_HAVE, &h, &got) && h.size == sizeof file && !memcmp(h.hash, hash, 32), "a joiner told the lobby's seed");
    for (uint32_t at = 0; at < sizeof file;) {
        seed_part(&late, NP_SEED_GET, file, sizeof file, hash, "", at, 0);
        CHECK(seed_heard(&late, 3000, NP_SEED_PART, &h, &got) && h.at == at && got && got <= NP_SEED_PART_MOST, "a part of the lobby's seed");
        memcpy(back + at, frame_buf + sizeof h, got), at += (uint32_t)got;
    }
    CHECK(!memcmp(back, file, sizeof file), "the fetched seed is the one sent, byte for byte");
    seed_part(&late, NP_SEED_GET, other, sizeof other, other_hash, "", 0, 0);
    CHECK(seed_heard(&late, 3000, NP_SEED_HAVE, &h, &got) && !memcmp(h.hash, hash, 32), "a GET of another seed: told the lobby's");
    /* (a vanilla lobby: no seed told, none taken) */
    make_rules.type = NP_LOBBY_VANILLA;
    connect_to(&v), hello(&v, "Vanilla");
    CHECK(join(&v, "plain", "a long secret", &n) == NP_JOINED && joined_rules.type == NP_LOBBY_VANILLA, "a vanilla lobby");
    seed_put(&v, other, sizeof other, other_hash, "Other");
    CHECK(!seed_heard(&v, 400, NP_SEED_HAVE, &h, &got), "a vanilla lobby has no seed and takes none");
    printf("ok: a randomizer lobby's seed is its first whole seed's (its hash checked), told to all and to whoever joins, fetched a "
           "part at a time byte for byte; a second seed refused; a vanilla lobby has none\n");
    return 0;
}

/* ---- the lab's stand-ins: a player who gives a randomizer lobby a seed file, and one who fetches the lobby's ---- */
static uint8_t *read_all(const char *path, size_t *n) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    static uint8_t buf[NP_SEED_MOST + 1];
    *n = fread(buf, 1, sizeof buf, f);
    fclose(f);
    return *n && *n <= NP_SEED_MOST ? buf : NULL;
}
static void seed_name_of(const uint8_t *file, size_t n, char *out, size_t cap) {   /* ("seed": "..." of OOTRR's file) */
    out[0] = 0;
    for (size_t i = 0; i + 6 < n; i++) {
        if (memcmp(file + i, "\"seed\"", 6)) continue;
        size_t k = i + 6, w = 0;
        while (k < n && (file[k] == ' ' || file[k] == ':')) k++;
        if (k >= n || file[k] != '"') continue;
        for (k++; k < n && file[k] != '"' && w + 1 < cap; k++) out[w++] = file[k] >= 0x20 && file[k] <= 0x7e ? (char)file[k] : '?';
        out[w] = 0;
        return;
    }
}
static void print_hash(const char *what, const uint8_t h[32]) {
    printf("%s ", what);
    for (int i = 0; i < 8; i++) printf("%02x", h[i]);
    printf("\n");
}
static int seed_put_mode(const char *lobby, const char *password, const char *path, int secs) {
    size_t n, got;
    const uint8_t *file = read_all(path, &n);
    CHECK(file, "the seed file (1 to NP_SEED_MOST bytes)");
    uint8_t hash[32];
    char name[NP_NAME + 1];
    crypto_blake2b(hash, 32, file, n), seed_name_of(file, n, name, sizeof name);
    print_hash("our seed:", hash);
    make_rules.type = NP_LOBBY_RANDOMIZER;
    Client c;
    NpSeedHead h;
    connect_to(&c), hello(&c, "SeedHost");
    CHECK(join(&c, lobby, password, &got) == NP_JOINED && joined_rules.type == NP_LOBBY_RANDOMIZER, "a randomizer lobby");
    CHECK(seed_heard(&c, 3000, NP_SEED_HAVE, &h, &got), "the lobby's seed");
    if (!h.size) {
        seed_put(&c, file, (uint32_t)n, hash, name);
        CHECK(seed_heard(&c, 5000, NP_SEED_HAVE, &h, &got) && h.size == n && !memcmp(h.hash, hash, 32), "ours is the lobby's");
        printf("sent: '%s', %zu bytes: the lobby's now\n", name, n);
    } else print_hash("the lobby has one already:", h.hash);
    fflush(stdout);
    const long long until = now_ms() + secs * 1000LL;
    while (now_ms() < until) {   /* (here, as a player would be: who comes and goes; pings answered) */
        uint8_t t, *pl;
        if (!recv_frame(&c, 1000, &t, &pl, &got)) continue;
        if (t == NP_PEER_IN && got == 1 + NP_NAME) printf("in: %.*s\n", NP_NAME, (const char *)pl + 1);
        else if (t == NP_PEER_OUT && got == 1) printf("out: player %d\n", pl[0]);
        else if (t == NP_PING && got == 4) send_frame(&c, NP_PONG, pl, 4);
        fflush(stdout);
    }
    return 0;
}
static int seed_get_mode(const char *lobby, const char *password, const char *out) {
    size_t got;
    Client c;
    NpSeedHead h;
    connect_to(&c), hello(&c, "SeedFetch");
    CHECK(join(&c, lobby, password, &got) == NP_JOINED && joined_rules.type == NP_LOBBY_RANDOMIZER, "a randomizer lobby");
    CHECK(seed_heard(&c, 3000, NP_SEED_HAVE, &h, &got) && h.size, "the lobby has a seed");
    const uint32_t size = h.size;
    uint8_t hash[32], mine[32];
    memcpy(hash, h.hash, 32);
    static uint8_t file[NP_SEED_MOST];
    for (uint32_t at = 0; at < size;) {
        seed_part(&c, NP_SEED_GET, file, size, hash, "", at, 0);
        CHECK(seed_heard(&c, 3000, NP_SEED_PART, &h, &got) && h.at == at && got, "a part");
        memcpy(file + at, frame_buf + sizeof h, got), at += (uint32_t)got;
    }
    crypto_blake2b(mine, 32, file, size);
    CHECK(!memcmp(mine, hash, 32), "the fetched seed's hash");
    FILE *f = fopen(out, "wb");
    CHECK(f && fwrite(file, 1, size, f) == size && !fclose(f), "the fetched seed written");
    printf("fetched '%.*s', %u bytes\n", NP_NAME, h.name, size);
    print_hash("its hash:", hash);
    return 0;
}

/* the bosses (NP_OBJ_BOSS, GROUP), as src/server.c runs them */
static void wait_ms(int ms) {
#ifdef _WIN32
    Sleep((DWORD)ms);
#else
    struct timespec t = {ms / 1000, (long)(ms % 1000) * 1000000};
    nanosleep(&t, NULL);
#endif
}
static void boss_posed(uint8_t *out, uint64_t key, uint16_t epoch, int32_t life, int32_t most) {   /* (at x 0, with its most life) */
    NpObjPose s;
    obj_posed(out, key, epoch, 0, life);
    memcpy(&s, out + sizeof(NpObj), sizeof s), s.most = most, memcpy(out + sizeof(NpObj), &s, sizeof s);
}
static void boss_here(Client *c, const uint64_t *keys, const uint8_t *flags, int n, uint8_t status) {   /* (all its game has) */
    NpObj list[8];
    for (int k = 0; k < n; k++) list[k] = obj_of(keys[k], 0, flags[k]);
    objs_send(c, NP_EV_OBJ_HERE, NP_VARIANT_CHILD, status, list, n);
}
static void boss_group(Client *c, uint64_t member, uint64_t root, uint8_t flags) {   /* (the member itself: on its own again) */
    NpObjGroup g;
    memset(&g, 0, sizeof g);
    g.member = obj_of(member, 0, 0), g.root = obj_of(root, 0, 0), g.flags = flags;
    objs_send(c, NP_EV_OBJ_GROUP, NP_VARIANT_CHILD, 0, &g, 1);
}
static void boss_hit(Client *c, uint64_t key, uint16_t epoch, int32_t amount) {   /* (a hit on our copy; 0 a stun) */
    uint8_t buf[sizeof(NpObj) + sizeof(NpObjHit)];
    NpObjHit hit;
    memset(&hit, 0, sizeof hit);
    hit.amount = amount;
    const NpObj e = obj_of(key, epoch, 1);
    memcpy(buf, &e, sizeof e), memcpy(buf + sizeof e, &hit, sizeof hit);
    objs_send(c, NP_EV_OBJ_DAMAGE, NP_VARIANT_CHILD, 0, buf, 1);
}
static void boss_answer(Client *c, uint64_t key, uint16_t epoch, int32_t life, int32_t most) {   /* (an owner's STATE) */
    uint8_t buf[sizeof(NpObj) + sizeof(NpObjPose)];
    boss_posed(buf, key, epoch, life, most);
    objs_send(c, NP_EV_OBJ_STATE, NP_VARIANT_CHILD, 0, buf, 1);
}
/* an owner's SAMPLE of one in a state (NP_OBJ_STATE_*) and an animation */
static void boss_sample(Client *c, uint64_t key, uint16_t epoch, int32_t life, int32_t most, uint8_t state, const char *anim) {
    uint8_t buf[sizeof(NpObj) + sizeof(NpObjPose)];
    NpObjPose s;
    boss_posed(buf, key, epoch, life, most);
    memcpy(&s, buf + sizeof(NpObj), sizeof s);
    s.state = state, s.anim_n = (uint8_t)strlen(anim), memcpy(s.anim, anim, s.anim_n);
    memcpy(buf + sizeof(NpObj), &s, sizeof s);
    objs_send(c, NP_EV_OBJ_SAMPLE, NP_VARIANT_CHILD, 0, buf, 1);
}
/* the next enemies' event of a kind with an entry about one enemy within ms, to whom (who) and at what epoch (-1 any), any of its
   entries (others passed over): 1 and that entry's pose (when it has one); 0 none */
static int obj_heard_entry(Client *c, int ms, unsigned kind, uint64_t key, int who, int epoch, NpObjPose *pose) {
    const long long until = now_ms() + ms;
    const size_t es = np_obj_entry(kind);
    uint8_t t, *pl;
    size_t n;
    while (now_ms() < until) {
        if (!recv_frame(c, (int)(until - now_ms()), &t, &pl, &n)) return 0;
        if (t != NP_EVENT || n < 3 + sizeof(NpObjs) || (unsigned)(pl[1] | pl[2] << 8) != kind) continue;
        NpObjs h;
        memcpy(&h, pl + 3, sizeof h);
        if (n != 3 + sizeof h + h.count * es) continue;
        for (uint16_t k = 0; k < h.count; k++) {
            NpObj e;
            memcpy(&e, pl + 3 + sizeof h + k * es, sizeof e);
            if (e.key != key || (who >= 0 && e.who != who) || (epoch >= 0 && e.epoch != epoch)) continue;
            if (pose && es == sizeof e + sizeof *pose) memcpy(pose, pl + 3 + sizeof h + k * es + sizeof e, sizeof *pose);
            return 1;
        }
    }
    return 0;
}
/* whether, within ms, one enemy's owner is asked to hand it over or it changes owner (others' events passed over) */
static int obj_stirred(Client *c, int ms, uint64_t key) {
    const long long until = now_ms() + ms;
    uint8_t t, *pl;
    size_t n;
    while (now_ms() < until) {
        if (!recv_frame(c, (int)(until - now_ms()), &t, &pl, &n)) return 0;
        if (t != NP_EVENT || n < 3 + sizeof(NpObjs)) continue;
        const unsigned kind = (unsigned)(pl[1] | pl[2] << 8);
        NpObjs h;
        memcpy(&h, pl + 3, sizeof h);
        if ((kind != NP_EV_OBJ_ASK && kind != NP_EV_OBJ_OWNER) || n != 3 + sizeof h + h.count * np_obj_entry(kind)) continue;
        for (uint16_t k = 0; k < h.count; k++) {
            NpObj e;
            memcpy(&e, pl + 3 + sizeof h + k * sizeof e, sizeof e);
            if (e.key == key) return 1;
        }
    }
    return 0;
}
/* the ASKs one player hears in ms (two players' places given every 400 ms: p NULL none), each one's enemy and to whom, up to
   most: their count */
static int asks_heard(Client *c, int ms, Client *p, float px, Client *q, float qx, uint64_t *keys, uint8_t *to, int most) {
    const long long until = now_ms() + ms;
    long long placed = 0;
    int got = 0;
    uint8_t t, *pl;
    size_t n;
    while (now_ms() < until) {
        if (p && now_ms() - placed >= 400) at_place(p, px), at_place(q, qx), placed = now_ms();
        const long long left = until - now_ms(), next = p ? placed + 400 - now_ms() : left;
        if (!recv_frame(c, (int)(left < next ? left : next), &t, &pl, &n)) continue;
        if (t != NP_EVENT || n < 3 + sizeof(NpObjs) || (unsigned)(pl[1] | pl[2] << 8) != NP_EV_OBJ_ASK) continue;
        NpObjs h;
        memcpy(&h, pl + 3, sizeof h);
        if (n != 3 + sizeof h + h.count * sizeof(NpObj)) continue;
        for (uint16_t k = 0; k < h.count && got < most; k++) {
            NpObj e;
            memcpy(&e, pl + 3 + sizeof h + k * sizeof e, sizeof e);
            keys[got] = e.key, to[got] = e.who, got++;
        }
    }
    return got;
}
static int asked(const uint64_t *keys, const uint8_t *to, int n, uint64_t key, int who) {   /* (who -1: to anyone) */
    for (int k = 0; k < n; k++)
        if (keys[k] == key && (who < 0 || to[k] == who)) return 1;
    return 0;
}

static int boss_check(void) {
    Client a, b, c, d;
    size_t n;
    NpObjPose s;
    uint64_t keys[64];
    uint8_t to[64], buf[4 * (sizeof(NpObj) + sizeof(NpObjPose))];
    const size_t ps = sizeof(NpObj) + sizeof(NpObjPose);
    int k;
    /* (a lobby of its own for the fight's 60 s, checked last: Dara's boss R3, Twinrova's battle manager, and its part P4 her game
       made; its part P3 Cass's game made; a plain one E3) */
    const uint64_t r3 = 0xb055000000000003ULL, e3 = 0xe000000000000003ULL, p4 = 0xb0550000000000b4ULL, p3 = 0xb0550000000000b3ULL;
    const uint64_t lock_keys[4] = {r3, e3, p4, p3};
    const uint8_t lock_flags[4] = {NP_OBJ_AWAKE | NP_OBJ_BOSS, NP_OBJ_AWAKE, NP_OBJ_AWAKE, NP_OBJ_AWAKE};
    connect_to(&c), hello(&c, "Cass");
    CHECK(join(&c, "boss-lock", "a long secret", &n) == NP_JOINED, "Cass makes the second lobby");
    connect_to(&d), hello(&d, "Dara");
    CHECK(join(&d, "boss-lock", "a long secret", &n) == NP_JOINED, "Dara joins it");
    scene(&c, "HyruleField"), scene(&d, "HyruleField");
    boss_here(&d, lock_keys, lock_flags, 3, 0);
    CHECK(obj_heard_entry(&d, 3000, NP_EV_OBJ_OWNER, r3, d.id, 0, NULL), "Dara's boss, hers");
    boss_here(&c, lock_keys, lock_flags, 4, 0);
    CHECK(obj_heard_entry(&c, 3000, NP_EV_OBJ_OWNER, p3, c.id, 0, NULL), "the part Cass's game made, hers");
    boss_here(&d, lock_keys, lock_flags, 4, 0);
    CHECK(obj_heard_entry(&d, 3000, NP_EV_OBJ_OWNER, p3, c.id, 0, NULL) && obj_heard_entry(&d, 3000, NP_EV_OBJ_OWNER, p3, c.id, 0, NULL),
          "Dara's game has it too");
    boss_group(&d, p4, r3, NP_GROUP_BOSS | NP_GROUP_MANAGER), boss_group(&c, p3, r3, NP_GROUP_BOSS | NP_GROUP_MANAGER);
    CHECK(obj_heard_entry(&d, 400, NP_EV_OBJ_OWNER, p3, d.id, 1, NULL), "a part first listed 3 s ago or less: at once to its root's owner");
    boss_posed(buf, r3, 0, 20, 30), boss_posed(buf + ps, e3, 0, 5, 10), boss_posed(buf + 2 * ps, p3, 1, 4, 10);
    boss_posed(buf + 3 * ps, p4, 0, 4, 10);
    objs_send(&d, NP_EV_OBJ_SAMPLE, NP_VARIANT_CHILD, 0, buf, 4);
    CHECK(obj_heard_entry(&c, 3000, NP_EV_OBJ_SAMPLE, p3, -1, 1, NULL), "the part's owner's samples relayed");
    boss_hit(&c, p3, 1, 2), boss_hit(&c, e3, 0, 1);   /* (the hit on P3 marks its group's fight, 60 s, P4's too; the plain one's 12 s) */
    CHECK(obj_heard_entry(&d, 3000, NP_EV_OBJ_DAMAGE, p3, -1, -1, NULL) && obj_heard_entry(&d, 3000, NP_EV_OBJ_DAMAGE, e3, -1, -1, NULL),
          "the hits to their owner");
    const long long lock_at = now_ms();
    boss_hit(&c, p3, 1, 0);   /* (a stun nothing else holds back: never changed, no hit of its owner's) */
    CHECK(obj_heard_entry(&d, 3000, NP_EV_OBJ_DAMAGE, p3, -1, -1, NULL), "a stun on a part to its owner");
    CHECK(asks_heard(&d, 700, NULL, 0, NULL, 0, keys, to, 64) == 0, "Twinrova's battle manager's group: no stun moves it");

    /* (Tyler's bosses R and Z and a plain one E; the parts P1 and P2 Amber's game made, and P5, which her game alone has) */
    const uint64_t r = 0xb0550000000000a1ULL, e = 0xe000000000000001ULL, z = 0xb0550000000000c1ULL, p1 = 0xb0550000000000b1ULL,
                   p2 = 0xb0550000000000b2ULL, p5 = 0xb0550000000000b5ULL;
    const uint64_t all[6] = {r, e, z, p1, p2, p5};
    const uint8_t flags[6] = {NP_OBJ_AWAKE | NP_OBJ_BOSS, NP_OBJ_AWAKE, NP_OBJ_AWAKE | NP_OBJ_BOSS, NP_OBJ_AWAKE, NP_OBJ_AWAKE, NP_OBJ_AWAKE};
    connect_to(&a), hello(&a, "Amber");
    CHECK(join(&a, "boss", "a long secret", &n) == NP_JOINED, "Amber makes the lobby");
    connect_to(&b), hello(&b, "Tyler");
    CHECK(join(&b, "boss", "a long secret", &n) == NP_JOINED, "Tyler joins it");
    scene(&a, "HyruleField"), scene(&b, "HyruleField");
    boss_here(&b, all, flags, 3, 0);
    CHECK(obj_heard_entry(&b, 3000, NP_EV_OBJ_OWNER, z, b.id, 0, NULL), "Tyler's, his");
    boss_here(&a, all + 3, flags + 3, 3, 0);
    CHECK(obj_heard_entry(&a, 3000, NP_EV_OBJ_OWNER, p2, a.id, 0, NULL), "the parts Amber's game made, hers");
    boss_here(&b, all, flags, 4, 0);
    CHECK(obj_heard_entry(&b, 3000, NP_EV_OBJ_OWNER, p1, a.id, 0, NULL) && obj_heard_entry(&b, 3000, NP_EV_OBJ_OWNER, p1, a.id, 0, NULL),
          "Tyler's game has P1 too");
    boss_group(&a, p1, r, NP_GROUP_BOSS);
    CHECK(!obj_heard_entry(&b, 500, NP_EV_OBJ_OWNER, p1, b.id, -1, NULL), "a link from a game that has not the root: refused");
    boss_group(&b, p2, r, NP_GROUP_BOSS);
    boss_here(&a, all, flags, 6, 0), boss_here(&b, all, flags, 5, 0);
    CHECK(obj_heard_entry(&a, 3000, NP_EV_OBJ_OWNER, z, b.id, 0, NULL) && obj_heard_entry(&b, 3000, NP_EV_OBJ_OWNER, p2, a.id, 0, NULL),
          "both games have them all but P5");
    CHECK(!obj_heard_entry(&a, 600, NP_EV_OBJ_ASK, p2, -1, -1, NULL), "a link from a game that has not the part: refused");
    boss_group(&a, p1, r, NP_GROUP_BOSS), boss_group(&a, p5, r, NP_GROUP_BOSS);
    CHECK(obj_heard_entry(&b, 400, NP_EV_OBJ_OWNER, p1, b.id, 1, NULL), "a part first listed 3 s ago or less: at once to its root's owner");
    CHECK(!obj_stirred(&a, 600, p5), "a part its root's owner's game has not: neither moved nor asked over to it");

    /* (Amber 5 m from them, Tyler 100 m: the plain one asked over to her, the bosses not) */
    boss_posed(buf, r, 0, 20, 30), boss_posed(buf + ps, e, 0, 5, 10), boss_posed(buf + 2 * ps, z, 0, 50, 60);
    boss_posed(buf + 3 * ps, p1, 1, 8, 10);
    objs_send(&b, NP_EV_OBJ_SAMPLE, NP_VARIANT_CHILD, 0, buf, 4);
    k = asks_heard(&b, 5000, &a, 5, &b, 100, keys, to, 64);
    CHECK(asked(keys, to, k, e, a.id), "a plain one: asked over to the nearer player");
    CHECK(!asked(keys, to, k, r, -1) && !asked(keys, to, k, z, -1), "a boss: no nearer player takes it");

    /* (a part linked to a part that follows a root of another owner: it follows that root (a chain cut short), its owner asked to
       hand it over) */
    boss_group(&a, p2, p1, NP_GROUP_BOSS);
    CHECK(obj_heard_entry(&a, 3000, NP_EV_OBJ_ASK, p2, b.id, 0, NULL), "a part follows its root's owner: its owner asked");
    boss_answer(&a, p2, 0, 4, 10);
    CHECK(obj_heard_entry(&b, 3000, NP_EV_OBJ_STATE, p2, -1, 1, &s) && s.life == 4 && obj_heard_entry(&b, 3000, NP_EV_OBJ_OWNER, p2, b.id, 1, NULL),
          "and handed over with its state");

    /* (a hit that takes life: to its owner, the boss kept) */
    boss_hit(&a, r, 0, 5);
    CHECK(obj_heard_entry(&b, 3000, NP_EV_OBJ_DAMAGE, r, -1, -1, NULL), "a hit on a boss's copy to its owner");
    CHECK(!obj_heard_entry(&b, 700, NP_EV_OBJ_ASK, r, -1, -1, NULL), "a hit that takes life never moves a boss");

    /* (its owner's own hit, its life down with no hit just before: for 6 s no stun moves it, a stun on a part of it neither; nor a
       stun on a part within 6 s of its owner's own hit on that part) */
    wait_ms(1100);
    boss_posed(buf, r, 0, 15, 30), objs_send(&b, NP_EV_OBJ_SAMPLE, NP_VARIANT_CHILD, 0, buf, 1);
    const long long hit_at = now_ms();
    CHECK(obj_heard_entry(&a, 3000, NP_EV_OBJ_SAMPLE, r, -1, 0, &s) && s.life == 15, "its owner's own hit sampled");
    boss_hit(&a, p1, 1, 0);
    const long long stun_at = now_ms();
    CHECK(obj_heard_entry(&b, 3000, NP_EV_OBJ_DAMAGE, p1, -1, -1, NULL), "a stun on a part to its owner");
    CHECK(!obj_heard_entry(&b, 700, NP_EV_OBJ_ASK, r, -1, -1, NULL), "a stun on a part within 6 s of its owner's own hit on the boss: kept");
    while (now_ms() < stun_at + 1200) wait_ms(50);
    boss_posed(buf, p1, 1, 6, 10), objs_send(&b, NP_EV_OBJ_SAMPLE, NP_VARIANT_CHILD, 0, buf, 1);
    const long long part_hit_at = now_ms();
    CHECK(obj_heard_entry(&a, 3000, NP_EV_OBJ_SAMPLE, p1, -1, 1, &s) && s.life == 6, "its owner's own hit on the part sampled");
    while (now_ms() < hit_at + 6300) wait_ms(50);
    boss_hit(&a, p1, 1, 0);
    CHECK(obj_heard_entry(&b, 3000, NP_EV_OBJ_DAMAGE, p1, -1, -1, NULL) && !obj_heard_entry(&b, 700, NP_EV_OBJ_ASK, r, -1, -1, NULL),
          "6 s after its owner's own hit on the boss, a stun on a part within 6 s of its own hit on that part: kept");

    /* (6 s on, a stun by a player who has just paused: kept; then a stun on one of its parts: the boss to the stunner, and its
       parts with it) */
    while (now_ms() < part_hit_at + 6300) wait_ms(50);
    boss_here(&a, all, flags, 6, NP_PLAYER_PAUSED), boss_hit(&a, p1, 1, 0);
    CHECK(obj_heard_entry(&b, 3000, NP_EV_OBJ_DAMAGE, p1, -1, -1, NULL) && !obj_heard_entry(&b, 700, NP_EV_OBJ_ASK, r, -1, -1, NULL),
          "a stun by a paused player: kept");
    boss_here(&a, all, flags, 6, 0), boss_hit(&a, p1, 1, 0);
    CHECK(obj_heard_entry(&b, 3000, NP_EV_OBJ_ASK, r, a.id, 0, NULL), "a stun on a part: its root asked over to the stunner");
    boss_answer(&b, r, 0, 15, 30);
    CHECK(obj_heard_entry(&a, 3000, NP_EV_OBJ_STATE, r, -1, 1, &s) && s.life == 15, "the stunner given its state");
    CHECK(obj_heard_entry(&a, 3000, NP_EV_OBJ_OWNER, r, a.id, 1, NULL) && obj_heard_entry(&a, 400, NP_EV_OBJ_OWNER, p1, a.id, 2, NULL) &&
          obj_heard_entry(&a, 400, NP_EV_OBJ_OWNER, p2, a.id, 2, NULL), "its parts with it, at once");

    /* (a stun within 8 s of its last change: kept) */
    boss_hit(&b, r, 1, 0);
    CHECK(obj_heard_entry(&a, 3000, NP_EV_OBJ_DAMAGE, r, -1, -1, NULL), "a stun to its new owner");
    CHECK(!obj_heard_entry(&a, 700, NP_EV_OBJ_ASK, r, -1, -1, NULL), "a stun within 8 s of its last change: kept");

    /* (an owner paused 2 s gives up a boss, out of a fight too (a plain one: 6 s)) */
    boss_here(&b, all, flags, 5, NP_PLAYER_PAUSED);
    CHECK(!obj_heard_entry(&b, 1500, NP_EV_OBJ_ASK, z, -1, -1, NULL), "a paused owner keeps a boss 2 s");
    CHECK(obj_heard_entry(&b, 1500, NP_EV_OBJ_ASK, z, a.id, 0, NULL), "then it is asked over");
    boss_answer(&b, z, 0, 50, 60);
    CHECK(obj_heard_entry(&a, 3000, NP_EV_OBJ_OWNER, z, a.id, 1, NULL), "to the other");
    boss_here(&b, all, flags, 5, 0);
    wait_ms(200);

    /* (a dead owner gives up a boss at once (a plain one out of a fight: 10 s); a boss in its finish (life 0, by its last sample or
       its owner's answer) to nobody) */
    boss_posed(buf, r, 1, 0, 30), objs_send(&a, NP_EV_OBJ_SAMPLE, NP_VARIANT_CHILD, 0, buf, 1);
    boss_here(&a, all, flags, 6, NP_PLAYER_DEAD);
    k = asks_heard(&a, 1200, NULL, 0, NULL, 0, keys, to, 64);
    CHECK(asked(keys, to, k, z, b.id), "a dead owner: a boss asked over at once");
    CHECK(!asked(keys, to, k, e, -1), "a plain one out of a fight: not yet");
    CHECK(!asked(keys, to, k, r, -1), "a boss in its finish: kept");
    boss_answer(&a, z, 1, 50, 60);
    boss_posed(buf, r, 1, 5, 30), objs_send(&a, NP_EV_OBJ_SAMPLE, NP_VARIANT_CHILD, 0, buf, 1);
    CHECK(obj_heard_entry(&a, 1500, NP_EV_OBJ_ASK, r, b.id, 1, NULL), "its life back: asked over");
    boss_answer(&a, r, 1, 0, 30);
    CHECK(!obj_heard_entry(&b, 1200, NP_EV_OBJ_OWNER, r, -1, -1, NULL), "its owner's answer in its finish: kept");
    boss_posed(buf, r, 1, 5, 30), objs_send(&a, NP_EV_OBJ_SAMPLE, NP_VARIANT_CHILD, 0, buf, 1);
    CHECK(obj_heard_entry(&a, 1500, NP_EV_OBJ_ASK, r, b.id, 1, NULL), "its life back again: asked over");
    boss_answer(&a, r, 1, 5, 30);
    CHECK(obj_heard_entry(&b, 3000, NP_EV_OBJ_OWNER, r, b.id, 2, NULL) && obj_heard_entry(&b, 400, NP_EV_OBJ_OWNER, p1, b.id, 3, NULL) &&
          obj_heard_entry(&b, 400, NP_EV_OBJ_OWNER, p2, b.id, 3, NULL), "with its parts");
    CHECK(!obj_stirred(&a, 700, p5), "but not a part the new owner's game has not");
    boss_here(&a, all, flags, 6, 0);

    /* (an owner 3 s in an event of its own gives up a boss to a game in none, but not one attacking or whose pose (life or
       animation) changed 3 s ago or less; to a game in one, never) */
    boss_here(&b, all, flags, 5, NP_PLAYER_EVENT), boss_here(&a, all, flags, 6, NP_PLAYER_EVENT);
    boss_sample(&b, z, 2, 50, 60, NP_OBJ_STATE_ATTACKING, "");
    k = asks_heard(&b, 3800, NULL, 0, NULL, 0, keys, to, 64);
    CHECK(!asked(keys, to, k, r, -1) && !asked(keys, to, k, z, -1), "both games in an event: a boss kept");
    boss_sample(&b, r, 2, 5, 30, 0, "Attack1"), boss_here(&a, all, flags, 6, 0);
    k = asks_heard(&b, 2600, NULL, 0, NULL, 0, keys, to, 64);
    CHECK(!asked(keys, to, k, r, -1), "a game in none: a boss whose pose changed 3 s ago or less kept");
    CHECK(!asked(keys, to, k, z, -1), "and one attacking");
    boss_sample(&b, z, 2, 50, 60, 0, "");
    k = asks_heard(&b, 1700, NULL, 0, NULL, 0, keys, to, 64);
    CHECK(asked(keys, to, k, r, a.id) && asked(keys, to, k, z, a.id), "its owner 3 s in an event: asked over to a game in none");
    boss_answer(&b, r, 2, 5, 30), boss_answer(&b, z, 2, 50, 60);
    CHECK(obj_heard_entry(&a, 3000, NP_EV_OBJ_OWNER, r, a.id, 3, NULL), "handed over");
    const long long moved_at = now_ms();
    boss_here(&b, all, flags, 5, 0);

    /* (16 s on: the parts, on their own again, keep their group's 60 s fight, which a part's hit marked (no nearer player takes
       them); the plain one's 12 s over) */
    while (now_ms() < lock_at + 16000) wait_ms(50);
    boss_group(&d, p3, p3, 0), boss_group(&d, p4, p4, 0);
    k = asks_heard(&d, 4500, &c, 5, &d, 100, keys, to, 64);
    CHECK(asked(keys, to, k, e3, c.id), "a plain one 12 s after its fight: asked over to the nearer player");
    CHECK(!asked(keys, to, k, p3, -1) && !asked(keys, to, k, p4, -1) && !asked(keys, to, k, r3, -1),
          "a boss's fight, which a hit on one of its parts marks for the whole group: 60 s");

    /* (a stun 8 s after the boss's last change of owner: to the stunner again) */
    while (now_ms() < moved_at + 8200) wait_ms(50);
    boss_hit(&b, r, 3, 0);
    CHECK(obj_heard_entry(&a, 3000, NP_EV_OBJ_ASK, r, b.id, 3, NULL), "a stun 8 s after its last change: asked over to the stunner");
    boss_answer(&a, r, 3, 5, 30);
    CHECK(obj_heard_entry(&b, 3000, NP_EV_OBJ_OWNER, r, b.id, 4, NULL) && obj_heard_entry(&b, 400, NP_EV_OBJ_OWNER, p1, b.id, 5, NULL) &&
          obj_heard_entry(&b, 400, NP_EV_OBJ_OWNER, p2, b.id, 5, NULL), "with its parts");

    /* (a root linked to another root of another owner, as Twinrova to her battle manager: its parts follow that one too, all
       asked over at once) */
    boss_group(&b, r, z, NP_GROUP_BOSS);
    CHECK(obj_heard_entry(&b, 1500, NP_EV_OBJ_ASK, r, a.id, 4, NULL) && obj_heard_entry(&b, 150, NP_EV_OBJ_ASK, p1, a.id, 5, NULL) &&
          obj_heard_entry(&b, 150, NP_EV_OBJ_ASK, p2, a.id, 5, NULL), "a root linked to another: its parts follow that one, at once");
    printf("ok: a boss's links taken only from a game that has both (a chain cut short), a fresh part at once to its root's owner, a "
           "part asked over to it, the group moved whole at once (not a part the new owner's game has not), no nearer player for a "
           "boss, a hit that takes life kept, a stun's hand-over but not by a paused player, nor within 6 s of its owner's own hit "
           "on the boss or that part, nor 8 s of its last change, none for Twinrova's battle manager's group, a paused owner 2 s, a "
           "dead one at once, its finish kept, an owner's own event (not while the boss attacks or its pose changes), the 60 s "
           "fight a part's hit marks for its group, a root linked under another with its parts\n");
    return 0;
}

int main(int argc, char **argv) {
#ifdef _WIN32
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
    if (argc >= 5 && !strcmp(argv[1], "seed-put")) {
        if (argc > 6) host = argv[6];
        if (argc > 7) port = argv[7];
        return seed_put_mode(argv[2], argv[3], argv[4], argc > 5 ? atoi(argv[5]) : 60);
    }
    if (argc >= 5 && !strcmp(argv[1], "seed-get")) {
        if (argc > 5) host = argv[5];
        if (argc > 6) port = argv[6];
        return seed_get_mode(argv[2], argv[3], argv[4]);
    }
    if (argc >= 2 && !strcmp(argv[1], "seed")) {
        if (argc > 2) host = argv[2];
        if (argc > 3) port = argv[3];
        return seed_check();
    }
    if (argc >= 2 && !strcmp(argv[1], "smoke")) {
        if (argc > 2) host = argv[2];
        if (argc > 3) port = argv[3];
        return smoke();
    }
    if (argc >= 2 && !strcmp(argv[1], "objs")) {
        if (argc > 2) host = argv[2];
        if (argc > 3) port = argv[3];
        return objs_check();
    }
    if (argc >= 2 && !strcmp(argv[1], "made")) {
        if (argc > 2) host = argv[2];
        if (argc > 3) port = argv[3];
        return made_check();
    }
    if (argc >= 2 && !strcmp(argv[1], "boss")) {
        if (argc > 2) host = argv[2];
        if (argc > 3) port = argv[3];
        return boss_check();
    }
    if (argc >= 5 && !strcmp(argv[1], "peer")) {
        if (argc > 6) host = argv[6];
        if (argc > 7) port = argv[7];
        return peer(argv[2], argv[3], argv[4], argc > 5 ? atoi(argv[5]) : 60);
    }
    if (argc >= 4 && !strcmp(argv[1], "save")) {
        int nb = argc - 4;
        for (int i = 4; i < argc; i++)
            if (!strcmp(argv[i], "--")) {
                nb = i - 4;
                if (i + 1 < argc) host = argv[i + 1];
                if (i + 2 < argc) port = argv[i + 2];
                break;
            }
        return save_mode(argv[2], argv[3], nb, argv + 4);
    }
    fprintf(stderr, "usage: %s smoke [host] [port] | objs [host] [port] | made [host] [port] | boss [host] [port] | seed [host] [port] | seed-put LOBBY PASSWORD FILE [seconds] [host] [port] | "
                    "seed-get LOBBY PASSWORD OUT [host] [port] | peer LOBBY PASSWORD MAP [seconds] [host] [port] | save LOBBY PASSWORD "
                    "[f:HASH|k:KEY|d:HASH|s:HASH:STEP|a:HASH:CHANGE|v:HASH:VALUE...] [-- host port]\n", argv[0]);
    return 2;
}
