/* Triforce co-op server (draft): lobbies of up to NP_MAX_PLAYERS, each one shared world. It relays and arbitrates, it never
   runs the game. One thread, non-blocking sockets, poll().

   Per connection: NP_KEY each way (netplay_crypto.h: every frame after is sealed); HELLO (name) -> WELCOME; JOIN (lobby, proof
   of its password) -> JOINED + PEER_IN to the others, or CREATE_ASK when there is no such lobby and CREATE (its verifier)
   makes it. The password itself never reaches the server. Then POSE and
   EVENT are relayed to the lobby's others with the sender's id put in front by the server. The save: the first player to
   ask with a save loaded (SAVE_ASK) seeds the lobby's with theirs (SEED, then their items, then SEEDED); every other gets
   the lobby's whole save then ALL, and makes theirs the same. Then SAVE items (flags up, keys, flags lowered, quests'
   steps, counts' changes, values) are kept by the lobby, each once (a step: the furthest; a count: the changes summed; a
   value: the last), and only what is new goes to the others in the save (a count: to everyone, as its sum). A lobby's
   rules (CREATE's) go to each who joins. Every frame is checked for its size and its state; a connection over its byte rate is closed.

   Usage: triforce-coop-server [--port N] [--bind ADDR] [--max-lobbies N] */
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET Sock;
#define BAD_SOCK INVALID_SOCKET
#define poll WSAPoll
#define sock_close closesocket
#define WOULD_BLOCK() (WSAGetLastError() == WSAEWOULDBLOCK)
#else
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
typedef int Sock;
#define BAD_SOCK (-1)
#define sock_close close
#define WOULD_BLOCK() (errno == EAGAIN || errno == EWOULDBLOCK)
#endif
#include <stdarg.h>
#include <time.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "netplay_proto.h"
#include "netplay_crypto.h"

#define MAX_CONNS 256
#define OUT_CAP (256u << 10)           /* a client this far behind is dropped */
#define RATE_BYTES 64000.0             /* a second, steady */
#define RATE_BURST 192000.0
#define HELLO_MS 10000                 /* to say HELLO and JOIN after connecting */

typedef struct {
    Sock fd;
    int state;                          /* 0 free, 1 connected, 2 said hello, 3 in a lobby */
    int lobby;
    uint8_t id;
    char name[NP_NAME + 1];
    char addr[64];
    uint8_t in[2 + NP_SEALED_MAX];
    int keyed;                          /* (the exchange done: every frame sealed) */
    uint8_t secret[32], pub[32];
    NpSession ses;
    char pending_lobby[NP_NAME + 1];    /* (a JOIN of a lobby not there yet: CREATE_ASK sent, its proof kept) */
    uint8_t pending_proof[32];
    uint32_t scene, audience;           /* (its scene, 0 none; the audience it was last told) */
    uint8_t appear[NP_APPEAR_MAX];      /* (its look as it last sent it: given to whoever joins) */
    int save;                           /* (0 not asked; 1 waiting for the seeder; 2 seeding; 3 in the save) */
    size_t appear_n;
    size_t in_n;
    uint8_t *out;
    size_t out_n;
    double tokens;
    long long since_ms, rate_ms;
    int closing;                        /* close once the output is sent */
} Conn;

/* a lobby's save items of one kind: their names (a flag's hash, a key, a quest's or a value's hash) with a value each (a
   step, a count, a value), open addressing, 0 never kept */
typedef struct {
    uint64_t *k;
    uint32_t *v;
    uint32_t n, cap;
} Set;

static uint64_t mix(uint64_t x) {
    x ^= x >> 33, x *= 0xff51afd7ed558ccdULL, x ^= x >> 33;
    return x;
}
static int set_grow(Set *s) {
    const uint32_t cap = s->cap ? s->cap * 2 : 256;
    uint64_t *k = (uint64_t *)calloc(cap, 8);
    uint32_t *v = (uint32_t *)calloc(cap, 4);
    if (!k || !v) {
        free(k), free(v);
        return 0;
    }
    for (uint32_t i = 0; i < s->cap; i++)
        if (s->k[i]) {
            uint32_t j = (uint32_t)mix(s->k[i]) & (cap - 1);
            while (k[j]) j = (j + 1) & (cap - 1);
            k[j] = s->k[i], v[j] = s->v[i];
        }
    free(s->k), free(s->v);
    s->k = k, s->v = v, s->cap = cap;
    return 1;
}
/* an item into its set by how its kind merges (SET_ONCE, SET_MAX, SET_ADD: v a change, SET_LAST): 1 new or changed (*now
   the value kept), 0 not, -1 no room */
enum { SET_ONCE, SET_MAX, SET_ADD, SET_LAST };
static int set_put(Set *s, uint64_t key, uint32_t v, int how, uint32_t *now) {
    if (!key) return 0;
    if ((s->n + 1) * 2 > s->cap && (s->n >= NP_SAVE_MAX || !set_grow(s))) return -1;
    for (uint32_t i = (uint32_t)mix(key) & (s->cap - 1);; i = (i + 1) & (s->cap - 1)) {
        if (!s->k[i]) {
            s->k[i] = key, s->v[i] = v, s->n++, *now = v;
            return 1;
        }
        if (s->k[i] != key) continue;
        const uint32_t was = s->v[i];
        if (how == SET_MAX && v > was) s->v[i] = v;
        else if (how == SET_ADD) s->v[i] = (uint32_t)((int32_t)was + (int32_t)v);
        else if (how == SET_LAST) s->v[i] = v;
        *now = s->v[i];
        return s->v[i] != was;
    }
}
/* the set each kind is kept in (a count's changes in the counts'), how it merges */
static int set_of(uint8_t kind) { return kind == NP_SV_ADD || kind == NP_SV_COUNT ? 4 : kind == NP_SV_SET ? 5 : kind - 1; }
static int merge_of(uint8_t kind) { return kind == NP_SV_STEP ? SET_MAX : kind == NP_SV_ADD ? SET_ADD : kind == NP_SV_SET ? SET_LAST : SET_ONCE; }

typedef struct {
    int used;
    char name[NP_NAME + 1];
    uint8_t verifier[32];
    Set save[6];   /* (flags up, keys, flags lowered, steps, counts, values: set_of) */
    NpRules rules;
    int seeded;    /* (its save given by its first: then the others' made the same) */
} Lobby;

static Conn conns[MAX_CONNS];
static Lobby *lobbies;
static int max_lobbies = 64;

static long long now_ms(void) {
#ifdef _WIN32
    return (long long)GetTickCount64();
#else
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (long long)t.tv_sec * 1000 + t.tv_nsec / 1000000;
#endif
}

static void say(const char *fmt, ...) {
    char line[512];
    va_list a;
    va_start(a, fmt);
    vsnprintf(line, sizeof line, fmt, a);
    va_end(a);
    time_t t = time(NULL);
    char ts[32];
    strftime(ts, sizeof ts, "%Y-%m-%d %H:%M:%S", localtime(&t));
    printf("[%s] %s\n", ts, line);
    fflush(stdout);
}

static int set_nonblocking(Sock s) {
#ifdef _WIN32
    u_long on = 1;
    return ioctlsocket(s, FIONBIO, &on) == 0;
#else
    const int f = fcntl(s, F_GETFL, 0);
    return f >= 0 && fcntl(s, F_SETFL, f | O_NONBLOCK) == 0;
#endif
}

/* a fixed-size name field: printable ASCII, NUL-padded, 1 character at least (password: may be empty) */
static int take_text(const uint8_t *p, size_t cap, char *out, int may_be_empty) {
    size_t n = 0;
    while (n < cap && p[n]) n++;
    for (size_t i = n; i < cap; i++)
        if (p[i]) return 0;
    for (size_t i = 0; i < n; i++)
        if (p[i] < 0x20 || p[i] > 0x7e) return 0;
    memcpy(out, p, n), out[n] = 0;
    return n > 0 || may_be_empty;
}

static void send_frame(Conn *c, uint8_t type, const void *a, size_t an, const void *b, size_t bn) {
    const size_t n = an + bn;
    if (c->closing || n > NP_MAX_PAYLOAD) return;
    if (c->out_n + 2 + NP_SEALED_MAX > OUT_CAP) {
        say("%s (%s): too far behind, dropped", c->name, c->addr);
        c->closing = 2;
        return;
    }
    uint8_t *o = c->out + c->out_n;
    if (c->keyed) {
        c->out_n += np_seal(&c->ses.tx, o, type, a, an, b, bn);
        return;
    }
    o[0] = (uint8_t)n, o[1] = (uint8_t)(n >> 8), o[2] = type;   /* (in the clear: NP_KEY, or an NP_ERROR before it) */
    if (an) memcpy(o + NP_HEADER, a, an);
    if (bn) memcpy(o + NP_HEADER + an, b, bn);
    c->out_n += NP_HEADER + n;
}

static void send_error(Conn *c, uint8_t code, const char *text) {
    send_frame(c, NP_ERROR, &code, 1, text, strlen(text));
    c->closing = 1;
    say("%s (%s): %s", c->name[0] ? c->name : "?", c->addr, text);
}

static void to_lobby(int lobby, const Conn *except, uint8_t type, const void *a, size_t an, const void *b, size_t bn) {
    for (int i = 0; i < MAX_CONNS; i++)
        if (conns[i].state == 3 && conns[i].lobby == lobby && &conns[i] != except) send_frame(&conns[i], type, a, an, b, bn);
}

static int lobby_count(int lobby) {
    int n = 0;
    for (int i = 0; i < MAX_CONNS; i++) n += conns[i].state == 3 && conns[i].lobby == lobby;
    return n;
}

/* every player of the lobby told who shares their scene, when that changed (NP_AUDIENCE) */
static void audiences(int l) {
    for (int i = 0; i < MAX_CONNS; i++) {
        Conn *c = &conns[i];
        if (c->state != 3 || c->lobby != l) continue;
        uint32_t mask = 0;
        for (int k = 0; k < MAX_CONNS && c->scene; k++) {
            const Conn *o = &conns[k];
            if (o != c && o->state == 3 && o->lobby == l && o->scene == c->scene) mask |= 1u << o->id;
        }
        if (mask == c->audience) continue;
        c->audience = mask;
        const uint8_t m[4] = {(uint8_t)mask, (uint8_t)(mask >> 8), (uint8_t)(mask >> 16), (uint8_t)(mask >> 24)};
        send_frame(c, NP_AUDIENCE, m, 4, NULL, 0);
    }
}

static void lobby_free(int l) {
    for (int k = 0; k < 6; k++) free(lobbies[l].save[k].k), free(lobbies[l].save[k].v);
    memset(&lobbies[l], 0, sizeof lobbies[l]);
}

static void save_dump(Conn *c, int l);
static void leave(Conn *c) {
    if (c->state != 3) return;
    const int l = c->lobby;
    const int seeding = c->save == 2;
    c->state = 2, c->audience = 0, c->save = 0;
    if (seeding) {   /* (gone before the lobby's save was whole: it starts again, from the next to have asked) */
        for (int k = 0; k < 6; k++) free(lobbies[l].save[k].k), free(lobbies[l].save[k].v);
        memset(lobbies[l].save, 0, sizeof lobbies[l].save);
        for (int i = 0; i < MAX_CONNS; i++)
            if (conns[i].state == 3 && conns[i].lobby == l && conns[i].save == 1) {
                const uint8_t st = NP_SAVE_SEED;
                conns[i].save = 2, send_frame(&conns[i], NP_SAVE_STATE, &st, 1, NULL, 0);
                say("%s seeds lobby '%s' instead", conns[i].name, lobbies[l].name);
                break;
            }
    }
    to_lobby(l, c, NP_PEER_OUT, &c->id, 1, NULL, 0);
    audiences(l);
    say("%s left lobby '%s' (%d left)", c->name, lobbies[l].name, lobby_count(l));
    if (!lobby_count(l)) {
        say("lobby '%s' closed", lobbies[l].name);
        lobby_free(l);
    }
}

static void conn_close(Conn *c) {
    leave(c);
    if (c->fd != BAD_SOCK) sock_close(c->fd);
    free(c->out);
    crypto_wipe(c->secret, sizeof c->secret), crypto_wipe(&c->ses, sizeof c->ses);
    memset(c, 0, sizeof *c);
    c->fd = BAD_SOCK;
}

static void enter(Conn *c, int l) {   /* (the proof good: in the lobby, its others told) */
    uint32_t taken = 0;
    for (int i = 0; i < MAX_CONNS; i++)
        if (conns[i].state == 3 && conns[i].lobby == l) taken |= 1u << conns[i].id;
    int id = -1;
    for (int k = 1; k <= NP_MAX_PLAYERS && id < 0; k++)
        if (!(taken & (1u << k))) id = k;
    if (id < 0) {
        send_error(c, NP_ERR_FULL, "the lobby is full");
        return;
    }
    c->lobby = l, c->id = (uint8_t)id, c->state = 3, c->pending_lobby[0] = 0;
    /* JOINED: the lobby, the id, and the others */
    uint8_t buf[NP_NAME + 2 + NP_MAX_PLAYERS * (1 + NP_NAME)];
    memset(buf, 0, sizeof buf);
    memcpy(buf, lobbies[l].name, strlen(lobbies[l].name));
    buf[NP_NAME] = c->id;
    size_t at = NP_NAME + 2;
    uint8_t count = 0;
    uint8_t me[1 + NP_NAME];
    memset(me, 0, sizeof me);
    me[0] = c->id, memcpy(me + 1, c->name, strlen(c->name));
    for (int i = 0; i < MAX_CONNS; i++) {
        const Conn *o = &conns[i];
        if (o == c || o->state != 3 || o->lobby != l) continue;
        buf[at] = o->id, memcpy(buf + at + 1, o->name, strlen(o->name));
        at += 1 + NP_NAME, count++;
    }
    buf[NP_NAME + 1] = count;
    send_frame(c, NP_JOINED, buf, at, NULL, 0);
    send_frame(c, NP_RULES, &lobbies[l].rules, sizeof lobbies[l].rules, NULL, 0);
    to_lobby(l, c, NP_PEER_IN, me, sizeof me, NULL, 0);
    for (int i = 0; i < MAX_CONNS; i++)   /* (how everyone in the lobby looks) */
        if (&conns[i] != c && conns[i].state == 3 && conns[i].lobby == l && conns[i].appear_n)
            send_frame(c, NP_APPEAR, &conns[i].id, 1, conns[i].appear, conns[i].appear_n);
    if (c->appear_n) to_lobby(l, c, NP_APPEAR, &c->id, 1, c->appear, c->appear_n);   /* (ours, sent before we were in) */
    c->audience = 0;
    audiences(l);
    say("%s joined lobby '%s' as player %d (%d in it)", c->name, lobbies[l].name, id, lobby_count(l));
}

static int lobby_find(const char *name) {
    for (int i = 0; i < max_lobbies; i++)
        if (lobbies[i].used && !strcmp(lobbies[i].name, name)) return i;
    return -1;
}

static int proof_good(const Conn *c, const uint8_t verifier[32], const uint8_t proof[32]) {
    uint8_t want[32];
    np_proof(want, verifier, c->ses.transcript);
    const int good = !crypto_verify32(want, proof);
    crypto_wipe(want, sizeof want);
    return good;
}

/* JOIN: the lobby's name and the proof of its password. No such lobby: CREATE_ASK, the proof kept for CREATE */
static void join(Conn *c, const uint8_t *p, size_t n) {
    char lname[NP_NAME + 1];
    if (n != NP_NAME + 32 || !take_text(p, NP_NAME, lname, 0)) {
        send_error(c, NP_ERR_NAME, "the lobby's name is not printable text");
        return;
    }
    const int l = lobby_find(lname);
    if (l >= 0) {
        if (proof_good(c, lobbies[l].verifier, p + NP_NAME)) enter(c, l);
        else send_error(c, NP_ERR_PASSWORD, "wrong lobby password");
        return;
    }
    snprintf(c->pending_lobby, sizeof c->pending_lobby, "%s", lname);
    memcpy(c->pending_proof, p + NP_NAME, 32);
    uint8_t ask[NP_NAME];
    memset(ask, 0, sizeof ask), memcpy(ask, lname, strlen(lname));
    send_frame(c, NP_CREATE_ASK, ask, sizeof ask, NULL, 0);
}

/* CREATE: the verifier of the lobby JOIN asked for, which the JOIN's proof must match. Made in between: joined as JOIN would */
static void create(Conn *c, const uint8_t *p, size_t n) {
    char lname[NP_NAME + 1];
    if (n != NP_NAME + 32 + sizeof(NpRules) || !c->pending_lobby[0] || !take_text(p, NP_NAME, lname, 0) || strcmp(lname, c->pending_lobby)) {
        send_error(c, NP_ERR_ORDER, "CREATE only the lobby a JOIN asked for");
        return;
    }
    int l = lobby_find(lname);
    if (l >= 0) {
        if (proof_good(c, lobbies[l].verifier, c->pending_proof)) enter(c, l);
        else send_error(c, NP_ERR_PASSWORD, "wrong lobby password");
        return;
    }
    if (!proof_good(c, p + NP_NAME, c->pending_proof)) {
        send_error(c, NP_ERR_BAD, "the lobby's verifier does not match the JOIN's proof");
        return;
    }
    for (int i = 0; i < max_lobbies && l < 0; i++)
        if (!lobbies[i].used) l = i;
    if (l < 0) {
        send_error(c, NP_ERR_FULL, "the server has no room for another lobby");
        return;
    }
    lobbies[l].used = 1;
    snprintf(lobbies[l].name, sizeof lobbies[l].name, "%s", lname);
    memcpy(lobbies[l].verifier, p + NP_NAME, 32), memcpy(&lobbies[l].rules, p + NP_NAME + 32, sizeof(NpRules));
    say("lobby '%s' made by %s (%s, sync %#x)", lname, c->name, lobbies[l].rules.type == NP_LOBBY_RANDOMIZER ? "randomizer" : "vanilla",
        lobbies[l].rules.sync);
    enter(c, l);
}

/* NP_KEY: the version and the client's public key; ours back, then the session */
static void key_exchange(Conn *c, const uint8_t *p, size_t n) {
    if (n != 2 + 32) {
        send_error(c, NP_ERR_BAD, "a key frame of a wrong size");
        return;
    }
    const unsigned v = p[0] | p[1] << 8;
    if (v != NP_PROTO_VERSION) {
        char t[96];
        snprintf(t, sizeof t, "this server speaks version %d, the game %u: update one of them", NP_PROTO_VERSION, v);
        send_error(c, NP_ERR_VERSION, t);
        return;
    }
    if (!np_keypair(c->secret, c->pub)) {
        send_error(c, NP_ERR_BAD, "the server has no random numbers");
        return;
    }
    send_frame(c, NP_KEY, c->pub, 32, NULL, 0);
    if (!np_session(&c->ses, c->secret, c->pub, p + 2, 0)) {
        c->closing = 1;
        return;
    }
    crypto_wipe(c->secret, sizeof c->secret);
    c->keyed = 1;
}

/* to the lobby's players in its save (not one still waiting for it) */
static void to_save(int l, const Conn *except, const void *a, size_t an) {
    for (int i = 0; i < MAX_CONNS; i++)
        if (&conns[i] != except && conns[i].state == 3 && conns[i].lobby == l && conns[i].save == 3)
            send_frame(&conns[i], NP_SAVE, a, an, NULL, 0);
}

/* the lobby's whole save, NP_SAVE_BATCH bytes a frame, then ALL: the player is in the save from then on */
static void save_dump(Conn *c, int l) {
    uint8_t buf[1 + NP_SAVE_BATCH];
    size_t n = 1, items = 0;
    buf[0] = NP_SERVER_ID;
    static const uint8_t kinds[] = {NP_SV_FLAG, NP_SV_KEY, NP_SV_DOWN, NP_SV_STEP, NP_SV_COUNT, NP_SV_SET};
    for (size_t j = 0; j < sizeof kinds; j++) {
        const uint8_t kind = kinds[j];
        const Set *s = &lobbies[l].save[set_of(kind)];
        const size_t sz = np_sv_size(kind);
        for (uint32_t i = 0; i < s->cap; i++) {
            if (!s->k[i]) continue;
            if (n + sz > sizeof buf) send_frame(c, NP_SAVE, buf, n, NULL, 0), n = 1;
            buf[n] = kind;
            if (kind == NP_SV_KEY) memcpy(buf + n + 1, &s->k[i], 8);
            else {
                const uint32_t h = (uint32_t)s->k[i];
                memcpy(buf + n + 1, &h, 4);
                if (kind == NP_SV_STEP) buf[n + 5] = (uint8_t)s->v[i];
                else if (sz == 9) memcpy(buf + n + 5, &s->v[i], 4);
            }
            n += sz, items++;
        }
    }
    if (n > 1) send_frame(c, NP_SAVE, buf, n, NULL, 0);
    const uint8_t st = NP_SAVE_ALL;
    send_frame(c, NP_SAVE_STATE, &st, 1, NULL, 0);
    c->save = 3;
    say("%s given lobby '%s''s save: %zu items", c->name, lobbies[l].name, items);
}

/* SAVE_ASK: the lobby's save, or the player seeds it, or waits for its seeder */
static void save_ask(Conn *c) {
    const int l = c->lobby;
    if (c->save) return;
    if (lobbies[l].seeded) {
        save_dump(c, l);
        return;
    }
    for (int i = 0; i < MAX_CONNS; i++)
        if (conns[i].state == 3 && conns[i].lobby == l && conns[i].save == 2) {
            c->save = 1;
            return;
        }
    const uint8_t st = NP_SAVE_SEED;
    c->save = 2, send_frame(c, NP_SAVE_STATE, &st, 1, NULL, 0);
    say("%s seeds lobby '%s' with their save", c->name, lobbies[l].name);
}

/* SAVE_SEEDED: the lobby's save whole; those waiting get it */
static void save_seeded(Conn *c) {
    const int l = c->lobby;
    if (c->save != 2) return;
    lobbies[l].seeded = 1, c->save = 3;
    uint32_t total = 0;
    for (int k = 0; k < 6; k++) total += lobbies[l].save[k].n;
    say("lobby '%s' seeded by %s: %u items", lobbies[l].name, c->name, total);
    for (int i = 0; i < MAX_CONNS; i++)
        if (conns[i].state == 3 && conns[i].lobby == l && conns[i].save == 1) save_dump(&conns[i], l);
}

/* a player's save items: each kept by the lobby, and what is new given to the others in the save (a count's sum to all) */
static void save_items(Conn *c, const uint8_t *p, size_t n) {
    if (!n || n > NP_SAVE_BATCH) {
        send_error(c, NP_ERR_BAD, "save items of a wrong size");
        return;
    }
    if (c->save < 2) return;   /* (before the lobby's save reached it: nothing of its own counts yet) */
    Lobby *L = &lobbies[c->lobby];
    uint8_t news[1 + NP_SAVE_BATCH], sums[1 + NP_SAVE_BATCH];
    size_t nn = 1, sn = 1;
    news[0] = sums[0] = NP_SERVER_ID;
    for (size_t at = 0; at < n;) {
        const uint8_t kind = p[at];
        const size_t sz = np_sv_size(kind);
        if (!sz || kind == NP_SV_COUNT || at + sz > n) {
            send_error(c, NP_ERR_BAD, "a save item of no known kind or a wrong size");
            return;
        }
        uint64_t key = 0;
        uint32_t v = 0, now = 0;
        if (kind == NP_SV_KEY) memcpy(&key, p + at + 1, 8);
        else {
            uint32_t h;
            memcpy(&h, p + at + 1, 4);
            key = h;
            if (kind == NP_SV_STEP) v = p[at + 5];
            else if (sz == 9) memcpy(&v, p + at + 5, 4);
        }
        if (set_put(&L->save[set_of(kind)], key, v, merge_of(kind), &now) > 0) {
            if (kind == NP_SV_ADD) {
                const uint32_t h = (uint32_t)key;
                sums[sn] = NP_SV_COUNT, memcpy(sums + sn + 1, &h, 4), memcpy(sums + sn + 5, &now, 4), sn += 9;
            } else memcpy(news + nn, p + at, sz), nn += sz;
        }
        at += sz;
    }
    if (nn > 1) to_save(c->lobby, c, news, nn);   /* (the sender has them) */
    if (sn > 1) to_save(c->lobby, NULL, sums, sn);   /* (a sum: the sender's change may have met another's) */
}

static void on_frame(Conn *c, uint8_t type, const uint8_t *p, size_t n) {
    if (c->state == 1) {
        if (type != NP_HELLO) {
            send_error(c, NP_ERR_ORDER, "HELLO first");
            return;
        }
        if (n != NP_NAME) {
            send_error(c, NP_ERR_BAD, "a HELLO of a wrong size");
            return;
        }
        if (!take_text(p, NP_NAME, c->name, 0)) {
            send_error(c, NP_ERR_NAME, "the player's name is not printable text");
            return;
        }
        c->state = 2;
        const uint8_t w[2] = {0, NP_TICK_HZ};
        send_frame(c, NP_WELCOME, w, 2, NULL, 0);
        say("%s (%s) said hello", c->name, c->addr);
        return;
    }
    switch (type) {
    case NP_PING: if (n == 4) send_frame(c, NP_PONG, p, 4, NULL, 0); return;
    case NP_PONG: return;
    case NP_JOIN:
        if (c->state == 3) leave(c);
        join(c, p, n);
        return;
    case NP_APPEAR:   /* (kept; to the whole lobby when in one) */
        if (n < sizeof(NpAppear) || n > NP_APPEAR_MAX) {
            send_error(c, NP_ERR_BAD, "an appearance of a wrong size");
            return;
        }
        memcpy(c->appear, p, n), c->appear_n = n;
        if (c->state == 3) to_lobby(c->lobby, c, NP_APPEAR, &c->id, 1, p, n);
        return;
    case NP_CREATE: create(c, p, n); return;
    case NP_LEAVE: leave(c); return;
    default: break;
    }
    if (c->state != 3) {
        send_error(c, NP_ERR_ORDER, "JOIN a lobby first");
        return;
    }
    switch (type) {
    case NP_SCENE:
        if (n != 4) send_error(c, NP_ERR_BAD, "a scene of a wrong size");
        else c->scene = (uint32_t)(p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24), audiences(c->lobby);
        return;
    case NP_MOTION:   /* (to those in its scene alone: nobody else could see it) */
        if (n < sizeof(NpMotion) || n > NP_MAX_PAYLOAD - 1) send_error(c, NP_ERR_BAD, "a motion of a wrong size");
        else
            for (int i = 0; c->scene && i < MAX_CONNS; i++)
                if (conns[i].state == 3 && conns[i].lobby == c->lobby && &conns[i] != c && conns[i].scene == c->scene)
                    send_frame(&conns[i], NP_MOTION, &c->id, 1, p, n);
        return;
    case NP_EVENT:
        if (n < 2 || n > NP_MAX_PAYLOAD - 1) send_error(c, NP_ERR_BAD, "an event of a wrong size");
        else if ((p[0] | p[1] << 8) == NP_EV_FLAG) {   /* (to the sender's scene alone, and only of that scene) */
            NpFlagEvent e;
            if (n != 2 + sizeof e) {
                send_error(c, NP_ERR_BAD, "a flag event of a wrong size");
                return;
            }
            memcpy(&e, p + 2, sizeof e);
            for (int i = 0; c->scene && e.scene == c->scene && i < MAX_CONNS; i++)
                if (conns[i].state == 3 && conns[i].lobby == c->lobby && &conns[i] != c && conns[i].scene == c->scene)
                    send_frame(&conns[i], NP_EVENT, &c->id, 1, p, n);
        } else to_lobby(c->lobby, c, NP_EVENT, &c->id, 1, p, n);
        return;
    case NP_SAVE: save_items(c, p, n); return;
    case NP_SAVE_ASK: save_ask(c); return;
    case NP_SAVE_SEEDED: save_seeded(c); return;
    default: send_error(c, NP_ERR_BAD, "a frame of an unknown type");
    }
}

static void on_readable(Conn *c) {
    for (;;) {
        const size_t want = sizeof c->in - c->in_n;
        const long r = (long)recv(c->fd, (char *)c->in + c->in_n, (int)want, 0);
        if (r == 0) {
            c->closing = 2;
            return;
        }
        if (r < 0) {
            if (!WOULD_BLOCK()) c->closing = 2;
            return;
        }
        /* (the rate: bytes a second, with a burst) */
        const long long t = now_ms();
        c->tokens += (t - c->rate_ms) * (RATE_BYTES / 1000.0), c->rate_ms = t;
        if (c->tokens > RATE_BURST) c->tokens = RATE_BURST;
        c->tokens -= (double)r;
        if (c->tokens < 0) {
            send_error(c, NP_ERR_RATE, "sending too fast");
            return;
        }
        c->in_n += (size_t)r;
        size_t at = 0;
        while (c->in_n - at >= 2 && !c->closing) {
            const size_t n = c->in[at] | (size_t)c->in[at + 1] << 8;
            if (!c->keyed) {   /* (in the clear: NP_KEY alone) */
                if (c->in_n - at < NP_HEADER) break;
                if (c->in[at + 2] != NP_KEY || n != 2 + 32) {
                    send_error(c, NP_ERR_ORDER, "the key exchange first (an older game, or not Triforce)");
                    return;
                }
                if (c->in_n - at < NP_HEADER + n) break;
                key_exchange(c, c->in + at + NP_HEADER, n);
                at += NP_HEADER + n;
                continue;
            }
            if (n > NP_SEALED_MAX) {
                send_error(c, NP_ERR_BAD, "a frame too large");
                return;
            }
            if (c->in_n - at < 2 + n) break;
            uint8_t type, *payload;
            size_t size;
            if (!np_open(&c->ses.rx, c->in + at, c->in + at + 2, n, &type, &payload, &size)) {
                say("%s (%s): a frame that does not open (forged, replayed or out of order): closed", c->name[0] ? c->name : "?", c->addr);
                c->closing = 2;
                return;
            }
            on_frame(c, type, payload, size);
            at += 2 + n;
        }
        memmove(c->in, c->in + at, c->in_n - at);
        c->in_n -= at;
        if (c->closing) return;
    }
}

static void on_writable(Conn *c) {
    while (c->out_n) {
        const long w = (long)send(c->fd, (const char *)c->out, (int)c->out_n, 0);
        if (w <= 0) {
            if (w < 0 && !WOULD_BLOCK()) c->closing = 2;
            return;
        }
        memmove(c->out, c->out + w, c->out_n - (size_t)w);
        c->out_n -= (size_t)w;
    }
}

static void accept_all(Sock ls) {
    for (;;) {
        struct sockaddr_storage a;
        socklen_t al = sizeof a;
        const Sock s = accept(ls, (struct sockaddr *)&a, &al);
        if (s == BAD_SOCK) return;
        Conn *c = NULL;
        for (int i = 0; i < MAX_CONNS && !c; i++)
            if (!conns[i].state) c = &conns[i];
        if (!c || !set_nonblocking(s)) {
            sock_close(s);
            continue;
        }
        memset(c, 0, sizeof *c);
        c->out = (uint8_t *)malloc(OUT_CAP);
        if (!c->out) {
            sock_close(s);
            continue;
        }
        const int on = 1;
        setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char *)&on, sizeof on);
        c->fd = s, c->state = 1, c->since_ms = c->rate_ms = now_ms(), c->tokens = RATE_BURST;
        char host[INET6_ADDRSTRLEN] = "?";
        if (a.ss_family == AF_INET) inet_ntop(AF_INET, &((struct sockaddr_in *)&a)->sin_addr, host, sizeof host);
        else if (a.ss_family == AF_INET6) inet_ntop(AF_INET6, &((struct sockaddr_in6 *)&a)->sin6_addr, host, sizeof host);
        snprintf(c->addr, sizeof c->addr, "%s", host);
    }
}

int main(int argc, char **argv) {
    int port = NP_DEFAULT_PORT;
    const char *bind_to = NULL;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--port") && i + 1 < argc) port = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--bind") && i + 1 < argc) bind_to = argv[++i];
        else if (!strcmp(argv[i], "--max-lobbies") && i + 1 < argc) max_lobbies = atoi(argv[++i]);
        else {
            fprintf(stderr, "usage: %s [--port N] [--bind ADDR] [--max-lobbies N]\n", argv[0]);
            return 2;
        }
    }
    if (port <= 0 || port > 65535 || max_lobbies <= 0 || max_lobbies > 4096) {
        fprintf(stderr, "a port 1-65535 and 1-4096 lobbies, please\n");
        return 2;
    }
#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa)) return 1;
#else
    signal(SIGPIPE, SIG_IGN);
#endif
    lobbies = (Lobby *)calloc((size_t)max_lobbies, sizeof *lobbies);
    if (!lobbies) return 1;
    for (int i = 0; i < MAX_CONNS; i++) conns[i].fd = BAD_SOCK;
    const Sock ls = socket(AF_INET6, SOCK_STREAM, 0);
    if (ls == BAD_SOCK) {
        perror("socket");
        return 1;
    }
    const int on = 1, off = 0;
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, (const char *)&on, sizeof on);
    setsockopt(ls, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&off, sizeof off);   /* (IPv4 too, as ::ffff:a.b.c.d) */
    struct sockaddr_in6 a;
    memset(&a, 0, sizeof a);
    a.sin6_family = AF_INET6, a.sin6_port = htons((uint16_t)port), a.sin6_addr = in6addr_any;
    if (bind_to) {
        char mapped[80];
        snprintf(mapped, sizeof mapped, strchr(bind_to, ':') ? "%s" : "::ffff:%s", bind_to);
        if (inet_pton(AF_INET6, mapped, &a.sin6_addr) != 1) {
            fprintf(stderr, "--bind: not an address: %s\n", bind_to);
            return 2;
        }
    }
    if (bind(ls, (struct sockaddr *)&a, sizeof a) || listen(ls, 32) || !set_nonblocking(ls)) {
        perror("listen");
        return 1;
    }
    say("Triforce co-op server (protocol %d) on port %d, up to %d lobbies of %d", NP_PROTO_VERSION, port, max_lobbies, NP_MAX_PLAYERS);
    say("every connection encrypted (X25519, XChaCha20-Poly1305); lobby passwords never sent");
    struct pollfd fds[MAX_CONNS + 1];
    for (;;) {
        int n = 0, who[MAX_CONNS + 1];
        fds[n].fd = ls, fds[n].events = POLLIN, fds[n].revents = 0, who[n++] = -1;
        for (int i = 0; i < MAX_CONNS; i++)
            if (conns[i].state) {
                fds[n].fd = conns[i].fd, fds[n].events = POLLIN | (conns[i].out_n ? POLLOUT : 0), fds[n].revents = 0;
                who[n++] = i;
            }
        if (poll(fds, (unsigned)n, 1000) < 0) continue;
        const long long t = now_ms();
        for (int k = 0; k < n; k++) {
            if (who[k] < 0) {
                if (fds[k].revents & POLLIN) accept_all(ls);
                continue;
            }
            Conn *c = &conns[who[k]];
            if (fds[k].revents & (POLLERR | POLLHUP | POLLNVAL)) c->closing = 2;
            if (!c->closing && (fds[k].revents & POLLIN)) on_readable(c);
            if (c->out_n && (fds[k].revents & POLLOUT || c->closing == 1)) on_writable(c);
        }
        for (int i = 0; i < MAX_CONNS; i++) {
            Conn *c = &conns[i];
            if (!c->state) continue;
            if (c->state < 3 && t - c->since_ms > HELLO_MS && !c->closing) send_error(c, NP_ERR_ORDER, "too slow to join a lobby");
            if (c->out_n) on_writable(c);
            if (c->closing == 2 || (c->closing == 1 && !c->out_n)) {
                if (c->name[0]) say("%s (%s) disconnected", c->name, c->addr);
                conn_close(c);
            }
        }
    }
}
