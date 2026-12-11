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
   rules (CREATE's) go to each who joins. The enemies of each map (NP_EV_OBJ_*): one owner each, picked here, whose samples and
   removals go to the map's others and to whom the hits on copies go; the dead kept for whoever comes in; a boss's parts with
   their boss (GROUP), under the bosses' own rules (below). Every frame is checked for its size and its state; a connection
   over its byte rate is closed.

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
    char map[NP_MAP_NAME + 1];          /* (its map's name, as its NP_SCENE said: NP_WHERE) */
    uint8_t where_flags;                /* (and its NP_WHERE_*) */
    uint8_t appear[NP_APPEAR_MAX];      /* (its look as it last sent it: given to whoever joins) */
    int save;                           /* (0 not asked; 1 waiting for the seeder; 2 seeding; 3 in the save) */
    uint8_t variant, status;            /* (its map's variant of the scene's place and its NP_PLAYER_*, as its enemies' HERE says) */
    long long paused_at, dead_at, event_at;   /* (since when it is paused, dead, in an event (a cutscene): 0 not) */
    float pos[3];                       /* (where its Link is, as its last motion said, and when: the enemies' nearest player) */
    long long pos_at;
    size_t appear_n;
    size_t in_n;
    uint8_t *out;
    size_t out_n;
    double tokens;
    long long since_ms, rate_ms;
    int closing;                        /* close once the output is sent */
} Conn;

/* NP_WHERE's body: a player's map (NUL-padded) and its NP_WHERE_* */
static void where_of(const Conn *c, uint8_t w[NP_MAP_NAME + 1]) {
    memset(w, 0, NP_MAP_NAME + 1), memcpy(w, c->map, strlen(c->map)), w[NP_MAP_NAME] = c->where_flags;
}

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

/* an enemy of a lobby's map (NP_EV_OBJ_*) */
typedef struct {
    uint64_t key;
    uint8_t kind, maker, variant, removed;
    uint32_t scene;
    uint32_t here;                      /* (the players whose game has it: bit 1 << id) */
    uint8_t owner, prev_owner;          /* (0 none) */
    uint16_t epoch;
    long long changed_at, fight_until;  /* (its last change of owner; its fight lasts until) */
    long long gave_up[NP_MAX_PLAYERS + 1];   /* (when each player last handed it over) */
    uint8_t cand, ask_to;               /* (the nearer player waited on, and since; the hand-over asked, and when) */
    long long cand_since, ask_at;
    int32_t ask_hits;                   /* (the life the hits passed on since the ask took) */
    int32_t hit_base, hit_sum;          /* (the life before this second's hits, and their sum) */
    long long hit_at;
    int has_pose;
    NpObjPose pose;                     /* (its owner's last sample) */
    /* (the bosses': a boss's root, as a HERE flagged it (NP_OBJ_BOSS); in a boss's group, as its last GROUP said
       (NP_GROUP_BOSS); the root of Twinrova's battle manager's group (NP_GROUP_MANAGER); the root it follows, found by its key,
       kind and maker in its own map) */
    uint8_t boss, in_boss, manager, has_root;
    uint8_t root_kind, root_maker;
    uint64_t root_key;
    long long first_at, move_at;        /* (when it was first listed; its pose's last change of animation or life) */
    long long owner_hit_at;             /* (its owner's own last hit: its life fell with no DAMAGE just before) */
    uint32_t told;                      /* (a made one's: the players in its map told its owner, bit 1 << id) */
} Obj;
/* a lobby map's enemy killed, kept while anyone is in its scene: given to whoever lists it and did not see it die; one who saw it
   die and dropped it, listing it again, has it back (it came back) */
typedef struct {
    uint64_t key;
    uint8_t kind, maker, variant, by;
    uint32_t scene;
    uint32_t witness, listing;          /* (who saw it die; who of them lists it still) */
    float at[3];
} Dead;
#define OBJS_MOST 4096   /* (a lobby's enemies at most) */
#define DEAD_MOST 1024   /* (and its dead) */

typedef struct {
    int used;
    char name[NP_NAME + 1];
    uint8_t verifier[32];
    Set save[6];   /* (flags up, keys, flags lowered, steps, counts, values: set_of) */
    NpRules rules;
    int seeded;    /* (its save given by its first: then the others' made the same) */
    Obj *objs;     /* (its maps' enemies) */
    uint32_t objs_n, objs_cap;
    Dead *dead;
    uint32_t dead_n, dead_cap;
    /* (a randomizer lobby's seed (NP_SEED): its first seed's, kept while it lives; the one being sent until it is whole) */
    uint8_t *seed, *seed_in;
    uint32_t seed_n, seed_in_n, seed_in_size;
    uint8_t seed_hash[32], seed_in_hash[32];
    char seed_name[NP_NAME + 1], seed_in_name[NP_NAME + 1];
    uint8_t seed_from;   /* (who sends it, 0 nobody) */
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
    free(lobbies[l].objs), free(lobbies[l].dead);
    free(lobbies[l].seed), free(lobbies[l].seed_in);
    memset(&lobbies[l], 0, sizeof lobbies[l]);
}

/* ---- a randomizer lobby's seed (NP_SEED): the file OOTRR made (seed.ootrr, where the items are), so every game in it plays
   the same one. Its first seed's, as its save is its first save's: the first player with a seed on sends it in parts (PUT), from
   0 and in order; once whole and its BLAKE2b-256 is the one each part named, the lobby keeps it and everyone in it is told
   (HAVE). One sender at a time; a sender gone (or starting again from 0) drops what it sent. Whoever joins a randomizer lobby is
   told its seed (HAVE, size 0 while it has none); a game whose seed differs fetches it, a part a GET ---- */
static void seed_send(Conn *c, uint8_t op, const Lobby *L, uint32_t at, const void *bytes, size_t n) {
    NpSeedHead h;
    memset(&h, 0, sizeof h);
    h.op = op, h.size = L->seed ? L->seed_n : 0, h.at = at;
    if (L->seed) memcpy(h.hash, L->seed_hash, 32), memcpy(h.name, L->seed_name, strlen(L->seed_name));
    send_frame(c, NP_SEED, &h, sizeof h, bytes, n);
}
static void seed_drop_upload(Lobby *L) {
    free(L->seed_in), L->seed_in = NULL;
    L->seed_in_n = L->seed_in_size = 0, L->seed_from = 0;
}
static void on_seed(Conn *c, const uint8_t *p, size_t n) {
    NpSeedHead h;
    if (n < sizeof h || n > sizeof h + NP_SEED_PART_MOST) {
        send_error(c, NP_ERR_BAD, "a seed frame of a wrong size");
        return;
    }
    memcpy(&h, p, sizeof h);
    const int l = c->lobby;
    Lobby *L = &lobbies[l];
    const uint8_t *part = p + sizeof h;
    const size_t pn = n - sizeof h;
    if (h.op == NP_SEED_GET) {
        if (!L->seed || h.size != L->seed_n || crypto_verify32(h.hash, L->seed_hash)) seed_send(c, NP_SEED_HAVE, L, 0, NULL, 0);
        else if (h.at < L->seed_n) {
            const uint32_t left = L->seed_n - h.at;
            seed_send(c, NP_SEED_PART, L, h.at, L->seed + h.at, left < NP_SEED_PART_MOST ? left : NP_SEED_PART_MOST);
        }
        return;
    }
    if (h.op != NP_SEED_PUT) {
        send_error(c, NP_ERR_BAD, "a seed frame of no known op");
        return;
    }
    char name[NP_NAME + 1];
    if (!pn || !h.size || h.size > NP_SEED_MOST || h.at > h.size || pn > h.size - h.at || !take_text((const uint8_t *)h.name, NP_NAME, name, 1)) {
        send_error(c, NP_ERR_BAD, "a seed part of a wrong size or name");
        return;
    }
    /* (only into a randomizer lobby with no seed yet, from its one sender: anything else is passed over, its sender told the
       lobby's seed again) */
    if (L->rules.type != NP_LOBBY_RANDOMIZER || L->seed || (L->seed_from && L->seed_from != c->id)) {
        if (L->rules.type == NP_LOBBY_RANDOMIZER && h.at == 0) seed_send(c, NP_SEED_HAVE, L, 0, NULL, 0);
        return;
    }
    if (h.at == 0) {
        seed_drop_upload(L);
        if (!(L->seed_in = (uint8_t *)malloc(h.size))) return;
        L->seed_from = c->id, L->seed_in_size = h.size;
        memcpy(L->seed_in_hash, h.hash, 32), snprintf(L->seed_in_name, sizeof L->seed_in_name, "%s", name);
    } else if (L->seed_from != c->id || h.at != L->seed_in_n || h.size != L->seed_in_size || crypto_verify32(h.hash, L->seed_in_hash)) {
        say("%s: a seed part out of order for lobby '%s': what was sent is dropped", c->name, L->name);
        seed_drop_upload(L);
        return;
    }
    memcpy(L->seed_in + L->seed_in_n, part, pn), L->seed_in_n += (uint32_t)pn;
    if (L->seed_in_n < L->seed_in_size) return;
    uint8_t got[32];
    crypto_blake2b(got, 32, L->seed_in, L->seed_in_size);
    if (crypto_verify32(got, L->seed_in_hash)) {
        say("%s: the seed sent for lobby '%s' is not the one it named (its hash): dropped", c->name, L->name);
        seed_drop_upload(L);
        return;
    }
    L->seed = L->seed_in, L->seed_n = L->seed_in_size, L->seed_in = NULL;
    memcpy(L->seed_hash, L->seed_in_hash, 32), snprintf(L->seed_name, sizeof L->seed_name, "%s", L->seed_in_name);
    seed_drop_upload(L);
    say("lobby '%s' plays %s's seed '%s' (%u bytes)", L->name, c->name, L->seed_name, L->seed_n);
    for (int i = 0; i < MAX_CONNS; i++)
        if (conns[i].state == 3 && conns[i].lobby == l) seed_send(&conns[i], NP_SEED_HAVE, L, 0, NULL, 0);
}

/* ---- the enemies (NP_EV_OBJ_*), as Squadala's server runs them (github.com/daurosk/oot-remake-multiplayer, server/session.cpp:
   on_object_present, change_owner, run_ownership, on_damage, dead_for; GPL-3.0-or-later): each enemy of a map has one owner,
   whose game runs it; the first game to have it owns it (epoch 0), and each change of owner raises the epoch. Samples and
   removals are taken only from the owner at its epoch and go to the map's others; hits on copies go to the owner alone. The
   owner is asked to hand one over (its STATE, or its last sample after 500 ms) when it is no fit owner (loading, paused 6 s, dead
   10 s; in a fight dead at all or paused 2 s), when a player 10 m nearer has stood so 3 s (not in a fight, nor within 5 s of the
   last change), or when a player near hits it; never back to one who gave it up in the last 15 s, nor within 15 s of a change
   while its owner is within 20 m. A fight lasts 12 s from its last sign. A player's place is its last motion's (5 s at most) */
#define FIGHT_MS 12000
/* (Triforce) the bosses (HOS_NETPLAY_BOSSES=1 games: NP_OBJ_BOSS in HERE, GROUP), as Squadala's server runs them (session.cpp:
   on_object_group 2371-2426, on_damage 2187-2210, mark_fight 2871-2889, keeps_finish 2904-2920, run_ownership 3284-3322;
   issue 150, rows 149, 164 and 215), every rule keyed on those flags and links alone (every other enemy as above): a part
   follows its root (GROUP: taken only when the sender's game has both), at once to its root's owner when first listed 3 s ago
   or less, else asked over to it; a change of the root's owner takes the whole group. A boss's fight lasts 60 s, a part's is
   its root's. A hit that takes life never moves a boss; a stun asks it over to the stunner, but not within 8 s of its last
   change of owner, nor within 6 s of its owner's own hit, nor ever Twinrova's battle manager's group. A boss leaves a dead
   owner at once, a paused one after 2 s, and an owner 3 s in an event of its own for a game in none (the boss neither
   attacking nor in its finish, its pose unchanged as long); no nearer player takes it. No rule asks a boss over in its finish
   (its root's life 0), but a part to its root's owner */
#define BOSS_FIGHT_MS 60000
#define BOSS_STUN_MS 8000       /* (no stun moves it within this of its last change of owner) */
#define BOSS_HIT_HOLD_MS 6000   /* (nor within this of its owner's own hit) */
#define BOSS_EVENT_MS 3000      /* (its owner in an event this long, its pose unchanged as long: to a game in none) */
#define PART_FRESH_MS 3000      /* (a part first listed this lately goes to its root's owner at once) */
static uint32_t here_seq;   /* (each HERE's mark on what it lists) */
static uint32_t marks[OBJS_MOST];

static int in_map(const Conn *c, int l, uint32_t scene, uint8_t variant) {
    return c->state == 3 && c->lobby == l && c->scene == scene && c->variant == variant;
}
static Conn *player(int l, uint8_t id) {
    for (int i = 0; id && i < MAX_CONNS; i++)
        if (conns[i].state == 3 && conns[i].lobby == l && conns[i].id == id) return &conns[i];
    return NULL;
}
/* an enemies' event to one player: its kind, the map, n entries of the kind's size */
static void objs_send(Conn *c, uint8_t from, unsigned kind, uint32_t scene, uint8_t variant, const void *entries, size_t n) {
    static uint8_t m[NP_MAX_PAYLOAD];
    const size_t e = np_obj_entry(kind);
    NpObjs h;
    memset(&h, 0, sizeof h);
    h.scene = scene, h.variant = variant, h.version = 1, h.count = (uint16_t)n;
    m[0] = (uint8_t)kind, m[1] = (uint8_t)(kind >> 8), memcpy(m + 2, &h, sizeof h), memcpy(m + 2 + sizeof h, entries, n * e);
    send_frame(c, NP_EVENT, &from, 1, m, 2 + sizeof h + n * e);
}
static NpObj obj_entry(const Obj *o, uint8_t who) {
    NpObj e;
    memset(&e, 0, sizeof e);
    e.key = o->key, e.kind = o->kind, e.maker = o->maker, e.epoch = o->epoch, e.who = who;
    return e;
}
static int obj_find(const Lobby *lb, uint32_t scene, uint8_t variant, const NpObj *e) {
    for (uint32_t i = 0; i < lb->objs_n; i++) {
        const Obj *o = &lb->objs[i];
        if (o->key == e->key && o->kind == e->kind && o->maker == e->maker && o->scene == scene && o->variant == variant) return (int)i;
    }
    return -1;
}
static Dead *dead_find(Lobby *lb, uint32_t scene, uint8_t variant, const NpObj *e) {
    for (uint32_t i = 0; i < lb->dead_n; i++) {
        Dead *d = &lb->dead[i];
        if (d->key == e->key && d->kind == e->kind && d->maker == e->maker && d->scene == scene && d->variant == variant) return d;
    }
    return NULL;
}
static float obj_dist(const Conn *c, const Obj *o, long long now) {   /* (metres from that player's Link; -1 not known) */
    if (!c || !o->has_pose || !c->pos_at || now - c->pos_at > 5000) return -1;
    const float dx = c->pos[0] - o->pose.pos[0], dy = c->pos[1] - o->pose.pos[1], dz = c->pos[2] - o->pose.pos[2];
    return sqrtf(dx * dx + dy * dy + dz * dz);
}
static int busy(const Conn *c) { return !c->scene || c->paused_at || c->dead_at; }
/* (the bosses': whether one follows another (GROUP); the root it follows, NULL none or not kept; a boss's root or in a boss's
   group) */
static int follows(const Obj *m, const Obj *r) {
    return m->has_root && m->root_key == r->key && m->root_kind == r->kind && m->root_maker == r->maker && m->scene == r->scene &&
           m->variant == r->variant;
}
static Obj *obj_root(Lobby *lb, const Obj *o) {
    if (!o->has_root) return NULL;
    NpObj e;
    memset(&e, 0, sizeof e);
    e.key = o->root_key, e.kind = o->root_kind, e.maker = o->root_maker;
    const int r = obj_find(lb, o->scene, o->variant, &e);
    return r < 0 ? NULL : &lb->objs[r];
}
static int is_boss(const Obj *o) { return o->boss || o->in_boss; }
/* (a group's fight is its root's, which a member's sign marks; a boss's lasts BOSS_FIGHT_MS) */
static int in_fight(Lobby *lb, const Obj *o, long long now) {
    const Obj *r = obj_root(lb, o);
    return now < (r ? r : o)->fight_until;
}
static void mark_fight(Lobby *lb, Obj *o, long long now) {
    Obj *r = obj_root(lb, o), *t = r ? r : o;
    const long long until = now + (is_boss(o) || is_boss(t) ? BOSS_FIGHT_MS : FIGHT_MS);
    if (t->fight_until < until) t->fight_until = until;
}
/* (on its own again, still in its group's fight: Squadala's unlink, session.cpp 3556-3568) */
static void obj_unlink(Lobby *lb, Obj *o) {
    const Obj *r = obj_root(lb, o);
    if (r && o->fight_until < r->fight_until) o->fight_until = r->fight_until;
    o->has_root = 0;
}
static int dying(const NpObjPose *p) { return p->life == 0 || (p->life < 0 && p->most > 0); }   /* (a lifeless one's: -1, most 0) */
/* (row 215: a boss whose group's root is in its finish (its life gone, by the state given or its last sample) goes to nobody,
   its death played by the game that runs it; but a part to its root's owner) */
static int keeps_finish(Lobby *lb, const Obj *o, const NpObjPose *state, uint8_t to) {
    const Obj *r = obj_root(lb, o), *t = r ? r : o;
    if (!is_boss(o) && !is_boss(t)) return 0;
    const NpObjPose *p = !r && state ? state : t->has_pose ? &t->pose : NULL;
    return p && dying(p) && !(r && r->owner == to);
}
/* (whether a player may run it: in its map and having it, not paused 6 s nor dead 10 s; in a fight not dead at all, nor paused 2 s) */
static int fit(const Conn *c, const Obj *o, long long now, int fight) {
    if (!c || !in_map(c, c->lobby, o->scene, o->variant) || !(o->here & (1u << c->id))) return 0;
    if (c->paused_at && now - c->paused_at >= (fight ? 2000 : 6000)) return 0;
    return !(c->dead_at && (fight || now - c->dead_at >= 10000));
}
/* (the next owner but its owner: the fit ones alone or any who has it, none in an event when no_event (a boss leaving an owner in
   one); known places first, then the nearest, then the lowest id) */
static uint8_t best_other(int l, const Obj *o, long long now, int fit_only, int no_event) {
    uint8_t best = 0;
    float bd = 0;
    for (int i = 0; i < MAX_CONNS; i++) {
        const Conn *c = &conns[i];
        if (!in_map(c, l, o->scene, o->variant) || c->id == o->owner || !(o->here & (1u << c->id))) continue;
        if (fit_only && !fit(c, o, now, is_boss(o) || in_fight(&lobbies[l], o, now))) continue;
        if (no_event && c->event_at) continue;
        const float d = obj_dist(c, o, now);
        const int better = !best || (d >= 0 && bd < 0) || (d >= 0 && bd >= 0 && (d < bd || (d == bd && c->id < best))) ||
                           (d < 0 && bd < 0 && c->id < best);
        if (better) best = c->id, bd = d;
    }
    return best;
}
static int back_soon(int l, const Obj *o, uint8_t to, long long now) {   /* (no hand-over back so soon) */
    if (o->gave_up[to] && now - o->gave_up[to] < 15000) return 1;
    if (!o->changed_at || now - o->changed_at >= 15000) return 0;
    const float d = obj_dist(player(l, o->owner), o, now);
    return d >= 0 && d <= 20;
}
static void announce(int l, const Obj *o) {   /* (its owner, to everyone in its map) */
    const NpObj e = obj_entry(o, o->owner);
    for (int i = 0; i < MAX_CONNS; i++)
        if (in_map(&conns[i], l, o->scene, o->variant)) objs_send(&conns[i], NP_SERVER_ID, NP_EV_OBJ_OWNER, o->scene, o->variant, &e, 1);
}
/* (the only change of owner: the epoch up; the new owner given how it is, then everyone told; a group's root takes its members
   along, those the new owner's game has: Squadala's members follow their root, session.cpp 3284-3292) */
static void change_owner(int l, Obj *o, uint8_t next, const NpObjPose *state, long long now) {
    o->prev_owner = o->owner;
    if (o->owner) o->gave_up[o->owner] = now;
    if (next) o->gave_up[next] = 0;
    o->owner = next, o->epoch++, o->changed_at = now, o->cand = 0, o->ask_to = 0;
    o->owner_hit_at = 0, o->move_at = now;   /* (the new owner has not hit it yet, nor moved it) */
    if (state) o->pose = *state, o->has_pose = 1;
    Conn *n = player(l, next);
    if (n && o->has_pose) {
        uint8_t e[sizeof(NpObj) + sizeof(NpObjPose)];
        const NpObj id = obj_entry(o, o->prev_owner);
        memcpy(e, &id, sizeof id), memcpy(e + sizeof id, &o->pose, sizeof o->pose);
        objs_send(n, NP_SERVER_ID, NP_EV_OBJ_STATE, o->scene, o->variant, e, 1);
    }
    announce(l, o);
    Lobby *lb = &lobbies[l];
    for (uint32_t j = 0; next && !o->has_root && j < lb->objs_n; j++) {
        Obj *m = &lb->objs[j];
        if (m != o && follows(m, o) && !m->removed && m->owner != next && (m->here & (1u << next))) change_owner(l, m, next, NULL, now);
    }
}
static void ask(int l, Obj *o, uint8_t to, long long now) {   /* (its owner asked to hand it over, at its epoch; a boss in its finish not) */
    Conn *own = player(l, o->owner);
    if (!own || keeps_finish(&lobbies[l], o, NULL, to)) return;
    o->ask_to = to, o->ask_at = now, o->ask_hits = 0, o->cand = 0;
    const NpObj e = obj_entry(o, to);
    objs_send(own, NP_SERVER_ID, NP_EV_OBJ_ASK, o->scene, o->variant, &e, 1);
}
/* (an ask answered, or 500 ms on: handed over with that state, or the last sample, less the hits since the ask; not when the one
   asked for has it no more, nor a boss answered in its finish (row 215: its owner's game keeps it)) */
static void finish_ask(int l, Obj *o, const NpObjPose *state, long long now) {
    const uint8_t to = o->ask_to;
    o->ask_to = 0;
    const Conn *t = player(l, to);
    if (!t || !in_map(t, l, o->scene, o->variant) || !(o->here & (1u << to))) return;
    if (!state && !o->has_pose) {
        change_owner(l, o, to, NULL, now);
        return;
    }
    NpObjPose p = state ? *state : o->pose;
    p.life = p.life > o->ask_hits ? p.life - o->ask_hits : 0;
    if (o->hit_at && now - o->hit_at <= 1000 && p.life > o->hit_base - o->hit_sum) p.life = o->hit_base > o->hit_sum ? o->hit_base - o->hit_sum : 0;
    if (keeps_finish(&lobbies[l], o, &p, to)) {
        o->pose = p, o->has_pose = 1;
        return;
    }
    change_owner(l, o, to, &p, now);
}
/* (forgotten; what followed it on its own again, still in the group's fight: Squadala's forget, session.cpp 3570-3584) */
static void obj_forget(Lobby *lb, uint32_t i) {
    for (uint32_t j = 0; j < lb->objs_n; j++)
        if (j != i && follows(&lb->objs[j], &lb->objs[i])) {
            Obj *m = &lb->objs[j];
            m->has_root = 0;
            if (m->fight_until < lb->objs[i].fight_until) m->fight_until = lb->objs[i].fight_until;
        }
    lb->objs[i] = lb->objs[lb->objs_n - 1], marks[i] = marks[lb->objs_n - 1], lb->objs_n--;
}
/* (a player's game has it no more: its owner's goes to the best other, at once; nobody's: forgotten. A made one (kind 1, a
   player's own set) leaves with its maker: gone for everyone in its map, forgotten) */
static void drop_presence(int l, uint32_t i, uint8_t id, long long now) {
    Lobby *lb = &lobbies[l];
    Obj *o = &lb->objs[i];
    if (o->kind == 1) {
        if (id != o->maker) return;
        if (!o->removed) {
            uint8_t r[sizeof(NpObj) + sizeof(NpObjWhere)];
            NpObj e = obj_entry(o, NP_REMOVE_GONE);
            NpObjWhere w;
            memset(&w, 0, sizeof w);
            if (o->has_pose) memcpy(w.at, o->pose.pos, sizeof w.at);
            memcpy(r, &e, sizeof e), memcpy(r + sizeof e, &w, sizeof w);
            for (int j = 0; j < MAX_CONNS; j++)
                if (conns[j].id != id && in_map(&conns[j], l, o->scene, o->variant))
                    objs_send(&conns[j], NP_SERVER_ID, NP_EV_OBJ_REMOVE, o->scene, o->variant, r, 1);
        }
        obj_forget(lb, i);
        return;
    }
    o->here &= ~(1u << id);
    if (o->cand == id) o->cand = 0;
    if (o->ask_to == id) o->ask_to = 0;
    if (!o->here) {
        obj_forget(lb, i);
        return;
    }
    if (o->owner != id) return;
    uint8_t next = best_other(l, o, now, 1, 0);
    if (!next) next = best_other(l, o, now, 0, 0);
    change_owner(l, o, next, NULL, now);
}
/* (the dead of the scenes nobody in the lobby is in any more forgotten, as the game forgets them at the map's next load) */
static void dead_forget(int l) {
    Lobby *lb = &lobbies[l];
    uint32_t w = 0;
    for (uint32_t i = 0; i < lb->dead_n; i++) {
        int here = 0;
        for (int k = 0; k < MAX_CONNS && !here; k++) here = conns[k].state == 3 && conns[k].lobby == l && conns[k].scene == lb->dead[i].scene;
        if (here) lb->dead[w++] = lb->dead[i];
    }
    lb->dead_n = w;
}
/* (a player out of its map: a load, another scene, gone: what it had, it has no more; the made ones it was told, untold) */
static void objs_left(Conn *c, long long now) {
    if (c->state != 3) return;
    Lobby *lb = &lobbies[c->lobby];
    const uint32_t bit = 1u << c->id;
    for (uint32_t i = lb->objs_n; i-- > 0;) {
        lb->objs[i].told &= ~bit;
        if (lb->objs[i].here & bit) drop_presence(c->lobby, i, c->id, now);
    }
    for (uint32_t i = 0; i < lb->dead_n; i++) lb->dead[i].listing &= ~bit;
}

static void on_obj_here(Conn *c, const NpObjs *h, const NpObj *e, long long now) {
    const int l = c->lobby;
    Lobby *lb = &lobbies[l];
    const uint32_t bit = 1u << c->id;
    if (!c->scene || h->scene != c->scene) return;   /* (another map's, sent before a load: ours is to come) */
    c->variant = h->variant, c->status = h->status;
    c->paused_at = h->status & NP_PLAYER_PAUSED ? (c->paused_at ? c->paused_at : now) : 0;
    c->dead_at = h->status & NP_PLAYER_DEAD ? (c->dead_at ? c->dead_at : now) : 0;
    c->event_at = h->status & NP_PLAYER_EVENT ? (c->event_at ? c->event_at : now) : 0;
    static NpObj tell[OBJS_MOST], fresh[OBJS_MOST], gone[OBJS_MOST];
    static uint8_t gone_by[OBJS_MOST];
    size_t nt = 0, nf = 0, ng = 0;
    uint32_t audience = bit;   /* (everyone in its map: told the new ones) */
    for (int j = 0; j < MAX_CONNS; j++)
        if (in_map(&conns[j], l, h->scene, h->variant)) audience |= 1u << conns[j].id;
    here_seq++;
    for (uint16_t k = 0; k < h->count; k++) {
        if (e[k].kind > 1 || (e[k].kind == 1 && e[k].maker != c->id)) continue;   /* (a made one is its maker's to list alone) */
        Dead *d = dead_find(lb, h->scene, h->variant, &e[k]);
        if (d) {
            if (!(d->witness & bit)) {   /* (killed before it came: dead for it too) */
                d->witness |= bit, d->listing |= bit;
                if (ng < OBJS_MOST) gone[ng] = e[k], gone[ng].who = NP_REMOVE_DEAD, gone[ng].epoch = 0, gone_by[ng] = d->by, ng++;
                continue;
            }
            if (d->listing & bit) continue;
            *d = lb->dead[--lb->dead_n];   /* (one who saw it die and dropped it has it again: it came back) */
        }
        int i = obj_find(lb, h->scene, h->variant, &e[k]);
        if (i < 0) {   /* (new: ours, at epoch 0) */
            if (lb->objs_n == OBJS_MOST) continue;
            if (lb->objs_n == lb->objs_cap) {
                const uint32_t cap = lb->objs_cap ? lb->objs_cap * 2 : 64;
                Obj *o = realloc(lb->objs, cap * sizeof *o);
                if (!o) continue;
                lb->objs = o, lb->objs_cap = cap;
            }
            i = (int)lb->objs_n++;
            Obj *o = &lb->objs[i];
            memset(o, 0, sizeof *o);
            o->key = e[k].key, o->kind = e[k].kind, o->maker = e[k].maker, o->scene = h->scene, o->variant = h->variant;
            o->owner = c->id, o->here = bit;
            if (o->kind == 1) o->told = audience;
            o->boss = (e[k].who & NP_OBJ_BOSS) != 0, o->first_at = o->move_at = now;
            if (e[k].who & (NP_OBJ_IN_FIGHT | NP_OBJ_TARGETING)) mark_fight(lb, o, now);
            marks[i] = here_seq;
            if (nf < OBJS_MOST) fresh[nf++] = obj_entry(o, o->owner);
            continue;
        }
        Obj *o = &lb->objs[i];
        marks[i] = here_seq;
        if (e[k].who & NP_OBJ_BOSS) o->boss = 1;
        if (o->owner == c->id && (e[k].who & (NP_OBJ_IN_FIGHT | NP_OBJ_TARGETING))) mark_fight(lb, o, now);
        if (!(o->here & bit) && nt < OBJS_MOST) tell[nt++] = obj_entry(o, o->owner);
        o->here |= bit;
    }
    for (uint32_t i = lb->objs_n; i-- > 0;)   /* (what it had and has no more) */
        if ((lb->objs[i].here & bit) && marks[i] != here_seq) drop_presence(l, i, c->id, now);
    for (uint32_t i = 0; i < lb->objs_n; i++) {   /* (the others' made ones in its map it was not told of: their makers own them) */
        Obj *o = &lb->objs[i];
        if (o->kind != 1 || o->removed || o->maker == c->id || (o->told & bit) || o->scene != h->scene || o->variant != h->variant) continue;
        o->told |= bit;
        if (nt < OBJS_MOST) tell[nt++] = obj_entry(o, o->owner);
    }
    for (uint32_t i = 0; i < lb->dead_n; i++) {   /* (the dead it lists no more) */
        Dead *d = &lb->dead[i];
        int listed = 0;
        for (uint16_t k = 0; k < h->count && !listed && (d->listing & bit); k++)
            listed = d->key == e[k].key && d->kind == e[k].kind && d->maker == e[k].maker && d->scene == h->scene && d->variant == h->variant;
        if (!listed) d->listing &= ~bit;
    }
    for (size_t at = 0; at < nt; at += NP_OBJS_MOST(NP_EV_OBJ_OWNER)) {   /* (its owners, of what it had not) */
        const size_t n = nt - at < NP_OBJS_MOST(NP_EV_OBJ_OWNER) ? nt - at : NP_OBJS_MOST(NP_EV_OBJ_OWNER);
        objs_send(c, NP_SERVER_ID, NP_EV_OBJ_OWNER, h->scene, h->variant, tell + at, n);
    }
    for (int j = 0; nf && j < MAX_CONNS; j++)   /* (the new ones' owner, to everyone in the map) */
        if (in_map(&conns[j], l, h->scene, h->variant))
            for (size_t at = 0; at < nf; at += NP_OBJS_MOST(NP_EV_OBJ_OWNER)) {
                const size_t n = nf - at < NP_OBJS_MOST(NP_EV_OBJ_OWNER) ? nf - at : NP_OBJS_MOST(NP_EV_OBJ_OWNER);
                objs_send(&conns[j], NP_SERVER_ID, NP_EV_OBJ_OWNER, h->scene, h->variant, fresh + at, n);
            }
    for (size_t k = 0; k < ng; k++) {   /* (the dead it came too late for) */
        uint8_t r[sizeof(NpObj) + sizeof(NpObjWhere)];
        NpObjWhere w;
        memset(&w, 0, sizeof w);
        const Dead *d = dead_find(lb, h->scene, h->variant, &gone[k]);
        if (d) memcpy(w.at, d->at, sizeof w.at);
        memcpy(r, &gone[k], sizeof(NpObj)), memcpy(r + sizeof(NpObj), &w, sizeof w);
        objs_send(c, gone_by[k] ? gone_by[k] : NP_SERVER_ID, NP_EV_OBJ_REMOVE, h->scene, h->variant, r, 1);
    }
}

static void on_obj_pose(Conn *c, unsigned kind, const NpObjs *h, const uint8_t *p, long long now) {   /* (SAMPLE, STATE) */
    const int l = c->lobby;
    Lobby *lb = &lobbies[l];
    if (!c->scene || h->scene != c->scene || h->variant != c->variant) return;
    static uint8_t out[NP_MAX_PAYLOAD];
    const size_t es = np_obj_entry(kind);
    size_t no = 0;
    for (uint16_t k = 0; k < h->count; k++) {
        NpObj e;
        NpObjPose s;
        memcpy(&e, p + k * es, sizeof e), memcpy(&s, p + k * es + sizeof e, sizeof s);
        const int i = obj_find(lb, h->scene, h->variant, &e);
        if (i < 0) continue;
        Obj *o = &lb->objs[i];
        if (o->owner != c->id || e.epoch != o->epoch || o->removed) continue;
        if ((o->has_pose && s.life != o->pose.life) || (s.state & NP_OBJ_STATE_FIGHT)) mark_fight(lb, o, now);
        if (kind == NP_EV_OBJ_STATE) {   /* (the owner's answer to an ask) */
            if (o->ask_to) finish_ask(l, o, &s, now);
            continue;
        }
        const size_t an = s.anim_n < sizeof s.anim ? s.anim_n : sizeof s.anim;
        if (!o->has_pose || s.life != o->pose.life || s.anim_n != o->pose.anim_n || memcmp(s.anim, o->pose.anim, an)) o->move_at = now;
        /* (the owner's own hit: its life fell with no DAMAGE just before (Squadala's session.cpp 2062-2067, issue 150)) */
        if (o->has_pose && s.life < o->pose.life && (!o->hit_at || now - o->hit_at > 1000)) o->owner_hit_at = now;
        o->pose = s, o->has_pose = 1;
        memcpy(out + no * es, p + k * es, es), no++;
    }
    for (int j = 0; no && j < MAX_CONNS; j++)
        if (&conns[j] != c && in_map(&conns[j], l, h->scene, h->variant)) objs_send(&conns[j], c->id, kind, h->scene, h->variant, out, no);
}

static void on_obj_remove(Conn *c, const NpObjs *h, const uint8_t *p, long long now) {
    const int l = c->lobby;
    Lobby *lb = &lobbies[l];
    if (!c->scene || h->scene != c->scene || h->variant != c->variant) return;
    static uint8_t out[NP_MAX_PAYLOAD];
    const size_t es = np_obj_entry(NP_EV_OBJ_REMOVE);
    size_t no = 0;
    for (uint16_t k = 0; k < h->count; k++) {
        NpObj e;
        NpObjWhere w;
        memcpy(&e, p + k * es, sizeof e), memcpy(&w, p + k * es + sizeof e, sizeof w);
        const int i = obj_find(lb, h->scene, h->variant, &e);
        if (i < 0) continue;
        Obj *o = &lb->objs[i];
        const int late = o->prev_owner == c->id && e.who == NP_REMOVE_DEAD && (uint16_t)(e.epoch + 1) == o->epoch && now - o->changed_at <= 2000;
        if (o->removed || (!(o->owner == c->id && e.epoch == o->epoch) && !late)) continue;
        e.epoch = o->epoch;
        o->removed = 1, o->owner = 0, o->ask_to = 0, o->cand = 0;
        if (e.who == NP_REMOVE_DEAD && !dead_find(lb, h->scene, h->variant, &e) && lb->dead_n < DEAD_MOST) {
            if (lb->dead_n == lb->dead_cap) {
                const uint32_t cap = lb->dead_cap ? lb->dead_cap * 2 : 64;
                Dead *d = realloc(lb->dead, cap * sizeof *d);
                if (d) lb->dead = d, lb->dead_cap = cap;
            }
            if (lb->dead_n < lb->dead_cap) {
                Dead *d = &lb->dead[lb->dead_n++];
                memset(d, 0, sizeof *d);
                d->key = e.key, d->kind = e.kind, d->maker = e.maker, d->scene = h->scene, d->variant = h->variant, d->by = c->id;
                d->witness = o->here, d->listing = o->here & ~(1u << c->id);   /* (its killer's game drops it: listing it again, it came back) */
                memcpy(d->at, w.at, sizeof d->at);
            }
        }
        memcpy(out + no * es, &e, sizeof e), memcpy(out + no * es + sizeof e, &w, sizeof w), no++;
    }
    for (int j = 0; no && j < MAX_CONNS; j++)
        if (&conns[j] != c && in_map(&conns[j], l, h->scene, h->variant)) objs_send(&conns[j], c->id, NP_EV_OBJ_REMOVE, h->scene, h->variant, out, no);
}

static void on_obj_damage(Conn *c, const NpObjs *h, const uint8_t *p, long long now) {
    const int l = c->lobby;
    Lobby *lb = &lobbies[l];
    if (!c->scene || h->scene != c->scene || h->variant != c->variant) return;
    const size_t es = np_obj_entry(NP_EV_OBJ_DAMAGE);
    for (uint16_t k = 0; k < h->count; k++) {
        NpObj e;
        NpObjHit hit;
        memcpy(&e, p + k * es, sizeof e), memcpy(&hit, p + k * es + sizeof e, sizeof hit);
        const int i = obj_find(lb, h->scene, h->variant, &e);
        if (i < 0) continue;
        Obj *o = &lb->objs[i];
        Conn *own = player(l, o->owner);
        if (o->removed || !own) continue;
        if (own == c) {   /* (a hit it took while ours was a copy, before the hand-over: back to it) */
            const uint16_t older = (uint16_t)(o->epoch - e.epoch);
            if (older >= 1 && older <= 0x7fff && hit.amount > 0) objs_send(c, c->id, NP_EV_OBJ_DAMAGE, h->scene, h->variant, p + k * es, 1);
            continue;
        }
        objs_send(own, c->id, NP_EV_OBJ_DAMAGE, h->scene, h->variant, p + k * es, 1);
        if (o->ask_to) o->ask_hits += hit.amount;
        if (!o->hit_at || now - o->hit_at > 1000) o->hit_base = o->has_pose ? o->pose.life : 0, o->hit_sum = 0;
        o->hit_sum += hit.amount, o->hit_at = now;
        mark_fight(lb, o, now);
        if (o->kind == 1) continue;   /* (a made one is its maker's for good: never asked over) */
        Obj *r = obj_root(lb, o), *t = r ? r : o;
        if (is_boss(o) || is_boss(t)) {
            /* (a boss, its group's root for it: a hit that takes life stays with its owner, whose game has its effect (Squadala's
               on_damage, session.cpp 2187-2210, issue 150); a stun asks it over to the stunner, but not within BOSS_STUN_MS of its
               last change of owner, nor within BOSS_HIT_HOLD_MS of its owner's own hit, nor ever Twinrova's battle manager's
               group; never by the hitter's distance below) */
            if (!hit.amount && t->owner && t->owner != c->id && !t->manager && !t->ask_to && !busy(c) && fit(c, t, now, 1) &&
                (!t->changed_at || now - t->changed_at >= BOSS_STUN_MS) && !(t->owner_hit_at && now - t->owner_hit_at < BOSS_HIT_HOLD_MS) &&
                !(o->owner_hit_at && now - o->owner_hit_at < BOSS_HIT_HOLD_MS))
                ask(l, t, c->id, now);
            continue;
        }
        /* (the hitter near: asked over to it; a stun at once, a hit 10 m nearer than its owner) */
        if (o->ask_to || !fit(c, o, now, 0) || (o->changed_at && now - o->changed_at < (hit.amount ? 5000 : 1000))) continue;
        float mine = obj_dist(c, o, now);
        if (c->pos_at && now - c->pos_at <= 5000 && (hit.at[0] || hit.at[1] || hit.at[2])) {
            const float dx = c->pos[0] - hit.at[0], dy = c->pos[1] - hit.at[1], dz = c->pos[2] - hit.at[2], d = sqrtf(dx * dx + dy * dy + dz * dz);
            if (mine < 0 || d < mine) mine = d;
        }
        const float theirs = obj_dist(own, o, now);
        if (mine >= 0 && mine <= 30 && (!hit.amount || (theirs >= 0 && mine + 10 <= theirs && !back_soon(l, o, c->id, now)))) ask(l, o, c->id, now);
    }
}

/* (a boss's parts and the roots they follow (GROUP): Squadala's on_object_group, session.cpp 2371-2426. A link is taken only when
   the sender's game has both (its HERE listed them) and it makes no loop; to a root that follows another, that one's root; an
   entry whose member is its root puts that member on its own again. What followed the member follows its new root, the root
   takes the member's fight, and a member first listed PART_FRESH_MS ago or less has its root's owner at once (row 149: each game
   made its own as its boss loaded, and the root's owner runs it from its first frame); else run_objects asks it over) */
static void on_obj_group(Conn *c, const NpObjs *h, const uint8_t *p, long long now) {
    const int l = c->lobby;
    Lobby *lb = &lobbies[l];
    if (!c->scene || h->scene != c->scene || h->variant != c->variant) return;
    const uint32_t bit = 1u << c->id;
    for (uint16_t k = 0; k < h->count; k++) {
        NpObjGroup g;
        memcpy(&g, p + k * sizeof g, sizeof g);
        const int mi = obj_find(lb, h->scene, h->variant, &g.member), ri = obj_find(lb, h->scene, h->variant, &g.root);
        if (mi < 0 || ri < 0 || !(lb->objs[mi].here & bit) || !(lb->objs[ri].here & bit)) continue;
        if (lb->objs[mi].kind == 1 || lb->objs[ri].kind == 1) continue;   /* (a made one is in no group: its maker's for good) */
        Obj *m = &lb->objs[mi], *top = &lb->objs[ri];
        if (mi != ri && obj_root(lb, top)) top = obj_root(lb, top);
        if (mi != ri && top == m) continue;   /* (a loop) */
        m->in_boss = (g.flags & NP_GROUP_BOSS) != 0;
        if (top == m) {
            obj_unlink(lb, m);
            continue;
        }
        if (g.flags & NP_GROUP_MANAGER) top->manager = 1;
        if (follows(m, top)) continue;
        obj_unlink(lb, m);
        for (uint32_t j = 0; j < lb->objs_n; j++)
            if (follows(&lb->objs[j], m)) lb->objs[j].root_key = top->key, lb->objs[j].root_kind = top->kind, lb->objs[j].root_maker = top->maker;
        m->has_root = 1, m->root_key = top->key, m->root_kind = top->kind, m->root_maker = top->maker;
        if (top->fight_until < m->fight_until) top->fight_until = m->fight_until;
        if (now - m->first_at <= PART_FRESH_MS && top->owner && m->owner && m->owner != top->owner && !m->ask_to && !m->removed &&
            (m->here & (1u << top->owner)))
            change_owner(l, m, top->owner, NULL, now);
    }
}

/* (4 times a second: asks unanswered for 500 ms finished; a group's member to its root's owner; unfit owners asked to hand over;
   a boss's owner in an event of its own; the nearer player) */
static void run_objects(long long now) {
    for (int l = 0; l < max_lobbies; l++) {
        Lobby *lb = &lobbies[l];
        if (!lb->used) continue;
        for (uint32_t i = 0; i < lb->objs_n; i++) {
            Obj *o = &lb->objs[i];
            if (o->removed || !o->owner || o->kind == 1) continue;   /* (a made one is its maker's for good) */
            if (o->ask_to) {
                if (now - o->ask_at >= 500) finish_ask(l, o, NULL, now);
                continue;
            }
            const Obj *r = obj_root(lb, o);
            if (r && !r->removed && r->owner) {   /* (a group's member goes where its root is, fight or not: Squadala's session.cpp 3284-3292) */
                if (r->owner != o->owner && !r->ask_to && (o->here & (1u << r->owner))) ask(l, o, r->owner, now);
                continue;
            }
            const int boss = is_boss(o), fight = in_fight(lb, o, now);
            const Conn *own = player(l, o->owner);
            if (!fit(own, o, now, fight || boss)) {   /* (a boss's owner as in a fight: dead at all, or paused 2 s) */
                const uint8_t to = best_other(l, o, now, 1, 0);
                if (to) ask(l, o, to, now);
                continue;
            }
            if (boss) {
                /* (its owner 3 s in an event of its own (a cutscene its game alone plays), the boss neither attacking nor in its
                   finish and its pose unchanged as long: to a game in none (Squadala's owner_in_own_cutscene, session.cpp
                   2587-2608, row 164); never the nearer player below) */
                if (own->event_at && now - own->event_at >= BOSS_EVENT_MS && now - o->move_at >= BOSS_EVENT_MS &&
                    !(o->has_pose && ((o->pose.state & NP_OBJ_STATE_ATTACKING) || dying(&o->pose)))) {
                    const uint8_t to = best_other(l, o, now, 1, 1);
                    if (to) ask(l, o, to, now);
                }
                continue;
            }
            if ((o->changed_at && now - o->changed_at < 5000) || fight) continue;
            const float theirs = obj_dist(own, o, now);
            uint8_t best = 0;
            float bd = 0;
            for (int j = 0; theirs >= 0 && j < MAX_CONNS; j++) {
                const Conn *c = &conns[j];
                if (c == own || !fit(c, o, now, 0) || busy(c)) continue;
                const float mine = obj_dist(c, o, now);
                if (mine < 0 || mine > 30 || mine + 10 > theirs || !(theirs > 40 || mine <= 20)) continue;
                if (!best || mine < bd) best = c->id, bd = mine;
            }
            if (!best) o->cand = 0;
            else if (o->cand != best) o->cand = best, o->cand_since = now;
            else if (now - o->cand_since >= 3000 && !back_soon(l, o, best, now)) ask(l, o, best, now);
        }
    }
}

static void on_objs(Conn *c, unsigned kind, const uint8_t *p, size_t n) {   /* (an enemies' event: p after its kind) */
    NpObjs h;
    if (n < sizeof h) {
        send_error(c, NP_ERR_BAD, "an enemies' event of a wrong size");
        return;
    }
    memcpy(&h, p, sizeof h);
    if (h.version != 1) return;
    if (n != sizeof h + (size_t)h.count * np_obj_entry(kind)) {
        send_error(c, NP_ERR_BAD, "an enemies' event of a wrong size");
        return;
    }
    const long long now = now_ms();
    if (kind == NP_EV_OBJ_HERE) {
        static NpObj in[NP_MAX_PAYLOAD / sizeof(NpObj)];
        memcpy(in, p + sizeof h, (size_t)h.count * sizeof(NpObj));
        on_obj_here(c, &h, in, now);
    } else if (kind == NP_EV_OBJ_SAMPLE || kind == NP_EV_OBJ_STATE) on_obj_pose(c, kind, &h, p + sizeof h, now);
    else if (kind == NP_EV_OBJ_REMOVE) on_obj_remove(c, &h, p + sizeof h, now);
    else if (kind == NP_EV_OBJ_DAMAGE) on_obj_damage(c, &h, p + sizeof h, now);
    else if (kind == NP_EV_OBJ_GROUP) on_obj_group(c, &h, p + sizeof h, now);
}

static void save_dump(Conn *c, int l);
static void leave(Conn *c) {
    if (c->state != 3) return;
    const int l = c->lobby;
    const int seeding = c->save == 2;
    objs_left(c, now_ms());
    c->state = 2, c->audience = 0, c->save = 0;
    dead_forget(l);
    if (lobbies[l].seed_from == c->id) {   /* (gone while sending the lobby's seed: what it sent goes, the next may send theirs) */
        say("%s left before its seed for lobby '%s' was whole: dropped", c->name, lobbies[l].name);
        seed_drop_upload(&lobbies[l]);
    }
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
    if (lobbies[l].rules.type == NP_LOBBY_RANDOMIZER) seed_send(c, NP_SEED_HAVE, &lobbies[l], 0, NULL, 0);   /* (its seed, or none yet) */
    to_lobby(l, c, NP_PEER_IN, me, sizeof me, NULL, 0);
    for (int i = 0; i < MAX_CONNS; i++)   /* (how everyone in the lobby looks) */
        if (&conns[i] != c && conns[i].state == 3 && conns[i].lobby == l && conns[i].appear_n)
            send_frame(c, NP_APPEAR, &conns[i].id, 1, conns[i].appear, conns[i].appear_n);
    if (c->appear_n) to_lobby(l, c, NP_APPEAR, &c->id, 1, c->appear, c->appear_n);   /* (ours, sent before we were in) */
    for (int i = 0; i < MAX_CONNS; i++)   /* (where everyone in the lobby is, and where we are) */
        if (&conns[i] != c && conns[i].state == 3 && conns[i].lobby == l && conns[i].map[0]) {
            uint8_t w[NP_MAP_NAME + 1];
            where_of(&conns[i], w);
            send_frame(c, NP_WHERE, &conns[i].id, 1, w, sizeof w);
        }
    if (c->map[0]) {
        uint8_t w[NP_MAP_NAME + 1];
        where_of(c, w);
        to_lobby(l, c, NP_WHERE, &c->id, 1, w, sizeof w);
    }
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
        if (n != 4 && n != 4 + NP_MAP_NAME && n != 5 + NP_MAP_NAME) send_error(c, NP_ERR_BAD, "a scene of a wrong size");
        else {
            char map[NP_MAP_NAME + 1] = "";
            if (n >= 4 + NP_MAP_NAME && !take_text(p + 4, NP_MAP_NAME, map, 1)) map[0] = 0;
            const uint8_t flags = n == 5 + NP_MAP_NAME ? p[4 + NP_MAP_NAME] & NP_WHERE_EVENT : 0;
            if (strcmp(map, c->map) || flags != c->where_flags) {   /* (where it is, to the lobby: NP_WHERE) */
                snprintf(c->map, sizeof c->map, "%s", map), c->where_flags = flags;
                uint8_t w[NP_MAP_NAME + 1];
                where_of(c, w);
                to_lobby(c->lobby, c, NP_WHERE, &c->id, 1, w, sizeof w);
            }
            const uint32_t was = c->scene;
            if (was != (uint32_t)(p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24)) objs_left(c, now_ms());   /* (its enemies left with it) */
            c->scene = (uint32_t)(p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24), audiences(c->lobby);
            if (c->scene != was) dead_forget(c->lobby);
        }
        return;
    case NP_MOTION:   /* (to those in its scene alone: nobody else could see it) */
        if (n < sizeof(NpMotion) || n > NP_MAX_PAYLOAD - 1) send_error(c, NP_ERR_BAD, "a motion of a wrong size");
        else {
            NpMotion mo;
            memcpy(&mo, p, sizeof mo), memcpy(c->pos, mo.pos, sizeof c->pos), c->pos_at = now_ms();   /* (where its Link is: the enemies' nearest) */
            for (int i = 0; c->scene && i < MAX_CONNS; i++)
                if (conns[i].state == 3 && conns[i].lobby == c->lobby && &conns[i] != c && conns[i].scene == c->scene)
                    send_frame(&conns[i], NP_MOTION, &c->id, 1, p, n);
        }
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
        } else if (np_obj_entry((unsigned)(p[0] | p[1] << 8))) on_objs(c, (unsigned)(p[0] | p[1] << 8), p + 2, n - 2);   /* (the enemies: the server's) */
        else to_lobby(c->lobby, c, NP_EVENT, &c->id, 1, p, n);
        return;
    case NP_SAVE: save_items(c, p, n); return;
    case NP_SAVE_ASK: save_ask(c); return;
    case NP_SAVE_SEEDED: save_seeded(c); return;
    case NP_SEED: on_seed(c, p, n); return;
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
    long long objs_ran = 0;
    for (;;) {
        int n = 0, who[MAX_CONNS + 1];
        fds[n].fd = ls, fds[n].events = POLLIN, fds[n].revents = 0, who[n++] = -1;
        for (int i = 0; i < MAX_CONNS; i++)
            if (conns[i].state) {
                fds[n].fd = conns[i].fd, fds[n].events = POLLIN | (conns[i].out_n ? POLLOUT : 0), fds[n].revents = 0;
                who[n++] = i;
            }
        if (poll(fds, (unsigned)n, 250) < 0) continue;   /* (at most a quarter second: the enemies' owners) */
        const long long t = now_ms();
        if (t - objs_ran >= 250) objs_ran = t, run_objects(t);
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
