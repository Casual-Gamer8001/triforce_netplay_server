/* Triforce netplay protocol: the same file in the server (src/netplay_proto.h) and in Triforce (host/netplay_proto.h).
   Change both together and raise NP_PROTO_VERSION.

   Transport: one TCP connection per player, every number little-endian, names NUL-padded to their fixed size. It opens
   with NP_KEY each way in the clear (a frame: u16 payload length, u8 type, payload); every frame after is sealed
   (netplay_crypto.h: u16 length, then the type and payload encrypted, then the MAC). The server stamps who sent what (its
   relays start with the sender's id): a client never names its sender.

   Two kinds of player data: NP_MOTION each tick (where they are and how they move, nothing else) and NP_APPEAR when
   their look changes (kept by the server for everyone who joins).

   Not yet: motion over UDP, the server's own identity (netplay_crypto.h). */
#ifndef NETPLAY_PROTO_H
#define NETPLAY_PROTO_H

#include <math.h>
#include <stdint.h>
#include <string.h>

#define NP_PROTO_VERSION 10
#define NP_DEFAULT_PORT 27620
#define NP_MAX_PAYLOAD 8192   /* (a reliable frame's size at most) */
#define NP_HEADER 3
#define NP_NAME 32
#define NP_MAX_PLAYERS 16
#define NP_SERVER_ID 0xff
#define NP_SAVE_BATCH 4096   /* (an NP_SAVE's items at most, in bytes: a client sends one a quarter second; a joiner's are in these) */
#define NP_SAVE_MAX 65536    /* (the items of each kind a lobby keeps at most) */
#define NP_TICK_HZ 20
#define NP_MAP_NAME 48   /* (a map's name in NP_SCENE and NP_WHERE: the game's longest is 33) */
enum { NP_WHERE_EVENT = 1 };   /* (NP_SCENE's and NP_WHERE's flags: an event plays, a cutscene) */

enum {
    NP_HELLO = 1,     /* c->s: name[NP_NAME] */
    NP_WELCOME = 2,   /* s->c: u8 your id (0 until joined), u8 tick hz */
    NP_JOIN = 3,      /* c->s: lobby[NP_NAME], proof[32] (netplay_crypto.h np_proof) */
    NP_JOINED = 4,    /* s->c: lobby[NP_NAME], u8 your id, u8 count, count * (u8 id, name[NP_NAME]) of the others */
    NP_PEER_IN = 5,   /* s->c: u8 id, name[NP_NAME] */
    NP_PEER_OUT = 6,  /* s->c: u8 id */
    NP_ERROR = 7,     /* s->c: u8 code (NP_ERR_*), text (not NUL-ended); the server closes after it */
    NP_PING = 8,      /* either way: u32 stamp; answered with NP_PONG and the same stamp */
    NP_PONG = 9,
    NP_LEAVE = 10,    /* c->s: no payload */
    NP_KEY = 11,      /* in the clear, first: c->s u16 version, public key[32]; s->c public key[32] */
    NP_CREATE_ASK = 12,   /* s->c: lobby[NP_NAME]: no such lobby, make it? */
    NP_CREATE = 13,   /* c->s: lobby[NP_NAME], verifier[32] (the JOIN's proof is checked against it), NpRules (the lobby's, its
                         maker's choice, for its whole life) */
    NP_SCENE = 14,    /* c->s: u32 scene (np_scene_id of the map's place, np_place: a place's maps for either age share it;
                         0 none: the title, a load), then the map's name (NP_MAP_NAME bytes, NUL-padded) and u8 NP_WHERE_*, when
                         any of them changes (a build of the first protocol 10 sent the name alone; 10's first, the scene alone) */
    NP_AUDIENCE = 15, /* s->c: u32 bits of the player ids in your scene (bit 1 << id), when it changes. None: send no poses */
    NP_MOTION = 16,   /* c->s: NpMotion, then the skeleton's whole pose (the game's host/netplay_skel.c, its first byte 0x82)
                         or, without it, what changed in the animation (the game's netplay_anim.h), nothing when nothing did;
                         s->c: u8 sender, the same. Every network tick while the audience is not empty; relayed
                         only within the sender's scene. Where the player is and how they move: nothing else */
    NP_EVENT = 17,    /* c->s: u16 kind (NP_EV_*), data; s->c: u8 sender, u16 kind, data. Relayed to the lobby's others, or
                         as its kind says */
    NP_SAVE = 18,     /* c->s: save items (NP_SV_*: u8 kind, then its data), NP_SAVE_BATCH bytes at most; s->c: u8 sender
                         (NP_SERVER_ID), items. The lobby's save is its first save's (NP_SAVE_ASK), then its players' changes:
                         each flag and key once, each quest's furthest step, each count the sum of the changes, each value the
                         last one set; the others get only what is new. An item is named by the game's own hash of its name: a
                         list of another game build shares what both know */
    NP_RULES = 21,    /* s->c: NpRules, the lobby's, right after JOINED */
    NP_SAVE_ASK = 22, /* c->s: no payload: our save is loaded. Answered with NP_SAVE_STATE: SEED when the lobby has no save yet
                         (and nobody is giving it one: else once they have), or the lobby's whole save then ALL. Save items
                         reach a player, and are taken from one, only from then on */
    NP_SAVE_STATE = 23,   /* s->c: u8 NP_SAVE_SEED (send your whole save, then NP_SAVE_SEEDED) or NP_SAVE_ALL (the lobby's whole
                         save is sent: make yours the same, the progress past the lobby's taken back too, then send changes) */
    NP_SAVE_SEEDED = 24,  /* c->s: no payload: the seeder's whole save is sent */
    NP_WHERE = 26,    /* s->c: u8 id, map[NP_MAP_NAME], u8 NP_WHERE_*: a player's map, as their NP_SCENE named it ("" the title or
                         a load), to the lobby when it changes and to whoever joins: the NetPlay tab's status names where each player
                         is, and its Teleport to goes there (not while they are in an event) */
    NP_SEED = 25,     /* either way: a randomizer lobby's seed, the file OOTRR made (seed.ootrr: where the items are), so every
                         game in it plays the same one (host/netplay_rando.c): NpSeedHead (its op: NP_SEED_*), then a PUT's or a
                         PART's bytes. The lobby's seed is its first seed's, as its save is its first save's: the first player in
                         it with a seed on sends it (PUT), and the server keeps it while the lobby lives. Everyone in a randomizer
                         lobby is told the lobby's seed (HAVE: when they join, size 0 while it has none, and when it is set); a
                         game whose own seed differs fetches it (GET, answered with PART, one part at a time) and offers the
                         player to restart with it. Such a game asks for the lobby's save only once its seed is the lobby's */
    NP_APPEAR = 20,   /* c->s: NpAppear, then its sections; s->c: u8 sender, the same. How the player looks (body, hero, gear,
                         colours): sent when it changes and on joining; the server keeps each player's last and gives every
                         one to whoever joins, and relays it to the whole lobby (not by scene: everyone keeps it) */
};

/* events' kinds */
enum {
    NP_EV_FLAG = 1,   /* a one-off flag (a cutscene's or a trigger's, which the game lowers again at once): NpFlagEvent; relayed
                         only to those in the sender's scene, the scene its own; set once there, in the same map of the place
                         alone (its variant), and never sent on again */
    /* the enemies of a map, as Squadala's co-op mod shares them (github.com/daurosk/oot-remake-multiplayer, docs/protocol.md
       "Objects"; host/netplay_mobs.c): each has one owner, whose game runs it, picked by the server; every other game in that
       map shows a copy that follows the owner's samples, sends the hits it takes to the owner, and dies when the owner says. Each
       event is NpObjs, then its count entries, each an NpObj and what its kind adds. A server before relays them to the whole
       lobby and names no owner: each game keeps its own enemies, as without them */
    NP_EV_OBJ_HERE = 2,     /* c->s: the enemies our game has in our map now (who: NP_OBJ_* flags), on a change and every 2 s;
                               NpObjs.status ours (NP_PLAYER_*). The server's alone: never relayed */
    NP_EV_OBJ_OWNER = 3,    /* s->c: who runs each (who: its owner's id, 0 none) from which epoch (one each change of owner) */
    NP_EV_OBJ_ASK = 4,      /* s->c, to its owner: hand it over (who: to whom, at that epoch): answered with STATE at once */
    NP_EV_OBJ_STATE = 5,    /* c->s, the owner's answer to an ask; s->c, to the new owner: + NpObjPose, how it is now */
    NP_EV_OBJ_SAMPLE = 6,   /* c->s->c: the owner's, 20 a second while it changes, once a second while still: + NpObjPose; relayed
                               to the map's others only from the owner at its epoch */
    NP_EV_OBJ_REMOVE = 7,   /* c->s->c: it is gone (who: NP_REMOVE_*): + NpObjWhere; from its owner at its epoch (dead: 2 s late
                               too, from the last owner); the dead kept per map for whoever comes in, while anyone is in it */
    NP_EV_OBJ_DAMAGE = 8,   /* c->s->owner: hits our copy took, summed 100 ms (who: the cause): + NpObjHit; to its owner alone,
                               whatever the epoch */
    /* the things a player throws or sets down (a bomb, a bombchu: host/netplay_shots.c), shown in the other games of that map,
       as Squadala's co-op mod shows them (docs/spawns.md): NpObjs (the map), then its count NpShot. Relayed to the whole lobby
       by every server (a kind it does not know); each game keeps those of its map */
    NP_EV_SHOT = 9,
    /* the rocks, boulders and cracked walls broken in a map (host/netplay_breaks.c): NpObjs (the map), then its count NpBreak;
       sent by a game that saw them break, and its whole list again when another player comes into its scene. Relayed to the
       whole lobby by every server (a kind it does not know); each game keeps those of its map */
    NP_EV_BREAK = 10,
    /* what a player's Link sounds (his voice, his sword, his items, the Ocarina's notes) by the game's own asset names
       (host/netplay_sound.c): NpObjs (the map), then its count NpSound; each game plays them on that player's puppet. Relayed
       to the whole lobby by every server (a kind it does not know); each game keeps those of its map */
    NP_EV_SOUND = 11,
    /* the bosses' groups (HOS_NETPLAY_BOSSES=1: host/netplay_bosses.h), as Squadala's co-op mod links a boss's parts to it
       (OBJECT_GROUP: coop/protocol/messages.hpp, server/session.cpp on_object_group): c->s, the enemies' events' NpObjs (the
       map), then its count NpObjGroup, each a part (the member) and the root it follows; an entry whose member is its root
       says that member is on its own again. Sent right after HERE, with it: on a change and every 2 s. The server's alone
       (never relayed): it takes a link only when the sender's HERE lists both; the member then has its root's owner, and a
       hand-over moves the whole group. A server before relays it to the whole lobby (a kind it does not know): each game drops
       it, and the bosses there are plain enemies (NP_OBJ_BOSS unknown) */
    NP_EV_OBJ_GROUP = 12,
};
typedef struct {
    uint8_t len;       /* (the name's length, 1 to NP_SOUND_NAME_MOST) */
    uint8_t flags;     /* (NP_SOUND_OCARINA: an Ocarina note, the game's "Ocarina" sound user's) */
    char name[54];     /* (the asset's name: letters, digits and '_'; not terminated) */
} NpSound;
_Static_assert(sizeof(NpSound) == 56, "NpSound is sent as it is: no padding");
enum { NP_SOUND_OCARINA = 1 };
#define NP_SOUND_NAME_MOST 54
#define NP_SOUNDS_EVENT_MOST 32   /* (an event's entries at most) */
typedef struct {
    uint64_t key;      /* (its placement's hash: the map's Banc instance, the same in every game) */
    uint8_t flags;     /* (NP_BREAK_LISTED: from a list given again, not a break just seen) */
    uint8_t pad[7];
} NpBreak;
_Static_assert(sizeof(NpBreak) == 16, "NpBreak is sent as it is: no padding");
enum { NP_BREAK_LISTED = 1 };
#define NP_BREAKS_EVENT_MOST 64   /* (an event's entries at most) */
typedef struct {
    uint32_t id;       /* (the thrower's own count: with the event's sender, one thing in every game) */
    uint8_t what;      /* (NP_SHOT_BOMB, NP_SHOT_BOMBCHU, NP_SHOT_BOOMERANG) */
    uint8_t step;      /* (NP_SHOT_MOVE: where it is now, the first one makes it; NP_SHOT_BLOWN: it blew up there; NP_SHOT_GONE) */
    uint8_t flags;     /* (NP_SHOT_HELD: in its thrower's hands) */
    uint8_t pad;
    float pos[3];
    float rot[4];      /* (a quaternion: x, y, z, w) */
    float vel[3];      /* (m/s) */
    uint32_t seq;      /* (the thrower's entries of it, counted) */
} NpShot;
_Static_assert(sizeof(NpShot) == 52, "NpShot is sent as it is: no padding");
enum { NP_SHOT_BOMB = 1, NP_SHOT_BOMBCHU = 2, NP_SHOT_BOOMERANG = 3 };
enum { NP_SHOT_MOVE = 0, NP_SHOT_BLOWN = 1, NP_SHOT_GONE = 2 };
enum { NP_SHOT_HELD = 1 };
#define NP_SHOTS_MOST ((NP_MAX_PAYLOAD - 3 - 12) / sizeof(NpShot))   /* (an event's entries at most: its kind, the sender, NpObjs) */
typedef struct {
    uint32_t scene;   /* (np_scene_id: the sender's, when it rose) */
    uint8_t key;      /* 0 a Bool (value: its name's hash), 1 a Bool64bitKey */
    uint8_t variant;  /* (np_place's: the sender's map's NP_VARIANT_*; 0 from a build before, whose scene was its map's) */
    uint8_t pad[2];
    uint64_t value;
} NpFlagEvent;
_Static_assert(sizeof(NpFlagEvent) == 16, "NpFlagEvent is sent as it is: no padding");

/* an enemies' event's head (NP_EV_OBJ_*): the map its entries are of */
typedef struct {
    uint32_t scene;    /* (np_scene_id: the place) */
    uint8_t variant;   /* (the map's, np_place: a place's maps for each age have enemies of their own) */
    uint8_t version;   /* (1) */
    uint16_t count;    /* (the entries after it) */
    uint8_t status;    /* (HERE: the sender's NP_PLAYER_*) */
    uint8_t pad[3];
} NpObjs;
_Static_assert(sizeof(NpObjs) == 12, "NpObjs is sent as it is: no padding");
enum { NP_PLAYER_PAUSED = 1, NP_PLAYER_DEAD = 2, NP_PLAYER_EVENT = 4 };
/* an enemy, the same in every game of that map: placed (kind 0: key its placement's hash, the map's Banc instance) or made in a
   game (kind 1: maker its player): a player's own set of a dungeon's enemies (key its placement's, as kind 0's), listed by its
   maker's HERE alone; the maker owns it for good (never asked over), the others in its map are told it (OWNER) and show a copy
   of their own; gone for everyone (REMOVE gone, from the server) once its maker lists it no more or leaves the map. A server
   before skips made ones: each game keeps its set to itself */
typedef struct {
    uint64_t key;
    uint8_t kind;
    uint8_t maker;
    uint16_t epoch;    /* (its owner's run of it, as the sender has it; u16, wrapping) */
    uint8_t who;       /* (by the event's kind) */
    uint8_t pad[3];
} NpObj;
_Static_assert(sizeof(NpObj) == 16, "NpObj is sent as it is: no padding");
/* (HERE's flags; TARGETING from a copy: it chases our Link; BOSS: a boss's root, as host/netplay_bosses.h names them: the server
   keeps its own rules for it and its group) */
enum { NP_OBJ_AWAKE = 1, NP_OBJ_IN_FIGHT = 2, NP_OBJ_TARGETING = 4, NP_OBJ_BOSS = 8 };
enum { NP_REMOVE_GONE = 0, NP_REMOVE_DEAD = 1 };
enum { NP_OBJ_STATE_FIGHT = 1, NP_OBJ_STATE_ASLEEP = 4, NP_OBJ_STATE_ATTACKING = 16 };
typedef struct {       /* how an enemy is in its owner's game (STATE, SAMPLE) */
    float pos[3];
    float rot[4];      /* (a quaternion: x, y, z, w) */
    float vel[3];      /* (m/s) */
    int32_t life, most;
    uint32_t seq;      /* (the owner's samples of it, counted) */
    float frame, rate; /* (its animation's slot 0: the frame, the rate) */
    uint8_t state;     /* (NP_OBJ_STATE_*) */
    uint8_t anim_n;
    char anim[42];     /* (that animation's name, anim_n bytes) */
} NpObjPose;
_Static_assert(sizeof(NpObjPose) == 104, "NpObjPose is sent as it is: no padding");
typedef struct {       /* hits a copy took (DAMAGE) */
    int32_t amount;    /* (life taken; 0 a stun) */
    float at[3];       /* (where the hit was) */
    uint32_t record[38];   /* (the game's hit record, its Life component's +0x240: replayed by the owner's game as its own) */
} NpObjHit;
_Static_assert(sizeof(NpObjHit) == 168, "NpObjHit is sent as it is: no padding");
typedef struct {       /* where it went (REMOVE) */
    float at[3];
    uint32_t pad;
} NpObjWhere;
_Static_assert(sizeof(NpObjWhere) == 16, "NpObjWhere is sent as it is: no padding");
typedef struct {       /* a boss's part and the root it follows (GROUP): each NpObj its key, kind and maker (epoch and who 0) */
    NpObj member;
    NpObj root;        /* (the member itself: on its own again) */
    uint8_t flags;     /* (NP_GROUP_*) */
    uint8_t pad[7];
} NpObjGroup;
_Static_assert(sizeof(NpObjGroup) == 40, "NpObjGroup is sent as it is: no padding");
/* (BOSS: a boss's group; MANAGER: its root is Twinrova's battle manager (Enemy_KotakeKoumeBattleManager), whose group goes to
   another only from an owner unfit to run it) */
enum { NP_GROUP_BOSS = 1, NP_GROUP_MANAGER = 2 };
/* an entry's size by its event's kind (0: not an enemies' event), and the most entries one event holds (the kind's 2 bytes, the
   sender's 1) */
static inline size_t np_obj_entry(unsigned kind) {
    return kind == NP_EV_OBJ_HERE || kind == NP_EV_OBJ_OWNER || kind == NP_EV_OBJ_ASK ? sizeof(NpObj)
         : kind == NP_EV_OBJ_STATE || kind == NP_EV_OBJ_SAMPLE ? sizeof(NpObj) + sizeof(NpObjPose)
         : kind == NP_EV_OBJ_REMOVE ? sizeof(NpObj) + sizeof(NpObjWhere) : kind == NP_EV_OBJ_DAMAGE ? sizeof(NpObj) + sizeof(NpObjHit)
         : kind == NP_EV_OBJ_GROUP ? sizeof(NpObjGroup) : 0;
}
#define NP_OBJS_MOST(kind) ((NP_MAX_PAYLOAD - 3 - sizeof(NpObjs)) / np_obj_entry(kind))

enum { NP_ERR_VERSION = 1, NP_ERR_PASSWORD, NP_ERR_FULL, NP_ERR_BAD, NP_ERR_RATE, NP_ERR_NAME, NP_ERR_ORDER };

/* where a player is, each tick (the animation's changes follow it in the same frame) */
typedef struct {
    uint32_t tick;
    float pos[3];
    float rot[4];   /* (a quaternion: x, y, z, w) */
} NpMotion;
_Static_assert(sizeof(NpMotion) == 32, "NpMotion is sent as it is: no padding");

/* how a player looks; sections may follow (gear, colours: kinds to come), each u8 kind, u16 length, data */
typedef struct {
    uint8_t version;   /* (1) */
    uint8_t age;       /* 0 adult, 1 child */
    uint8_t hero;      /* 0 Link (1 Linkle, a mod) */
    uint8_t sections;
} NpAppear;
#define NP_APPEAR_MAX 1024
/* (sections: NP_APPEAR_GEAR u8 count, then {u8 the game's equip slot kind, u8 length, the actor's name} each. NP_APPEAR_HANDS
   what is in hand: u8 count, then {u8 EquipmentUser slot, u8 flags (1 a placement follows, 2 a name), u16 the bone its piece
   hangs from, [12 s16: the piece's 3x4 placement from the bone in 1/4096; none, unturned at it], [u8 length, the piece's row
   name]} each, for each awake piece of the hand slots (what is put away sleeps). NP_APPEAR_LOOK u8 length, the character's id
   (host/netplay_chars.c: "linkle"; 0 long, Link), then (when the section goes on) u8 count and the colours of the age played,
   {u8 length, the launcher's part id ("kokiri", "boots": launcher LinkColors.cs, Linkle.cs), u8 r, g, b} each. A reader skips
   a kind it does not know, and what a section has past what it reads) */
enum { NP_APPEAR_GEAR = 1, NP_APPEAR_HANDS = 2, NP_APPEAR_LOOK = 3 };
#define NP_LOOK_ID_MAX 24
#define NP_LOOK_COLORS_MAX 24
#define NP_LOOK_PART_MAX 24
typedef struct { char part[NP_LOOK_PART_MAX]; uint8_t rgb[3]; } NpColor;
#define NP_HANDS_MAX 320

/* a rotation's rows as a quaternion, and back */
static inline void np_quat_of(const float m[9], float q[4]) {
    const float t = m[0] + m[4] + m[8];
    float s;
    if (t > 0) s = 0.5f / sqrtf(t + 1.0f), q[3] = 0.25f / s, q[0] = (m[7] - m[5]) * s, q[1] = (m[2] - m[6]) * s, q[2] = (m[3] - m[1]) * s;
    else if (m[0] > m[4] && m[0] > m[8]) s = 2.0f * sqrtf(1.0f + m[0] - m[4] - m[8]), q[3] = (m[7] - m[5]) / s, q[0] = 0.25f * s, q[1] = (m[1] + m[3]) / s, q[2] = (m[2] + m[6]) / s;
    else if (m[4] > m[8]) s = 2.0f * sqrtf(1.0f + m[4] - m[0] - m[8]), q[3] = (m[2] - m[6]) / s, q[0] = (m[1] + m[3]) / s, q[1] = 0.25f * s, q[2] = (m[5] + m[7]) / s;
    else s = 2.0f * sqrtf(1.0f + m[8] - m[0] - m[4]), q[3] = (m[3] - m[1]) / s, q[0] = (m[2] + m[6]) / s, q[1] = (m[5] + m[7]) / s, q[2] = 0.25f * s;
}
static inline void np_rows_of(const float q[4], float m[9]) {
    const float x = q[0], y = q[1], z = q[2], w = q[3];
    m[0] = 1 - 2 * (y * y + z * z), m[1] = 2 * (x * y - z * w), m[2] = 2 * (x * z + y * w);
    m[3] = 2 * (x * y + z * w), m[4] = 1 - 2 * (x * x + z * z), m[5] = 2 * (y * z - x * w);
    m[6] = 2 * (x * z - y * w), m[7] = 2 * (y * z + x * w), m[8] = 1 - 2 * (x * x + y * y);
}

/* a scene's id: FNV-1a of its name (a map's place, np_place), never 0 (0 is no scene) */
static inline uint32_t np_scene_id(const char *map) {
    uint32_t h = 2166136261u;
    for (; *map; map++) h = (h ^ (uint8_t)*map) * 16777619u;
    return h ? h : 1;
}

/* a map's place: its name without the suffixes the game gives a place's maps for the age and the state (_Child, _Adult;
   _Alternative: Kakariko after the fire, Zora's Domain frozen; host/oot_area_names.c), into place (cut to cap); which it
   had back, the map's variant of the place (NP_VARIANT_* bits; 0 none: a map either age goes to, its own place). A scene is
   a place's, so the players in a place see each other whatever their age */
enum { NP_VARIANT_CHILD = 1, NP_VARIANT_ADULT = 2, NP_VARIANT_ALTERNATIVE = 4 };
static inline unsigned np_place(const char *map, char *place, size_t cap) {
    static const struct { const char *suffix; unsigned bit; } cut[] = {
        {"_Alternative", NP_VARIANT_ALTERNATIVE}, {"_Child", NP_VARIANT_CHILD}, {"_Adult", NP_VARIANT_ADULT}};
    size_t n = strlen(map);
    unsigned variant = 0;
    for (size_t i = 0; i < sizeof cut / sizeof *cut; i++) {
        const size_t m = strlen(cut[i].suffix);
        if (n > m && !memcmp(map + n - m, cut[i].suffix, m)) n -= m, variant |= cut[i].bit;
    }
    if (cap) {
        if (n >= cap) n = cap - 1;
        memcpy(place, map, n), place[n] = 0;
    }
    return variant;
}

/* save items' kinds: u8 kind, then */
enum {
    NP_SV_FLAG = 1,   /* u32 a Bool's name hash: up (progress) */
    NP_SV_KEY = 2,    /* u64 a Bool64bitKey: opened for good (a chest) */
    NP_SV_DOWN = 3,   /* u32 a Bool's name hash: lowered (progress that goes down: Mido stops blocking) */
    NP_SV_STEP = 4,   /* u32 a quest Enum's name hash, u8 its step (its value's place in the quest's order): the furthest kept */
    NP_SV_ADD = 5,    /* c->s: u32 an Int's name hash, i32 a change to it (a seeder's: its value) */
    NP_SV_COUNT = 6,  /* s->c: u32 an Int's name hash, i32 its value now: the lobby's changes added up (to the sender too) */
    NP_SV_SET = 7,    /* u32 a value's name hash (an Int's, an Enum's), u32 the value: the last one set kept */
};
enum { NP_SAVE_SEED = 1, NP_SAVE_ALL = 2 };
/* an item's size, its kind's byte with it; 0 no such kind */
static inline size_t np_sv_size(uint8_t kind) {
    return kind == NP_SV_FLAG || kind == NP_SV_DOWN ? 5 : kind == NP_SV_KEY ? 9 : kind == NP_SV_STEP ? 6
         : kind >= NP_SV_ADD && kind <= NP_SV_SET ? 9 : 0;
}

/* a lobby's rules, its maker's (NP_CREATE), kept while it lives */
typedef struct {
    uint8_t version;   /* (1) */
    uint8_t type;      /* NP_LOBBY_* */
    uint16_t sync;     /* NP_SYNC_*: what is shared beyond the progress; and the lobby's play (NP_RULE_*) */
} NpRules;
enum { NP_LOBBY_VANILLA = 0, NP_LOBBY_RANDOMIZER = 1 };
enum { NP_SYNC_AMMO = 1, NP_SYNC_BOTTLES = 2, NP_SYNC_MASKS = 4, NP_SYNC_RUPEES = 8 };
/* (the lobby's play, its maker's Settings rows: players' hits hurt each other; enemies' strength by the players in their map,
   NP_RULE_SCALING's 0 the game's own, 1 to 3 that many times per player) */
enum { NP_RULE_FRIENDLY_FIRE = 0x10, NP_RULE_SCALING_SHIFT = 5, NP_RULE_SCALING = 3 << NP_RULE_SCALING_SHIFT };

/* a randomizer lobby's seed (NP_SEED): the head of each frame, then a PUT's or a PART's bytes (NP_SEED_PART_MOST at most) */
typedef struct {
    uint8_t op;          /* NP_SEED_* */
    uint8_t pad[3];
    uint32_t size;       /* (the seed file's bytes, 1 to NP_SEED_MOST; HAVE: 0 while the lobby has none) */
    uint32_t at;         /* (PUT, GET, PART: where the part starts in the file; HAVE: 0) */
    uint8_t hash[32];    /* (BLAKE2b-256 of the whole file: which seed it is) */
    char name[NP_NAME];  /* (the seed's name as its file says ("seed"), printable, NUL-padded: shown to the players only) */
} NpSeedHead;
_Static_assert(sizeof(NpSeedHead) == 76, "NpSeedHead is sent as it is: no padding");
enum {
    NP_SEED_HAVE = 1,    /* s->c: the lobby's seed (size 0: none yet) */
    NP_SEED_PUT = 2,     /* c->s: a part of our seed, in order from 0; the server keeps it once whole and its hash matches, and
                            tells the lobby (HAVE). Taken only while the lobby has no seed, from one sender at a time */
    NP_SEED_GET = 3,     /* c->s: the part of the lobby's seed from `at` (size and hash: the lobby's, as HAVE said) */
    NP_SEED_PART = 4,    /* s->c: that part */
};
#define NP_SEED_MOST (128u << 10)   /* (a seed file's bytes at most: OOTRR 0.9.0's with its default settings has 14 KB) */
#define NP_SEED_PART_MOST 2048      /* (a part's bytes at most: a PUT a network tick stays well under the server's rate) */

#endif
