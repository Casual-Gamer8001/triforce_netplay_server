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

#define NP_PROTO_VERSION 6
#define NP_DEFAULT_PORT 27620
#define NP_MAX_PAYLOAD 4096
#define NP_HEADER 3
#define NP_NAME 32
#define NP_MAX_PLAYERS 16
#define NP_SERVER_ID 0xff
#define NP_MAX_CHUNKS 1024
#define NP_MAX_CHUNK 1024
#define NP_TICK_HZ 20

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
    NP_CREATE = 13,   /* c->s: lobby[NP_NAME], verifier[32] (the JOIN's proof is checked against it) */
    NP_SCENE = 14,    /* c->s: u32 scene (np_scene_id of the map's name; 0 none: the title, a load), when it changes */
    NP_AUDIENCE = 15, /* s->c: u32 bits of the player ids in your scene (bit 1 << id), when it changes. None: send no poses */
    NP_MOTION = 16,   /* c->s: NpMotion, then what changed in the animation (the game's netplay_anim.h), nothing when
                         nothing did; s->c: u8 sender, the same. Every network tick while the audience is not empty; relayed
                         only within the sender's scene. Where the player is and how they move: nothing else */
    NP_EVENT = 17,    /* c->s: u16 kind (NP_EV_*), data; s->c: u8 sender, u16 kind, data. Relayed to the lobby's others, or
                         as its kind says */
    NP_SAVE = 18,     /* c->s: u16 chunk, data; s->c: u8 sender (NP_SERVER_ID: the lobby's merged copy), u16 chunk, data */
    NP_APPEAR = 20,   /* c->s: NpAppear, then its sections; s->c: u8 sender, the same. How the player looks (body, hero, gear,
                         colours): sent when it changes and on joining; the server keeps each player's last and gives every
                         one to whoever joins, and relays it to the whole lobby (not by scene: everyone keeps it) */
};

/* events' kinds */
enum {
    NP_EV_FLAG = 1,   /* a one-off flag (a cutscene's or a trigger's, which the game lowers again at once): NpFlagEvent; relayed
                         only to those in the sender's scene, the scene its own; set once there and never sent on again */
};
typedef struct {
    uint32_t scene;   /* (np_scene_id: the sender's, when it rose) */
    uint8_t key;      /* 0 a Bool (value: its name's hash), 1 a Bool64bitKey */
    uint8_t pad[3];
    uint64_t value;
} NpFlagEvent;
_Static_assert(sizeof(NpFlagEvent) == 16, "NpFlagEvent is sent as it is: no padding");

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
enum { NP_APPEAR_GEAR = 1 };   /* (a section: u8 count, then {u8 the game's equip slot kind, u8 length, the actor's name} each) */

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

/* a scene's id: FNV-1a of the map's name, never 0 (0 is no scene) */
static inline uint32_t np_scene_id(const char *map) {
    uint32_t h = 2166136261u;
    for (; *map; map++) h = (h ^ (uint8_t)*map) * 16777619u;
    return h ? h : 1;
}

/* how the server merges a save chunk into the lobby's copy (by the chunk's id: the client does not choose) */
enum { NP_MERGE_OR = 0, NP_MERGE_MAX_U8, NP_MERGE_REPLACE };
static inline int np_merge_rule(uint16_t chunk) {
    return chunk < 512 ? NP_MERGE_OR : chunk < 768 ? NP_MERGE_MAX_U8 : NP_MERGE_REPLACE;   /* (draft ranges: flags, counters, the rest) */
}

#endif
