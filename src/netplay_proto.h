/* Triforce netplay protocol: the same file in the server (src/netplay_proto.h) and in Triforce (host/netplay_proto.h).
   Change both together and raise NP_PROTO_VERSION.

   Transport: one TCP connection per player, every number little-endian, names NUL-padded to their fixed size. It opens
   with NP_KEY each way in the clear (a frame: u16 payload length, u8 type, payload); every frame after is sealed
   (netplay_crypto.h: u16 length, then the type and payload encrypted, then the MAC). The server stamps who sent what (its
   relays start with the sender's id): a client never names its sender.

   Not yet: pose over UDP, the server's own identity (netplay_crypto.h). */
#ifndef NETPLAY_PROTO_H
#define NETPLAY_PROTO_H

#include <stdint.h>

#define NP_PROTO_VERSION 4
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
    NP_POSE = 16,     /* c->s: NpPose; s->c: u8 sender, NpPose. Every tick while the audience is not empty; relayed only
                         to the players in the sender's scene. The latest only matters */
    NP_EVENT = 17,    /* c->s: u16 kind, data; s->c: u8 sender, u16 kind, data. Batched by the client at its tick */
    NP_SAVE = 18,     /* c->s: u16 chunk, data; s->c: u8 sender (NP_SERVER_ID: the lobby's merged copy), u16 chunk, data */
    NP_ANIM = 19,     /* c->s: what drives the player's animation (the game's netplay_anim.h: AS commands and blackboard, the
                         changes, or all of it when someone new shares the scene); s->c: u8 sender, the same. Relayed as poses
                         are: only within the sender's scene */
};

enum { NP_ERR_VERSION = 1, NP_ERR_PASSWORD, NP_ERR_FULL, NP_ERR_BAD, NP_ERR_RATE, NP_ERR_NAME, NP_ERR_ORDER };

/* the pose, each tick (draft: where Link is and how he faces; the animation's id, frame and speed come next) */
typedef struct {
    uint32_t tick;
    uint16_t scene;   /* (0 unknown yet) */
    uint8_t age;      /* 0 adult, 1 child */
    uint8_t flags;
    float pos[3];
    float rot[9];     /* his rotation, by rows */
    uint32_t anim;    /* (reserved: the clip's name hash) */
    float frame, speed;
} NpPose;
_Static_assert(sizeof(NpPose) == 68, "NpPose is sent as it is: no padding");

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
