/* Triforce netplay's encryption: the same file in the server (src/netplay_crypto.h) and in Triforce (host/netplay_crypto.h).
   Monocypher (third_party/monocypher, BSD-2 or CC0).

   - The exchange: each side makes a fresh X25519 key pair per connection and sends its public key in an NP_KEY frame, the
     only frames ever sent in the clear (with NP_ERROR for a wrong version). From the shared secret and both public keys:
     a key for each direction and the transcript (BLAKE2b keyed by the secret).
   - Every frame after: u16 length (of all that follows), then the type and the payload sealed with XChaCha20-Poly1305
     (the length as additional data), then the 16-byte MAC. The nonce is the direction's frame counter: a frame dropped,
     replayed or put out of order fails its MAC and the connection ends.
   - The lobby's password is never sent. Its verifier: Argon2id of the password, salted by the lobby's name. A JOIN carries
     the proof: BLAKE2b keyed by the verifier over this connection's transcript (worth nothing on another connection). The
     verifier itself goes to the server once, when the lobby is made (NP_CREATE).
   - Not yet: the server's own identity. Someone in the middle of the connection cannot join or read a lobby without the
     password, but could try passwords against a proof they relayed: a lobby's password should not be a guessable word. */
#ifndef NETPLAY_CRYPTO_H
#define NETPLAY_CRYPTO_H

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "monocypher.h"

#ifdef _WIN32
#include <bcrypt.h>   /* (BCryptGenRandom: link bcrypt) */
#else
#include <sys/random.h>
#include <sys/types.h>
#endif

#define NP_KEY_SIZE 32
#define NP_MAC 16
#define NP_SEALED_MAX (1 + NP_MAX_PAYLOAD + NP_MAC)

typedef struct {
    uint8_t key[NP_KEY_SIZE];
    uint64_t counter;
} NpDirection;

typedef struct {
    NpDirection tx, rx;
    uint8_t transcript[32];
} NpSession;

static inline int np_random(void *out, size_t n) {   /* 1: filled from the system's secure random source */
#ifdef _WIN32
    return BCryptGenRandom(NULL, (PUCHAR)out, (ULONG)n, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
#else
    uint8_t *p = (uint8_t *)out;
    while (n) {
        const ssize_t r = getrandom(p, n, 0);
        if (r <= 0) return 0;
        p += r, n -= (size_t)r;
    }
    return 1;
#endif
}

/* a fresh key pair: 1 done */
static inline int np_keypair(uint8_t secret[32], uint8_t public_key[32]) {
    if (!np_random(secret, 32)) return 0;
    crypto_x25519_public_key(public_key, secret);
    return 1;
}

/* the session from the exchange (client: 1 on the client's side). 0: their key was one no real key gives (all-zero secret) */
static inline int np_session(NpSession *s, const uint8_t secret[32], const uint8_t mine[32], const uint8_t theirs[32], int client) {
    uint8_t shared[32], msg[1 + 64], zero[32] = {0};
    crypto_x25519(shared, secret, theirs);
    if (!crypto_verify32(shared, zero)) {
        crypto_wipe(shared, sizeof shared);
        return 0;
    }
    memcpy(msg + 1, client ? mine : theirs, 32);
    memcpy(msg + 33, client ? theirs : mine, 32);
    msg[0] = 'c', crypto_blake2b_keyed(client ? s->tx.key : s->rx.key, 32, shared, 32, msg, sizeof msg);
    msg[0] = 's', crypto_blake2b_keyed(client ? s->rx.key : s->tx.key, 32, shared, 32, msg, sizeof msg);
    msg[0] = 't', crypto_blake2b_keyed(s->transcript, 32, shared, 32, msg, sizeof msg);
    s->tx.counter = s->rx.counter = 0;
    crypto_wipe(shared, sizeof shared);
    return 1;
}

static inline void np_nonce(uint8_t nonce[24], uint64_t counter) {
    memset(nonce, 0, 24);
    for (int i = 0; i < 8; i++) nonce[i] = (uint8_t)(counter >> (8 * i));
}

/* a frame sealed into out (NP_HEADER-style: u16 length, then the sealed type and payload, then the MAC): its size */
static inline size_t np_seal(NpDirection *d, uint8_t *out, uint8_t type, const void *a, size_t an, const void *b, size_t bn) {
    const size_t plain = 1 + an + bn, n = plain + NP_MAC;
    uint8_t nonce[24];
    out[0] = (uint8_t)n, out[1] = (uint8_t)(n >> 8), out[2] = type;
    if (an) memcpy(out + 3, a, an);
    if (bn) memcpy(out + 3 + an, b, bn);
    np_nonce(nonce, d->counter++);
    crypto_aead_lock(out + 2, out + 2 + plain, d->key, nonce, out, 2, out + 2, plain);
    return 2 + n;
}

/* a sealed frame's body (n bytes after its length bytes len2) opened in place: 1 and *type, *payload, *size; 0 forged */
static inline int np_open(NpDirection *d, const uint8_t len2[2], uint8_t *body, size_t n, uint8_t *type, uint8_t **payload, size_t *size) {
    if (n < 1 + NP_MAC) return 0;
    const size_t plain = n - NP_MAC;
    uint8_t nonce[24];
    np_nonce(nonce, d->counter);
    if (crypto_aead_unlock(body, body + plain, d->key, nonce, len2, 2, body, plain)) return 0;
    d->counter++;
    *type = body[0], *payload = body + 1, *size = plain - 1;
    return 1;
}

/* the lobby's verifier from its password (Argon2id, 8 MiB, 3 passes; salted by the lobby's name): 1 done */
static inline int np_verifier(uint8_t out[32], const char *lobby, const char *password) {
    uint8_t salt[16], seed[64];
    const size_t ln = strlen(lobby);
    if (ln > sizeof seed - 18) return 0;
    memcpy(seed, "triforce-lobby-v1", 18), memcpy(seed + 18, lobby, ln);
    crypto_blake2b(salt, sizeof salt, seed, 18 + ln);
    void *work = malloc(8192u * 1024u);
    if (!work) return 0;
    const crypto_argon2_config cfg = {CRYPTO_ARGON2_ID, 8192, 3, 1};
    const crypto_argon2_inputs in = {(const uint8_t *)password, salt, (uint32_t)strlen(password), sizeof salt};
    crypto_argon2(out, 32, work, cfg, in, crypto_argon2_no_extras);
    crypto_wipe(work, 8192u * 1024u);
    free(work);
    return 1;
}

/* the proof of the verifier for this connection */
static inline void np_proof(uint8_t out[32], const uint8_t verifier[32], const uint8_t transcript[32]) {
    uint8_t msg[4 + 32];
    memcpy(msg, "join", 4), memcpy(msg + 4, transcript, 32);
    crypto_blake2b_keyed(out, 32, verifier, 32, msg, sizeof msg);
}

#endif
