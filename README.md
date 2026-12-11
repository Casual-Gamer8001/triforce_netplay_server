# Triforce Co-op Server (draft)

A small command-line server for Triforce's co-op netplay. It hosts **lobbies**: each lobby is one shared world for up to
16 players. The server relays and arbitrates; it never runs the game. The same program serves both setups: a player
hosting their own server, and a central server for everyone else.

## Build

```sh
cmake -S . -B build
cmake --build build
```

It is plain C11 with no dependencies. On Windows it links `ws2_32`.

## Run

```sh
./build/triforce-coop-server [--port 27620] [--bind ADDR] [--max-lobbies 64]
```

Players connect from Triforce's NetPlay tab with the server's address and port, a lobby name and a password. The first
player to join a lobby name creates that lobby with their password; everyone after them must give the same password. A
lobby closes when its last player leaves.

## Protocol

[`src/netplay_proto.h`](src/netplay_proto.h) defines the protocol. Triforce keeps an identical copy at
`host/netplay_proto.h`; change both together and raise `NP_PROTO_VERSION`.

Every connection is encrypted ([`src/netplay_crypto.h`](src/netplay_crypto.h), also shared with Triforce, using the
vendored [Monocypher](third_party/monocypher), BSD-2 or CC0):

- Both sides first send an X25519 public key (`NP_KEY`, the only frames ever in the clear), giving a fresh key per
  direction for this connection.
- Every frame after that is sealed with XChaCha20-Poly1305, its length authenticated too. The nonce is a per-direction
  frame counter, so a dropped, replayed, reordered or altered frame ends the connection.
- **The lobby password is never sent.** The client derives a verifier from it (Argon2id, salted by the lobby's name) and
  proves it knows it with a keyed hash over this connection's handshake, which is useless on any other connection. The
  verifier itself reaches the server once, encrypted, when the lobby is created (`NP_CREATE`).

After the keys, the client says `HELLO` (player name), then `JOIN` (lobby, proof). After that:

- **`SCENE`** / **`AUDIENCE`**: each client reports the map it is in (a hash of the map's name, which includes the era;
  0 on the title or during a load), and the server tells each player which others share that map whenever it changes.
- **`MOTION`**: where the player is (position, rotation) and what changed in their animation (the commands of Link's
  animation graph and the values that drive it), each network tick (20 Hz), only while someone shares the map. The
  server forwards it, with the sender's id in front, only to the players in the sender's map, so an empty map costs no
  upload either way. Nothing else is in it.
- **`APPEAR`**: how the player looks (body type now; gear and colours to come), sent only when it changes and on
  joining. The server keeps each player's latest, relays it to the whole lobby whatever the map, and gives every one to
  a player who joins.
- **`EVENT`**: things that happened, batched by the client at its tick, and relayed the same way.
- **`SAVE`**: save-data chunks. The server merges each chunk into the lobby's copy using a rule chosen by the chunk's id,
  never by the client: OR for flags, maximum for counters, replace for the rest. The merged chunk goes to every player
  only when it changed. A player who joins late receives every chunk the lobby already has.
- **`SEED`**: a randomizer lobby's seed (the `seed.ootrr` file OOTRR makes: where the items are), so every game in the
  lobby plays the same one. The lobby keeps its first whole seed (its BLAKE2b-256 checked) for as long as it lives, tells
  everyone who joins which seed it has (none yet, or its size, hash and name), and gives it out a part at a time to a game
  whose own seed differs. That game offers its player to restart with it, and asks for the lobby's save only once its seed
  is the lobby's.

The server checks the size and order of every frame, stamps the sender on everything it relays, and closes connections
that send faster than 64 KB/s (with a 192 KB burst) or fall 256 KB behind.

## Not yet

- **The server's identity.** Nothing yet proves to the game that it reached the real server. Someone in the middle of the
  connection cannot join or read a lobby without its password, but could try guesses against a proof they relayed, so
  a lobby password should not be a guessable word. Planned: an optional server key the game can pin.
- **Pose over UDP.** Poses are unreliable by nature; TCP adds needless delay once packets are lost.
- **Per-category merge rules** that match the game's save layout. The chunk-id ranges in `np_merge_rule` are
  placeholders.
- Enemy ownership, events, and puppets on the game's side.

## Test

`cmake --build build` also builds `test-client`, which speaks the same protocol and encryption as the game. With a
server running on port 27620:

```sh
./build/test-client smoke                     # every server behaviour, including a tampered frame
./build/test-client objs                      # the enemies' owners
./build/test-client made                      # a player's own set of a dungeon's enemies (made ones): its maker's, gone with it
./build/test-client seed                      # a randomizer lobby's seed: kept, told, fetched in parts, a second refused
./build/test-client boss                      # the bosses' owners (NP_OBJ_BOSS, GROUP), about 40 s
./build/test-client peer LOBBY PASSWORD MAP 60    # a stand-in second player in MAP (the game logs its map's name)
```

## License

GPL-3.0, as Triforce is (LICENSE). third_party/monocypher keeps its own licence (BSD-2-Clause or CC0, third_party/monocypher/LICENCE.md).
