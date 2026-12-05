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

Each frame is a u16 payload length, a u8 type, then the payload, all little-endian. The client says `HELLO` (protocol
version, player name), then `JOIN` (lobby, password). After that:

- **`POSE`**: the player's pose, sent every network tick (20 Hz). The server forwards it to the lobby's other players
  with the sender's id in front.
- **`EVENT`**: things that happened, batched by the client at its tick, and relayed the same way.
- **`SAVE`**: save-data chunks. The server merges each chunk into the lobby's copy using a rule chosen by the chunk's id,
  never by the client: OR for flags, maximum for counters, replace for the rest. The merged chunk goes to every player
  only when it changed. A player who joins late receives every chunk the lobby already has.

The server checks the size and order of every frame, stamps the sender on everything it relays, and closes connections
that send faster than 64 KB/s (with a 192 KB burst) or fall 256 KB behind.

## Not yet

- **Encryption and a password challenge.** The lobby password currently travels in the clear. Next: an X25519 key
  exchange bound to the password, then XChaCha20-Poly1305 on every frame.
- **Pose over UDP.** Poses are unreliable by nature; TCP adds needless delay once packets are lost.
- **Per-category merge rules** that match the game's save layout. The chunk-id ranges in `np_merge_rule` are
  placeholders.
- Enemy ownership, events, and puppets on the game's side.

## Test

With a server running on port 27620:

```sh
python3 tools/smoke_test.py 127.0.0.1 27620
```
