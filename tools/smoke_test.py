"""Smoke test against a running server: python tools/smoke_test.py [host] [port]
Two players join one lobby, a third tries the wrong password, a pose is relayed with the sender stamped, save chunks merge
(OR) and only changes are sent, and a late joiner gets the lobby's save."""
import socket
import struct
import sys
import time

HOST = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 27620
HELLO, WELCOME, JOIN, JOINED, PEER_IN, PEER_OUT, ERROR, PING, PONG, LEAVE = range(1, 11)
POSE, EVENT, SAVE = 16, 17, 18


def pad(s, n):
    b = s.encode()
    return b + b"\0" * (n - len(b))


class Client:
    def __init__(self, name):
        self.s = socket.create_connection((HOST, PORT), timeout=3)
        self.buf = b""
        self.send(HELLO, struct.pack("<H", 1) + pad(name, 32))
        t, p = self.recv()
        assert t == WELCOME, (t, p)

    def send(self, t, p):
        self.s.sendall(struct.pack("<HB", len(p), t) + p)

    def recv(self, timeout=3):
        self.s.settimeout(timeout)
        while len(self.buf) < 3 or len(self.buf) < 3 + struct.unpack_from("<H", self.buf)[0]:
            d = self.s.recv(65536)
            if not d:
                raise EOFError
            self.buf += d
        n, t = struct.unpack_from("<HB", self.buf)
        p, self.buf = self.buf[3:3 + n], self.buf[3 + n:]
        return t, p

    def none(self):
        try:
            t, p = self.recv(0.3)
            raise AssertionError("unexpected frame %d %r" % (t, p[:40]))
        except socket.timeout:
            pass

    def join(self, lobby, pw):
        self.send(JOIN, pad(lobby, 32) + pad(pw, 64))
        return self.recv()


a = Client("Amber")
t, p = a.join("hyrule", "secret")
assert t == JOINED and p[32] == 1 and p[33] == 0, (t, p)
b = Client("Tyler")
t, p = b.join("hyrule", "secret")
assert t == JOINED and p[32] == 2 and p[33] == 1 and p[34] == 1, (t, p)
t, p = a.recv()
assert t == PEER_IN and p[0] == 2 and p[1:6] == b"Tyler", (t, p)

c = Client("Mallory")
t, p = c.join("hyrule", "guess")
assert t == ERROR and p[0] == 2, (t, p)

pose = struct.pack("<IHBB3f9fIff", 7, 0, 0, 0, 1, 2, 3, *([0.0] * 9), 0, 0, 0)
b.send(POSE, pose)
t, p = a.recv()
assert t == POSE and p[0] == 2 and p[1:] == pose, (t, p)
b.none()

a.send(SAVE, struct.pack("<H", 5) + bytes([1, 0, 0, 0]))
for x in (a, b):
    t, p = x.recv()
    assert t == SAVE and p[0] == 0xff and p[3:] == bytes([1, 0, 0, 0]), (t, p)
b.send(SAVE, struct.pack("<H", 5) + bytes([1, 0, 0, 0]))   # (nothing new: nobody told)
a.none(), b.none()
b.send(SAVE, struct.pack("<H", 5) + bytes([0, 2, 0, 0]))
for x in (a, b):
    t, p = x.recv()
    assert t == SAVE and p[3:] == bytes([1, 2, 0, 0]), (t, p)

d = Client("Late")
t, p = d.join("hyrule", "secret")
assert t == JOINED and p[33] == 2, (t, p)
t, p = d.recv()
assert t == SAVE and struct.unpack_from("<H", p, 1)[0] == 5 and p[3:] == bytes([1, 2, 0, 0]), (t, p)

b.send(PING, struct.pack("<I", 1234))
t, p = b.recv()
while t == PEER_IN:
    t, p = b.recv()
assert t == PONG and p == struct.pack("<I", 1234), (t, p)

b.s.close()
time.sleep(0.2)
seen = [a.recv()[0] for _ in range(2)]   # (Late's PEER_IN came first, then Tyler's PEER_OUT)
assert PEER_OUT in seen, seen
print("ok: join, password, pose relay, save merge, late join, ping, leave")
