"""``dr-chat`` -- a tiny end-to-end-encrypted chat CLI.

Two modes:

* ``dr-chat demo``            -- a narrated, deterministic walkthrough of the
                                whole stack (handshake -> ratchet -> media ->
                                post-quantum -> erasure coding). Great for a
                                README GIF or a quick "does it work".
* ``dr-chat serve`` / ``connect`` -- a real two-terminal chat over a TCP
                                socket, each line end-to-end encrypted.

The wire protocol is deliberately trivial: 4-byte length-prefixed frames.
On connect the server sends its prekey bundle, the client runs X3DH/PQXDH and
replies with the handshake, and from then on every frame is a ratchet
message. All the cryptography lives in the library; this file is just glue.
"""
from __future__ import annotations

import argparse
import socket
import struct
import sys
import threading

from .chat import Session
from .handshake import new_identity, publish_prekeys
from .handshake.keys import PreKeyBundle
from .pq.erasure import reassemble, shard


# -- framed socket I/O -------------------------------------------------------

def _send_frame(sock: socket.socket, data: bytes) -> None:
    sock.sendall(struct.pack(">I", len(data)) + data)


def _recv_exact(sock: socket.socket, n: int) -> bytes | None:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return bytes(buf)


def _recv_frame(sock: socket.socket) -> bytes | None:
    head = _recv_exact(sock, 4)
    if head is None:
        return None
    (n,) = struct.unpack(">I", head)
    return _recv_exact(sock, n)


def _chat_loop(sock: socket.socket, session: Session, me: str) -> None:
    """Read the socket in a thread, read stdin in the main thread."""

    def reader() -> None:
        while True:
            frame = _recv_frame(sock)
            if frame is None:
                print("\n[peer disconnected]")
                break
            try:
                text = session.decrypt(frame).decode()
            except Exception as exc:  # noqa: BLE001
                print(f"\n[undecryptable frame: {exc}]")
                continue
            print(f"\rpeer: {text}\n{me}> ", end="", flush=True)

    threading.Thread(target=reader, daemon=True).start()
    try:
        while True:
            print(f"{me}> ", end="", flush=True)
            line = sys.stdin.readline()
            if not line:
                break
            line = line.rstrip("\n")
            if line:
                _send_frame(sock, session.encrypt(line.encode()))
    except KeyboardInterrupt:
        pass
    finally:
        sock.close()


def cmd_serve(args: argparse.Namespace) -> None:
    identity = new_identity()
    record, bundle = publish_prekeys(identity, post_quantum=args.pq)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((args.host, args.port))
    srv.listen(1)
    print(f"listening on {args.host}:{args.port} (pq={args.pq}); waiting for a peer…")
    conn, addr = srv.accept()
    print(f"peer connected from {addr[0]}:{addr[1]}")
    _send_frame(conn, bundle.to_bytes())               # 1. offer our bundle
    handshake = _recv_frame(conn)                       # 2. receive the handshake
    if handshake is None:
        print("[peer disconnected before handshake]")
        conn.close()
        return
    session = Session.responder(identity, record, handshake, post_quantum=args.pq)
    _chat_loop(conn, session, "bob")


def cmd_connect(args: argparse.Namespace) -> None:
    identity = new_identity()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((args.host, args.port))
    raw = _recv_frame(sock)                               # 1. get their bundle
    if raw is None:
        print("[peer disconnected before sending its bundle]")
        sock.close()
        return
    bundle = PreKeyBundle.from_bytes(raw)
    session, handshake = Session.initiator(identity, bundle, post_quantum=args.pq)
    _send_frame(sock, handshake)                          # 2. send the handshake
    print(f"connected to {args.host}:{args.port} (pq={args.pq})")
    _chat_loop(sock, session, "alice")


# -- the narrated demo -------------------------------------------------------

def cmd_demo(args: argparse.Namespace) -> None:
    pq = not args.classical
    print("=" * 66)
    print(f"  dr-chat demo  ({'PQXDH + triple ratchet' if pq else 'X3DH + double ratchet'})")
    print("=" * 66)

    print("\n[1] Bob publishes a prekey bundle; Alice fetches it.")
    alice_id, bob_id = new_identity(), new_identity()
    bob_rec, bob_bundle = publish_prekeys(bob_id, post_quantum=pq)
    print(f"    identity, signed prekey, {len(bob_rec.opks)} one-time prekeys"
          + (", 1 post-quantum prekey" if pq else ""))

    print("\n[2] Handshake: both sides derive the same secret without Bob online.")
    alice, hello = Session.initiator(alice_id, bob_bundle, post_quantum=pq)
    bob = Session.responder(bob_id, bob_rec, hello, post_quantum=pq)
    print(f"    handshake message = {len(hello)} bytes; shared session established")

    print("\n[3] A short conversation (each line uses a fresh message key):")
    for who_send, who_recv, name, text in [
        (alice, bob, "alice", "hey bob 👋"),
        (bob, alice, "bob", "hi alice — this is end-to-end encrypted"),
        (alice, bob, "alice", "and post-quantum!" if pq else "classic double ratchet"),
    ]:
        wire = who_send.encrypt(text.encode())
        got = who_recv.decrypt(wire).decode()
        print(f"    {name:>5}: {text!r:42} → {len(wire):>4}B on the wire → decrypts to {got!r}")

    print("\n[4] Media: send a 500 KB 'image' (blob to CDN, key over the ratchet).")
    import os
    photo = os.urandom(500_000)
    ctrl, blob = alice.send_media(photo, mime="image/jpeg", filename="beach.jpg")
    manifest, recovered = bob.receive_media(ctrl, blob)
    print(f"    control msg {len(ctrl)}B + opaque blob {len(blob):,}B; "
          f"recovered intact: {recovered == photo}")

    if pq:
        print("\n[5] SPQR transport: shard a KEM ciphertext, lose packets, rebuild.")
        payload = os.urandom(1088)                       # size of an ML-KEM-768 ct
        shards = shard(payload, k=6, m=4, msg_id=1)      # 10 packets, need any 6
        survivors = [s for i, s in enumerate(shards) if i not in (1, 4, 7, 9)]
        rebuilt = reassemble(survivors)
        print(f"    1088B → 10 shards; dropped 4; rebuilt from {len(survivors)}: "
              f"{rebuilt == payload}")

    print("\nDone. See docs/ for how each layer works.\n")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="dr-chat", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("demo", help="narrated walkthrough of the whole stack")
    d.add_argument("--classical", action="store_true", help="use X3DH instead of PQXDH")
    d.set_defaults(func=cmd_demo)

    s = sub.add_parser("serve", help="wait for a peer and chat")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=9999)
    s.add_argument("--pq", action="store_true", help="use PQXDH + triple ratchet")
    s.set_defaults(func=cmd_serve)

    c = sub.add_parser("connect", help="connect to a peer and chat")
    c.add_argument("--host", default="127.0.0.1")
    c.add_argument("--port", type=int, default=9999)
    c.add_argument("--pq", action="store_true", help="use PQXDH + triple ratchet")
    c.set_defaults(func=cmd_connect)
    return p


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
