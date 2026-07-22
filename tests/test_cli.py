import argparse
import socket
import threading

import pytest

from doubleratchet.chat import Session
from doubleratchet.cli import _recv_frame, _send_frame, cmd_connect, main
from doubleratchet.handshake import new_identity, publish_prekeys
from doubleratchet.handshake.keys import PreKeyBundle


@pytest.mark.parametrize("argv", [["demo"], ["demo", "--classical"]])
def test_demo_runs(argv, capsys):
    main(argv)
    out = capsys.readouterr().out
    assert "handshake message" in out
    assert "recovered intact: True" in out


@pytest.mark.parametrize("pq", [False, True])
def test_socket_serve_connect_roundtrip(pq):
    state = {"ready": threading.Event()}

    def server():
        ident = new_identity()
        rec, bundle = publish_prekeys(ident, post_quantum=pq)
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        state["port"] = srv.getsockname()[1]
        state["ready"].set()
        conn, _ = srv.accept()
        _send_frame(conn, bundle.to_bytes())
        sess = Session.responder(ident, rec, _recv_frame(conn), post_quantum=pq)
        got = sess.decrypt(_recv_frame(conn))
        _send_frame(conn, sess.encrypt(b"echo:" + got))
        conn.close()
        srv.close()

    t = threading.Thread(target=server)
    t.start()
    state["ready"].wait(timeout=5)

    ident = new_identity()
    s = socket.socket()
    s.connect(("127.0.0.1", state["port"]))
    bundle = PreKeyBundle.from_bytes(_recv_frame(s))
    sess, hello = Session.initiator(ident, bundle, post_quantum=pq)
    _send_frame(s, hello)
    _send_frame(s, sess.encrypt(b"ping"))
    assert sess.decrypt(_recv_frame(s)) == b"echo:ping"
    s.close()
    t.join(timeout=5)


def test_connect_handles_peer_that_drops_before_bundle(capsys):
    # Server accepts then immediately closes — cmd_connect must exit cleanly,
    # not crash on PreKeyBundle.from_bytes(None).
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def accept_and_close():
        conn, _ = srv.accept()
        conn.close()
        srv.close()

    t = threading.Thread(target=accept_and_close)
    t.start()

    cmd_connect(argparse.Namespace(host="127.0.0.1", port=port, pq=False))
    assert "disconnected" in capsys.readouterr().out
    t.join(timeout=5)
