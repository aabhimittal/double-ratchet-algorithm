import argparse
import os

import pytest

from doubleratchet import Session, new_identity, publish_prekeys
from doubleratchet.cli import (
    _pack_envelope,
    _unpack_envelope,
    cmd_receive,
    cmd_register,
    cmd_send,
)
from doubleratchet.keyserver import KeyServer, KeyServerClient


@pytest.fixture
def server():
    srv = KeyServer(port=0).start_background()
    yield srv
    srv.shutdown()


def test_register_fetch_and_handshake(server):
    client = KeyServerClient(server.url)
    bob_id = new_identity()
    bob_rec, bob_bundle = publish_prekeys(bob_id, post_quantum=True)
    client.register("bob", bob_rec, bob_bundle)

    fetched = client.fetch_bundle("bob")
    assert fetched is not None and fetched.pqspk is not None

    alice, hello = Session.initiator(new_identity(), fetched, post_quantum=True)
    bob = Session.responder(bob_id, bob_rec, hello, post_quantum=True)
    assert bob.decrypt(alice.encrypt(b"discovered you")) == b"discovered you"


def test_unknown_user_returns_none(server):
    assert KeyServerClient(server.url).fetch_bundle("nobody") is None


def test_one_time_prekeys_are_not_reused(server):
    client = KeyServerClient(server.url)
    rec, bundle = publish_prekeys(new_identity(), num_one_time=3)
    client.register("carol", rec, bundle)
    opks = [client.fetch_bundle("carol").opk for _ in range(3)]
    assert all(o is not None for o in opks)
    assert len(set(opks)) == 3                     # each fetch consumed a distinct OPK
    assert client.fetch_bundle("carol").opk is None  # exhausted -> X3DH without OPK


def test_inbox_store_and_forward(server):
    client = KeyServerClient(server.url)
    client.send("dave", b"envelope-1")
    client.send("dave", b"envelope-2")
    assert client.poll("dave") == [b"envelope-1", b"envelope-2"]
    assert client.poll("dave") == []               # poll clears the inbox


def test_envelope_roundtrip():
    hs, wire = b"handshake-bytes", b"cipher-wire"
    assert _unpack_envelope(_pack_envelope(hs, wire)) == (hs, wire)
    assert _unpack_envelope(_pack_envelope(b"", wire)) == (b"", wire)


@pytest.mark.parametrize("pq", [False, True])
def test_cli_register_send_receive_roundtrip(server, tmp_path, capsys, pq):
    keyfile = str(tmp_path / "bob.json")
    common = ["--server", server.url]

    cmd_register(argparse.Namespace(server=server.url, name="bob", keyfile=keyfile, pq=pq))
    cmd_send(argparse.Namespace(server=server.url, to="bob", message="hello async world"))
    capsys.readouterr()  # clear
    cmd_receive(argparse.Namespace(server=server.url, name="bob", keyfile=keyfile))

    assert "hello async world" in capsys.readouterr().out
