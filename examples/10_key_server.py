"""Find a peer by name and message them while they're offline (key server).

Run: ``python examples/10_key_server.py``

A tiny directory + inbox server lets peers discover each other by name instead
of by host:port, and delivers messages store-and-forward — so the recipient
need not be online when you send.
"""
from doubleratchet import Session, new_identity, publish_prekeys
from doubleratchet.cli import _pack_envelope, _unpack_envelope
from doubleratchet.keyserver import KeyServer, KeyServerClient


def main() -> None:
    server = KeyServer(port=0).start_background()
    client = KeyServerClient(server.url)
    print(f"key server: {server.url}\n")

    # Bob registers his prekey bundle, then closes his laptop.
    bob_id = new_identity()
    bob_record, bob_bundle = publish_prekeys(bob_id, num_one_time=4, post_quantum=True)
    client.register("bob", bob_record, bob_bundle)
    print("bob registered under the name 'bob' and went offline")

    # Alice looks Bob up by name and sends — Bob is not online.
    bundle = client.fetch_bundle("bob")
    alice, handshake = Session.initiator(new_identity(), bundle, post_quantum=True)
    client.send("bob", _pack_envelope(handshake, alice.encrypt(b"ping while you were away")))
    print("alice discovered 'bob', ran PQXDH, and left a message in his inbox")

    # Bob comes back and collects it.
    (envelope,) = client.poll("bob")
    hs, wire = _unpack_envelope(envelope)
    bob = Session.responder(bob_id, bob_record, hs, post_quantum=True)
    print("bob comes online and reads:", bob.decrypt(wire).decode())

    server.shutdown()


if __name__ == "__main__":
    main()
