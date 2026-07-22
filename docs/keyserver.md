# The key server: finding peers and messaging them offline

X3DH's whole reason to exist is to let you message someone who is **offline**.
That needs infrastructure the cryptography alone doesn't provide: somewhere to
publish your prekey bundle so others can find it, and somewhere to drop a
message for a peer to pick up later. This is that server — small, readable, and
trusted with nothing secret. Code:
[`doubleratchet/keyserver.py`](../doubleratchet/keyserver.py),
[`keystore.py`](../doubleratchet/keystore.py).

---

## 1. What the server sees (and doesn't)

The server only ever handles **public** prekeys and **already-encrypted**
ciphertext. It never sees a private key, a shared secret, or a plaintext. It
does two jobs:

```mermaid
flowchart LR
    subgraph Server["key server (untrusted)"]
      DIR[(directory:\nname → bundle + OPKs)]
      INB[(inboxes:\nname → envelopes)]
    end
    Bob -->|register bundle| DIR
    Alice -->|fetch 'bob'| DIR
    Alice -->|send envelope to 'bob'| INB
    Bob -->|poll inbox| INB
```

- **Directory** — `register` a bundle under a name; `fetch` a peer's bundle by
  name, getting a **fresh one-time prekey** on each fetch (never the same one
  twice, as X3DH requires).
- **Inbox** — `send` an encrypted envelope to a name; `poll` to collect and
  clear your queue.

It's a stdlib `http.server` speaking JSON with hex-encoded binary — no
third-party dependencies.

## 2. One-time prekey handling

When a client registers, it uploads the bundle *without* an OPK plus the list of
OPK public keys separately. Each `fetch` pops one and injects it into the
returned bundle; when they run out, fetches return a bundle with no OPK and the
handshake proceeds without one (still secure, slightly weaker forward secrecy on
the first message). This mirrors how a real prekey server rations one-time keys.

## 3. Asynchronous delivery envelope

An inbox item is a small envelope: `handshake_len ‖ handshake ‖ ciphertext`. A
non-empty handshake means "new session — run the responder"; the recipient
completes X3DH/PQXDH from it and decrypts the ciphertext. This is what lets Bob
receive Alice's message having never been online at the same time as her.

## 4. Persisting keys across runs

For the responder to complete a handshake *later*, its private prekeys must
survive process exit. [`keystore.py`](../doubleratchet/keystore.py) saves the
identity + prekey record to a JSON keyfile. (It holds secret keys in plaintext
for legibility; a real client would encrypt it at rest.)

## 5. Try it

In-process, end to end — [`examples/10_key_server.py`](../examples/10_key_server.py):

```
key server: http://127.0.0.1:PORT
bob registered under the name 'bob' and went offline
alice discovered 'bob', ran PQXDH, and left a message in his inbox
bob comes online and reads: ping while you were away
```

Across terminals with the CLI:

```bash
dr-chat keyserver                                  # terminal 1
dr-chat register --name bob --keyfile bob.json     # terminal 2 (Bob)
dr-chat send --to bob --message "hi bob"           # terminal 3 (anyone)
dr-chat receive --name bob --keyfile bob.json      # terminal 2 (Bob) collects it
```

Or watch the whole flow in one process: `dr-chat directory-demo`.

## 6. Scope

A teaching server: no authentication (anyone can register any name or read any
inbox), no transport security (the ciphertext is already E2E-encrypted, but a
real deployment would still use TLS), no persistence or rate-limiting, and each
`send` starts a fresh session rather than continuing a stored conversation.
