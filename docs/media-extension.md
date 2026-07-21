# All-media-types extension

How to send an image, a voice note, a 4K video, or a 2 GB archive with the same
end-to-end guarantees as a text message — implemented in
[`doubleratchet/media.py`](../doubleratchet/media.py).

---

## 1. Why not just ratchet the bytes?

You *could* call `DoubleRatchet.encrypt(video_bytes)`. You shouldn't:

- **Message keys are single-use and small.** The ratchet is tuned for many
  little messages, not one huge one.
- **No streaming.** You'd have to buffer the whole file in RAM to encrypt or
  decrypt, and you couldn't start playback until the last byte arrived.
- **All-or-nothing integrity.** One flipped bit fails the entire multi-gigabyte
  AEAD; you can't localize or resume.
- **Storage asymmetry.** Media belongs on a cheap CDN, not inline in the
  low-latency message channel.

## 2. The attachment pattern (what Signal/WhatsApp actually do)

Split the job in two:

```mermaid
flowchart LR
    F["media bytes"] -->|"random media key + chunked AEAD"| B["encrypted blob"]
    B -->|upload| CDN[("untrusted CDN")]
    F --> M["MediaManifest\n(key, mime, size, digest)"]
    M -->|"through the ratchet (tiny, forward-secret)"| R["recipient"]
    CDN -->|download opaque blob| R
    R -->|"manifest.key + digest"| OUT["verified media"]
```

1. Generate a **random 32-byte media key** (independent of the ratchet).
2. Encrypt the blob **once** with a **chunked AEAD** under that key.
3. Upload the ciphertext blob to any dumb store — it's opaque.
4. Send only the small **`MediaManifest`** (media key + content type + size +
   whole-file digest) as an ordinary ratchet message. It inherits full forward
   secrecy; the big blob never touches the ratchet.

The recipient decrypts the manifest, downloads the blob, and decrypts +
verifies it.

## 3. The chunked AEAD

`encrypt_media` slices the plaintext into `chunk_size` pieces (default 64 KiB).
Each chunk gets its **own** key + nonce derived from the media key and the chunk
index, and is sealed with AES-256-GCM:

```python
key, nonce = HKDF(media_key, info=b"...media" + index)     # per-chunk
ct = AESGCM(key).encrypt(nonce, plaintext_chunk, ad=(index, total_chunks))
```

Two details matter:

- **Per-chunk keys** mean nonce reuse is impossible and a corrupt chunk only
  fails *that* chunk.
- **`ad = (index, total)`** binds each chunk to its position **and** the total
  count. This defeats **reordering** (swap two chunks → auth fails) and
  **truncation** (drop the last chunk → the count no longer matches, and the
  manifest's `size`/`digest` check fails too).

A whole-file **SHA-256 digest** in the manifest is a final end-to-end integrity
check across the reassembled plaintext.

## 4. Worked example

From [`examples/03_media_transfer.py`](../examples/03_media_transfer.py):

```python
manifest, blob = encrypt_media(photo, mime="image/jpeg", filename="beach.jpg")
# photo: 1,500,000 bytes -> encrypted blob 1,500,460 bytes in 23 chunks

cdn = {"beach.jpg": blob}                       # upload opaque ciphertext
header, ct = alice.encrypt(manifest.to_bytes()) # 255-byte ratchet message

got = MediaManifest.from_bytes(bob.decrypt(header, ct))
recovered = decrypt_media(got, cdn[got.filename])
assert recovered == photo                       # integrity + content verified
```

The overhead is ~20 bytes/chunk (a 16-byte GCM tag + 4-byte length frame), i.e.
`460` bytes on a 1.5 MB file across 23 chunks — negligible, and constant per
chunk regardless of total size.

## 5. Streaming large media

For files too big for RAM, `encrypt_media_stream` yields framed chunks lazily
from any iterable, so you can pipe straight from disk/socket to the network:

```python
for framed in encrypt_media_stream(read_in_64k(path), media_key=k, total=n):
    upload(framed)
```

Any content type works — the manifest's `mime` field is the only thing that
distinguishes `image/png` from `video/mp4` from `application/pdf`. The crypto is
byte-agnostic.

## 6. Guarantees & limits

- ✅ Confidentiality, integrity, reorder/truncation resistance, forward secrecy
  (via the ratcheted manifest key), streaming.
- ⚠️ **Size is not hidden** — pad the plaintext to a bucket if length metadata
  matters. The CDN also learns access patterns (mitigate with fetch tokens /
  padding), which is out of scope here.
