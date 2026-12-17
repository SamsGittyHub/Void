# Void Protocol Specification v5

**Status:** Draft, for review before implementation freeze (PRD §11 Phase 1
deliverable)
**Protocol identifier:** `void/v5/pqxdh/x25519+mlkem1024/ed25519+mldsa87` —
`v2` added message content framing (§13a); `v3` added call offer timestamps and
the busy signal (§13b); `v4` added attachments (§9, §13a, §13c) and video calls
(§13b); `v5` gave each conversation a new mailbox every day (§4.4), moved
collection to a circuit per mailbox (§9.1) and replaced padding frames with
cover deposits (§9.2) (D-048).

This document specifies the bytes on the wire. It is written so that an
independent implementation could be built from it, and so that a reviewer can
check the code against it line for line. Where the implementation and this
document disagree, that is a bug in one of them and the tests named at the end
of each section are what settle it.

---

## 1. Notation

- All integers are **big-endian**.
- `u8`, `u16`, `u32`, `u64` are unsigned integers of that width.
- `bytes16(x)` is a `u16` length followed by that many bytes.
- `bytes32(x)` is a `u32` length followed by that many bytes.
- `raw(x)` is a fixed-size field with no length prefix.
- `||` is concatenation.

**Encoding is unambiguous by construction.** There are no optional fields
encoded by absence: an absent value is an explicit presence byte plus a
zero-filled placeholder. This matters because the handshake transcript is a hash
over encoded values, and encoding ambiguity there is a signature-substitution
vulnerability.

---

## 2. Primitives

| Role | Algorithm | Standard |
|---|---|---|
| Hash | BLAKE3 | BLAKE3 spec |
| KDF (chains) | HKDF-SHA-256 | RFC 5869 |
| KDF (labelled) | BLAKE3 `derive_key` | BLAKE3 spec |
| AEAD (counter nonce) | ChaCha20-Poly1305 | RFC 8439 |
| AEAD (random nonce) | XChaCha20-Poly1305 | draft-irtf-cfrg-xchacha |
| Classical KEX | X25519 | RFC 7748 |
| PQ KEM | ML-KEM-1024 | FIPS 203 |
| Classical signature | Ed25519 | RFC 8032 |
| PQ signature | ML-DSA-87 | FIPS 204 |
| Password KDF | Argon2id | RFC 9106 |

### 2.1 KDF labels

Every derived key has a label that appears exactly once in the codebase
(`void_crypto::kdf::ALL_LABELS`, with a test that fails on collision). Labels
are versioned; a change in meaning bumps the label rather than reusing it.

```
void/v1/handshake/root          void/v1/ratchet/root
void/v1/handshake/chain         void/v1/ratchet/chain
void/v1/ratchet/message         void/v1/ratchet/header
void/v1/sealed-sender/envelope  void/v1/record/pad
void/v1/identity/fingerprint    void/v1/store/database
void/v1/store/row               void/v1/export/archive
void/v1/queue/address           void/v1/queue/auth
void/v1/push/wake-id            void/v1/invite/link
void/v1/invite/drop             void/v1/receipt/ref
```

### 2.2 Hybrid combination

Secrets are **length-prefixed before concatenation**, then fed to HKDF-Extract
with the transcript as salt:

```
concat_labeled(parts) = u16(count) || bytes32(part_0) || ... || bytes32(part_n)
PRK  = HKDF-Extract(salt = transcript, ikm = concat_labeled(secrets))
out  = HKDF-Expand(PRK, label, len)
```

Length prefixing is required: without it `["ab","c"]` and `["a","bc"]` hash
identically. `void_proto::wire::tests::labeled_concat_is_injective` pins this.

The result is secure if **either** input secret is secure. That is the whole
point of the hybrid: a break of X25519 or a break of ML-KEM alone yields
nothing.

---

## 3. Identity

An identity is three keypairs, generated on device, never transmitted to any
Void infrastructure (FR-ID-01, FR-ID-05).

```
IdentityPublic = raw(ed25519_public : 32)
              || bytes16(mldsa_public : 2592)
              || raw(x25519_public : 32)
```

A **hybrid signature** is both components, and verification requires **both** to
pass, evaluated without short-circuiting:

```
Signature = raw(ed25519_sig : 64) || bytes16(mldsa_sig : 4627)
```

Total encoded: 4,693 bytes. This is why signatures appear only at handshake and
key-change (D-002).

**Fingerprint** (FR-ID-03):

```
fingerprint = BLAKE3-derive_key("void/v1/identity/fingerprint", IdentityPublic)
```

Rendered as 16 proquint syllables, or 12 groups of 5 decimal digits.

*Tests:* `identity::tests::both_components_are_required` demonstrates that a
signature spliced from two identities verifies under neither.

---

## 4. Queues

A queue is a per-contact mailbox address. §2.4 of the PRD: *"No relay ever holds
an identifier that maps to Alice — only a set of unlinked queue IDs."*

```
retrieval_seed  = BLAKE3-keyed(secret, "void/v1/queue/auth"  || u32(generation))
signing_key     = Ed25519-from-seed(retrieval_seed)
queue_id        = BLAKE3-derive_key("void/v1/queue/address", signing_public)[0..16]
envelope_key    = BLAKE3-keyed(secret, "void/v1/sealed-sender/envelope" || u32(generation))
```

### 4.1 The two capabilities

| Capability | What it is | Who may hold it |
|---|---|---|
| Deposit | `(queue_id, envelope_key)` | anyone; published in prekey bundles |
| Retrieve | `signing_key` | the queue owner only |

They derive independently from the queue secret, so holding one yields nothing
about the other. `DepositKey` is a distinct type so the compiler enforces the
split.

### 4.2 Retrieval proof

Stateless and registry-free (D-011):

```
proof = Ed25519-Sign(signing_key, "void/v1/queue/retrieve" || challenge)
```

A relay verifies by recomputing `queue_id` from the presented public key,
checking it matches the queue addressed, and verifying the signature. **The
relay stores nothing.**

### 4.3 Rotation

```
next_secret = BLAKE3-derive_key("void/v1/queue/rotate", secret || u32(generation))
```

Both parties derive the same next queue without negotiation. The old id is not
computable from the new one, so a relay that has seen both cannot link them.

### 4.4 A mailbox per day (v5, D-048)

A session's two queues (§5.4, D-013) are not used directly. Each direction's
mailbox on UTC day `e` is a queue of its own:

```
e            = unix_seconds / 86400
day_secret   = BLAKE3-derive_key("void/v1/queue/epoch",
                                 secret || u32(generation) || u64(e))
day_queue    = QueueSecret(day_secret, generation 0)      // §4 from here on
```

A sender deposits into the mailbox for the day it deposits on; an item that
waited in the outbox past midnight is opened and sealed again for the new day.
A receiver collects today's mailbox; yesterday's until an hour after midnight;
tomorrow's in the last hour of today (clock skew either way); and, after time
away, every day since it last emptied one of that contact's mailboxes — at most
the relay's 14 — a few at a time, each until it is found empty after its day
ended. A day's id cannot be computed from another day's, so the relay sees each
conversation under a different, unlinkable id every day.

Cover mailboxes (§9.2) derive the same way from a random seed that never leaves
the device:

```
cover_secret = BLAKE3-derive_key("void/v1/queue/cover",
                                 seed || u64(e) || u32(index))   // index < 4
```

*Tests:* `queue::tests::a_days_mailbox_is_the_same_for_both_ends_and_unlinkable_to_the_next`,
`lanes::a_contacts_mailbox_changes_every_day_and_days_missed_are_caught_up`,
`lanes::a_message_queued_before_midnight_and_sent_after_still_arrives`,
`lanes::a_contact_whose_clock_runs_ahead_across_midnight_still_gets_through`.

---

## 5. Handshake

PQXDH-shaped. The responder publishes a bundle out of band; the initiator sends
one message and can send immediately after.

### 5.1 Prekey bundle

```
PrekeyBundle = bytes32(IdentityPublic)
            || raw(signed_prekey : 32)
            || u8(has_one_time) || raw(one_time_prekey : 32)   // zeroed if absent
            || bytes16(kem_prekey : 1568)
            || bytes32(Signature)
            || raw(queue_id : 16)
            || raw(queue_envelope_key : 32)
            || bytes16(relay_hint)
```

Signed body (context-separated):

```
body = bytes16("void/v1/prekey-bundle")
    || bytes16(PROTOCOL_ID)
    || bytes32(IdentityPublic)
    || raw(signed_prekey)
    || u8(has_one_time) || raw(one_time_prekey)
    || bytes16(kem_prekey)
    || raw(queue_id) || raw(queue_envelope_key)
    || bytes16(relay_hint)
```

**The envelope key is inside the signature.** Without that, an attacker who
substituted only the envelope key could read the first message while every other
field still verified.

`PrekeyBundle::verify` must be called before any secret is derived from a
bundle.

### 5.2 Secrets

```
DH1 = DH(IK_A_x, SPK_B)
DH2 = DH(EK_A,   IK_B_x)
DH3 = DH(EK_A,   SPK_B)
DH4 = DH(EK_A,   OPK_B)          // zeroes if no one-time prekey
(CT, SS) = ML-KEM-1024.Encaps(PQSPK_B)
```

### 5.3 Transcript

```
transcript = BLAKE3(
      bytes16(PROTOCOL_ID)
   || bytes32(IdentityPublic_initiator)
   || bytes32(IdentityPublic_responder)
   || raw(EK_A) || raw(SPK_B)
   || u8(has_one_time) || raw(OPK_B)
   || bytes16(PQSPK_B) || bytes16(CT))
```

### 5.4 Key derivation

```
material   = HKDF(salt = transcript,
                  ikm  = concat_labeled([DH1, DH2, DH3, DH4, SS]),
                  info = "void/v1/handshake/root",
                  len  = 64)
root_key   = material[0..32]
queue_seed = material[32..64]

queue_a2b  = BLAKE3-derive_key("void/v1/queue/initiator-to-responder", queue_seed)
queue_b2a  = BLAKE3-derive_key("void/v1/queue/responder-to-initiator", queue_seed)
```

Both parties derive both queues. Neither chooses one (D-013).

### 5.5 Initial message

```
InitialMessage = bytes32(IdentityPublic_initiator)
              || raw(ephemeral : 32)
              || bytes16(kem_ciphertext : 1568)
              || u8(used_one_time)
              || bytes32(Signature over "void/v1/initial-message" || transcript)
              || bytes32(first ratchet message)
```

Deposited into the bundle's published queue. Every subsequent message goes to
the derived steady-state queue.

The responder verifies the transcript signature **before** using the derived key
for anything — and consumes the bundle's prekey secrets only after the whole
initial message has verified and decrypted. The published queue's deposit key
is in every copy of the invitation, so anything arriving there is a candidate,
not a handshake (D-025).

### 5.6 Invitations

A bundle reaches the initiator inside an invitation (FR-DISC-01, FR-DISC-02):

```
InviteBody = bytes32(PrekeyBundle) || u64(expires_at) || bytes16(label)
invitation = raw(nonce : 24) || XChaCha20-Poly1305(key, nonce, aad = "void://c/", InviteBody)
```

`label` is at most 64 bytes, truncated on a UTF-8 character boundary. It is shown
to the initiator and is not an identity. Opening an invitation checks, in order:
decryption, decoding, the bundle's signature, and `expires_at`.

**Full link** — the invitation itself, about 14,600 characters:

```
void://c/<base32(invitation)>#<base32(key : 32)>
```

**Short link** — what the clients hand out, about 130 characters and one QR code:

```
void://i/<relay>#<base32(secret : 32)>

key        = HKDF(ikm = secret, salt = "", info = "void/v1/invite/link",  32)
drop_queue = QueueSecret(HKDF(ikm = secret, salt = "", info = "void/v1/invite/drop", 32), 0)
```

`relay` is the inviter's relay address, restricted to `[a-z0-9.:-]` and at most
255 characters. The inviter fragments `invitation` into records (§7), seals them
to `drop_queue` (§8), and deposits them through its ordinary constant-rate
outbox. The initiator derives the same `drop_queue` — including its retrieval
key, so holding the link is what authorises collecting — collects and
reassembles the records, and opens the result under `key` exactly as a full
link would be opened.

In both forms every secret is after `#`: a server, a log, or a `Referer` header
that sees the rest learns nothing it can decrypt. The relay holds only the
ciphertext a full link would have carried, and it deletes each record as it
hands it over, so a short invitation is collected once.

*Tests:* `invite::tests::a_short_invite_link_fits_one_qr_code`,
`invite::tests::a_short_invite_opens_the_invitation_it_parked`,
`invite::tests::a_multibyte_label_truncates_without_panicking`, and
`an_invite_polled_while_it_is_still_arriving_completes` in
`void-client/tests/end_to_end.rs`.

---

## 6. Ratchet

Signal's Double Ratchet with the asymmetric step performed by both X25519 and
ML-KEM-1024.

### 6.1 Header

```
Header = raw(dh_public : 32)
      || u32(kem_epoch)
      || u32(kem_target_epoch)
      || bytes16(kem_encaps_key)     // empty, or exactly 1568
      || bytes16(kem_ciphertext)     // empty, or exactly 1568
      || u32(previous_chain_len)
      || u32(message_number)
```

The two KEM fields are either both absent or both present at their exact sizes.
A header with one but not the other is malformed.

Header size: **56 bytes** without a KEM step, **3,192 bytes** with one.

### 6.2 Symmetric step (every message)

```
next_chain_key = BLAKE3-keyed(chain_key, "void/v1/ratchet/chain")
message_key    = BLAKE3-keyed(chain_key, "void/v1/ratchet/message")
```

Forward secrecy comes from here: the old chain key is overwritten and the
function is one-way.

### 6.3 Asymmetric step

On a direction change. With a KEM step every `KEM_RATCHET_INTERVAL` = 4 steps
(D-005):

```
dh_secret = DH(new_dh_self, dh_remote)

with KEM:     combined = concat_labeled([dh_secret, kem_secret])
without KEM:  combined = concat_labeled([dh_secret])

(root_key, chain_key) = HKDF-Expand(
    HKDF-Extract(salt = root_key, ikm = combined),
    "void/v1/ratchet/root", 64)
```

KEM material is repeated in **every header of the chain in which the step
occurred**, so losing any one message of that chain does not kill the session.
`kem_target_epoch` names which of the recipient's KEM generations was
encapsulated to; one previous generation is retained.

### 6.4 Encryption

```
aad        = Header (encoded)
nonce      = 4 zero bytes || u64(message_number)
ciphertext = ChaCha20-Poly1305(message_key, nonce, aad, plaintext)
```

Nonce uniqueness follows from the chain key never being reused.

### 6.5 Bounds

`MAX_SKIP` = 1000 keys derivable from one header; `MAX_SKIPPED_STORED` = 2000
retained overall. Exceeding either is an error, never a silent truncation. Both
bounds are checked against what is already stored *plus* what the message being
processed has derived so far, so one header cannot exceed the total by
splitting its demand across the two skips a receive performs.

### 6.5.1 Receive is atomic

A message that does not authenticate changes **nothing**: not the root key, not
either chain key, not a counter, not one entry of the skipped-key map. A
receiver computes the whole step — skipped keys, the asymmetric step, the
message key — and commits it only after the AEAD tag verifies.

This is not an optimisation, and it is the requirement most easily missed by an
implementation that mutates as it parses. Deposits are unauthenticated by
design (§8), so anyone who can reach a queue can present a header, and a relay
holds every record it ever accepted. A record from a chain the receiver has
already left carries a ratchet public key the receiver no longer holds — which
is indistinguishable from a chain beginning. A receiver that steps before it
verifies will therefore ratchet its root key to a value the peer will never
derive, on demand, at zero cost to the attacker, and the session is dead
permanently. The same applies in miniature to a stored skipped key: it must be
removed when its message opens, never when a message merely claims it.

`Ratchet::stage` takes `&self` and `Ratchet::commit` is unreachable except
through a successful open, which is this rule expressed in the type system
rather than in a comment (D-021).

*Tests:* `ratchet::tests::a_kem_step_survives_losing_the_first_message_of_its_chain`,
`ratchet::tests::replay_is_rejected`,
`ratchet::tests::tampering_is_detected_everywhere`,
`ratchet::tests::a_failed_decrypt_leaves_no_trace_in_the_state`,
`ratchet::tests::a_relay_replaying_an_old_chain_cannot_kill_the_session`,
`ratchet::tests::a_forgery_cannot_destroy_a_stored_skipped_key`.

### 6.6 Serialized state (persistence)

`Ratchet::serialize` / `Ratchet::deserialize` (FR-STOR-01) cover everything
needed to resume a session, including the skipped-key map — losing it on
restart would silently reopen a forward-secrecy gap the ratchet had already
closed. This is raw key material with no encryption of its own; the caller
(`void-client`'s engine, via `void-store`) is responsible for writing it only
inside an already-encrypted-at-rest record.

```
RatchetState = u8(version)                    // = 1
            || raw(root_key : 32)
            || raw(dh_self_secret : 32)        // public is re-derived on load
            || Optional32(dh_remote)

            || KemSelf(kem_self)
            || u8(has_kem_self_prev) || KemSelf(kem_self_prev)?

            || u8(has_kem_remote_encaps) || bytes16(kem_remote_encaps)?
            || u32(kem_remote_epoch)

            || u8(has_kem_pending)
            || ( u32(epoch) || u32(target_epoch)
                 || bytes16(encaps) || bytes16(ciphertext) )?

            || u32(dh_steps_since_kem)
            || Optional32(chain_send)
            || Optional32(chain_recv)

            || u32(n_send)
            || u32(n_recv)
            || u32(previous_chain_len)
            || u8(pending_step)

            || u32(skipped_count)
            || ( raw(ratchet_public : 32) || u32(message_number) || raw(message_key : 32) ){skipped_count}

KemSelf     = u32(epoch) || bytes16(encaps_key) || bytes16(decaps_key)
Optional32  = u8(present) || raw(value : 32)?
```

The skipped-entry list is written in the `BTreeMap` iteration order of
`(ratchet_public, message_number)`, which is deterministic, so re-serializing
a freshly deserialized ratchet is byte-for-byte identical to the original —
the round trip is exact, not merely equivalent.

`version` is checked on load; a mismatch is treated as malformed rather than
partially parsed. `skipped_count` is bounded by `MAX_SKIPPED_STORED` before
any allocation, for the same reason every other length-prefixed field in this
protocol is bounded before use.

*Tests:* `ratchet::tests::serialize_deserialize_is_byte_stable`,
`ratchet::tests::ratchet_state_roundtrips_and_conversation_continues_after_restore`,
`ratchet::tests::a_restored_ratchet_still_rejects_replays_and_keeps_its_skipped_keys`,
`ratchet::tests::deserialize_rejects_truncated_or_wrong_version_state`.

---

## 7. Records

Fixed size, always (FR-MSG-02).

```
RECORD_SIZE = 1024
Record = u8(kind) || u64(message_id) || u16(index) || u16(count)
      || u16(body_len) || raw(body) || raw(random padding)
```

`kind`: 1 = payload, 2 = dummy. Body capacity is 1,009 bytes.

**Padding is random, not zero.** Zero padding is compressible and
distinguishable after any transform that leaks entropy.

The size followed from NFR-PERF-03's 50 MB/month budget at one record every
five seconds. D-040 raised the rate to one record per `PAD_INTERVAL_MS` =
1,000 ms while connected, for speed, which that budget no longer covers. A 4 KB
record would be four times as much again, which is why ratchet steps still
fragment.

**Reassembly is bounded and evicts.** A receiver holds at most `max_messages`
incomplete messages and drops the least recently touched one to make room. It
must not treat a full buffer as an error: fragments go missing for ordinary
reasons — a record expiring off the relay, a queue rotating mid-message — and a
receiver that fails instead of evicting can be stopped permanently by anything
that strands enough partial messages, including a relay redelivering one
fragment of an old one (D-022). A record that will not reassemble is discarded
on the same terms as one that will not open.

*Tests:* `record::tests::cover_traffic_budget_matches_the_prd`,
`record::tests::padding_is_not_constant`,
`record::tests::a_flood_of_stalled_messages_does_not_block_a_real_one`,
`record::tests::eviction_takes_the_stalest_message_not_an_arriving_one`.

---

## 8. Sealed deposits

```
sealed  = raw(nonce : 24) || XChaCha20-Poly1305(envelope_key, nonce, aad = queue_id, Record)
Deposit = raw(queue_id : 16) || bytes32(sealed : 1064)
```

**There is no sender field.** Void's delivery address is per-contact-pair, so
the recipient already knows who owns the queue and there is nothing to encode.
The cheapest way to not leak a sender is to never have a field for one.

The queue id is authenticated as associated data, so a relay cannot move a
sealed record from one queue to another and have it open.

---

## 9. Client ↔ relay

Every frame is exactly **2,048 bytes**, padded with random bytes.

```
Frame = u8(type) || u8(0) || u16(0) || u32(body_len) || raw(body) || raw(padding)
```

| Type | Direction | Body |
|---|---|---|
| 1 Deposit | C→R | `Deposit` |
| 2 Challenge | C→R | `raw(queue_id : 16)` |
| 3 ChallengeReply | R→C | `raw(challenge : 32)` |
| 4 Retrieve | C→R | `queue_id \|\| challenge \|\| retrieval_public \|\| proof` |
| 5 Delivery | R→C | `bytes32(sealed) \|\| u32(remaining)` |
| 6 Ack | R→C | empty |
| 7 Refuse | R→C | empty |
| 8 Padding | both | random |
| 9 WakeRegister | C→R | `WakeRegistration` |
| 10 BlobPut | C→R | `raw(token : 32) \|\| u32(index) \|\| u32(count) \|\| raw(sealed_chunk : 2000)` |
| 11 BlobGet | C→R | `raw(token : 32) \|\| u32(index)` |
| 12 BlobChunk | R→C | `raw(sealed_chunk : 2000)` |
| 13 BlobDelete | C→R | `raw(token : 32)` |
| 14 Collect | C→R | `queue_id \|\| challenge \|\| retrieval_public \|\| proof \|\| raw(ack : 32) [\|\| u8(1)]` |
| 15 DepositWake | C→R | `u8(wake_kind) \|\| Deposit` (§10) |

**Collect** (D-037) is Retrieve with an acknowledgement. The relay checks the
challenge and proof exactly as for Retrieve; then, if `ack` equals
`record_digest` of the record at the head of the queue, it deletes that
record; then it answers with the record now at the head — **without deleting
it** — and how many wait behind it. `ack` of all zeros acknowledges nothing,
and an `ack` that matches nothing is ignored, so repeating a request whose
answer was lost is harmless. A client processes each record, and has written
what it must keep to disk, before the request that acknowledges it goes out;
a record whose answer is lost on the way is delivered again, not lost, and a
client recognises one it has already processed by its digest.

```
record_digest = BLAKE3("void/v1/relay/collect-ack" || sealed)
```

Retrieve (type 4) still deletes as it delivers, for clients from before
Collect. A v5 client collects only with `Collect`, and so needs a relay that
has it (every relay since D-037); a v4 client fell back to `Retrieve` when a
relay refused its first `Collect`.

**The next challenge (v5).** A `Collect` that ends with the byte `1` asks for a
fresh challenge for the same queue, issued only after its proof verified, and
the `Delivery` answering it ends with `raw(next_challenge : 32)`. The next
collection from that queue can then skip the `Challenge` round trip. Without
the byte, both frames are exactly as before.

**Refusals carry no reason.** A relay distinguishing "bad proof" from "unknown
queue" from "rate limited" is an oracle for probing which queues exist.

**An empty queue returns a Delivery with an empty body**, not a Refuse — same
type, same size, so "nothing waiting" is not observable.

**Blob frames** (types 10–13) carry attachments (§13c). `BlobPut` is answered
with Ack or Refuse, `BlobGet` with BlobChunk or Refuse, and `BlobDelete` always
with Ack, whether or not there was anything to delete, so the answer says
nothing about what the relay held. A blob that does not exist and a chunk that
has not arrived are refused alike. `BlobPut` fills a frame body exactly:
`CHUNK_LEN` was chosen so that it does. A client sends blob frames on a stream
of their own, over a Tor circuit isolated from its messaging stream, never
interleaved with deposits and retrievals.

---

### 9.1 A circuit per mailbox (v5, D-048)

A client collects each queue it reads — each contact's day mailboxes, a
standby's, an invitation's intro queue, an opened invitation's drop queue,
its own cover mailboxes — over a *lane*: a stream of its own, over Tor
circuits shared with no other stream (Arti's isolated client), polled at
random intervals drawn independently for each lane (2–12 s for a contact,
0.5–4 s while an invitation is in progress, 3–15 s for cover). A lane never
names a second queue. The stream that deposits (§9.2) never collects. So the
relay sees, per circuit, one anonymous queue being collected now and then —
not a client's set of queues in one burst, and not which circuit deposits for
whom it collects.

### 9.2 One deposit a second, real or cover (v5, D-048)

The deposit stream carries exactly one `Deposit` per `PAD_INTERVAL_MS` while
connected. With nothing waiting, the slot's deposit is a sealed dummy record
(§7, kind 2) into one of the client's own four cover mailboxes for the day,
chosen at random, which the client collects back over their lanes like any
other queue. A v5 client sends no `Padding` frames: the relay cannot tell a
cover deposit from a real one when it arrives, and both are later collected.
What it can still do is count: a cover mailbox receives several hundred
deposits a day from one stream, a contact's far fewer (D-048 says what that
leaves).

## 10. Push wake (D-052)

An iPhone suspends Void soon after it leaves the screen, so on iOS the relay
wakes it through Apple's push service. Android does not use push: Void stays
connected in a foreground service instead.

**Registration** (frame 9, `WakeRegister`, answered with Ack or Refuse):

```
PushRegistration = u8(version = 2) || u8(flags)
                 || bytes16(alert_token) || bytes16(voip_token)
                 || u8(n) || n × Claim                       -- n ≤ 16
Claim            = raw(retrieval_public : 32) || raw(proof : 64)
proof            = Ed25519-Sign(queue retrieval key, "void/v1/push/claim"
                     || bytes16(alert_token) || bytes16(voip_token))
flags            = 0x01 production APNs (else sandbox)
                 | 0x02 replace: forget every queue this alert token had
```

Each queue is **claimed**, as it is collected (§4.2): the relay recomputes
its id from `retrieval_public` and verifies the signature, and refuses the
whole frame if any claim fails. So only a queue's owner can have a phone
woken for it — a contact, who knows the queue's id because they deposit
there, cannot move it to their own phone — and a claim signed for one
phone's tokens is refused with another's. The relay still stores no key.

A phone registers every queue it reads for the next `REGISTER_DAYS_AHEAD` (7)
days — each contact's day mailboxes (§4.4), standbys, and its invitations'
intro queues — as one *replace* frame followed by adding frames. It registers
again whenever that set changes, and every 6 hours. A relay keeps a
registration `REGISTRATION_TTL_SECONDS` (8 days) and forgets a token Apple
reports as gone. A queue belongs to at most one token; the latest claim wins.
Tokens are at most `MAX_TOKEN_LEN` (200) bytes; the alert token must not be
empty, the VoIP token may be.

**Wake hints** (frame 15, `DepositWake`): a deposit worth telling the reader
about goes as `u8(kind) || Deposit`, `kind` 1 for a message and 2 for a call
offer; receipts, confirmations, profile pictures, call answers and ends go
as a plain `Deposit` and wake nobody. **Cover carries hints too:** one cover
deposit in 12 is sent with `kind` 1 and one in 600 with `kind` 2, into the
client's own cover mailboxes, which are never registered — so a hint does
not mark a deposit as real, and nobody is woken by cover. The
relay stores the deposit exactly as for frame 1. If its queue is registered,
it pushes:

- a message: an alert reading "New message", after a random delay of up to
  `MAX_MESSAGE_PUSH_DELAY_SECONDS` (5), collapsing earlier unread ones;
- a call: a VoIP push at once, which the phone must turn into a ringing
  CallKit call; with no VoIP token, an "Incoming call" alert.

A push carries no sender, no text and no queue. The phone fetches and
decrypts what arrived over Tor, as always.

**What this costs.** The relay learns which queues belong to one phone for a
week ahead, undoing for registered phones the unlinkability §4.4 otherwise
gives. A hinted deposit into a *registered* queue is a real message or call;
anywhere else, a hint is as likely cover. Apple
learns when the phone is woken. Push is on for every iPhone (the owner's
decision, D-052); the app's notification settings say what it costs.

---

## 11. Signature semantics

Ed25519 verification here is **cofactorless** — the re-derived `R` encoding is
compared against the supplied one — and a non-canonically-reduced `s` is
rejected. That combination matches ref10 and the majority of deployed verifiers.

Void relies on neither signature uniqueness nor batch-verification equivalence,
so the known divergences between verifier definitions do not affect any Void
security property.

---

## 12. Storage

```
file   = header || record*
header = magic(8) || u16(version) || u32(m_cost) || u32(t_cost) || u32(lanes)
      || u32(0) || raw(salt : 16) || bytes32(wrapped_dek)
record = u64(id) || u8(kind) || u64(expires_at) || u32(len)
      || raw(nonce : 24) || sealed(len + 16)
```

Per-record key: `BLAKE3-keyed(dek, "void/v1/store/row" || u64(id))`.

Record AAD: **the full header** `|| u64(id) || u8(kind) || u64(expires_at)`.
Binding the header in means any edit to the KDF parameters or the wrapped key
invalidates every record, rather than being silently accepted.

The header is plaintext by design. FR-STOR-05 does not ask us to hide that a
Void database exists, and PRD §7.4.1 explains at length why pretending otherwise
is worse than useless.

---

## 13. Export archive

```
header  = "VOIDEXP\x01" || u16(version) || u32(m_cost) || u32(t_cost)
       || u32(lanes) || raw(salt : 16) || raw(nonce : 24)
archive = header || XChaCha20-Poly1305(key, nonce, aad = header, payload)
```

Key: Argon2id at 256 MiB / 4 passes / 4 lanes.

The header is authenticated, so the cost parameters cannot be downgraded by an
attacker who can edit the file — and an archive claiming less than 8 MiB is
refused outright.

The payload stores identity **seeds** (3 × 32 bytes), not expanded keys: an
ML-DSA secret key is 4,896 bytes and its seed is 32.

---

## 13a. Message content framing

Every ratchet plaintext carries a kind byte before its body:

```
plaintext = u8(kind) || body
kind 1 = Text         body = UTF-8
kind 2 = Call         body = CallSignal (§13b)
kind 3 = Attachment   body = Attachment (§13c)
kind 4 = Group        body = GroupMessage (§13d)
kind 5 = Confirm      body = empty
kind 6 = Profile      body = u8(0)                    -- picture removed
                           | u8(1) || Attachment      -- the picture (§13c)
kind 7 = Timer        body = u8(code)                 -- disappearing timer (D-047)
kind 8 = Receipt      body = Receipt                  -- below (D-051)
```

**Receipt** (D-051) says which of the receiver's messages reached their phone,
or were on screen:

```
Receipt = u8(kind) || u8(n) || n × raw(ref : 16)      -- 1 ≤ n ≤ 32
kind    = 1 delivered | 2 read
ref     = BLAKE3("void/v1/receipt/ref" || ratchet_message)[0..16]
```

`ratchet_message` is the whole ratchet message that carried the text or
attachment (after reassembly), which both ends hold byte for byte; nothing is
added to the message to name it. A delivered receipt goes out when a message
is collected; a read receipt when it is shown, and only when the reader's
`read_receipts` setting is on — and a reader with it off does not show the
contact's read receipts either. A group message gets no receipts. A client
from before kind 8 drops a receipt, as for Confirm.

**Confirm** (D-038) says "I have this session, and it is the one I send on."
Whoever accepts a handshake sends one at once, so the side that scanned learns
it is connected; and when two sessions with one contact are in play, each end
sends one on the session it settles on. It is never shown. A client from
before it cannot decode it and drops it, which is all it needs to do.

**Profile** (D-042) is the sender's profile picture, by reference like any
file: the platform seals and uploads it, and what goes through each contact's
ratchet is the `Attachment`. One upload serves every contact, so a recipient
fetches it and never deletes it from the relay; the relay expires it as it
does any blob. It is never stored as a message. Each end keeps the references
it holds as `Kind::Profile` (11) records: its own, sent again to each contact
made later, and each contact's. A client from before it drops it, as for
Confirm, and shows the initials it always showed.

An unknown kind is an error, never a silent drop — a message a client cannot
read must not look to the sender like delivery.

The kind is **inside** the ratchet ciphertext, not in the record header. Putting
a content type where fragmentation could see it would tell the relay which of
your messages are calls; here, a call offer and a greeting are identical on the
wire in size and in every observable field.

This framing is why `PROTOCOL_ID` is `v2`. It changes no key derivation, but a
v1 and a v2 client would decrypt each other successfully and then misread every
message, so the handshake must fail instead.

Kind 3 is half of why it is now `v4`: a `v3` client cannot read an attachment,
so a `v3` and a `v4` client must not be able to complete a handshake at all.
The offer's flags byte (§13b) is the other half.

Kind 4 did not change `PROTOCOL_ID`. It adds a message type and changes nothing
an existing one means, so a `v4` client without it only fails to read group
messages — which it reports as unreadable, the rule above — and still reads
everything else. No `v4` build without it was released beyond test devices.

---

## 13b. Calls (D-024)

Two channels with opposite requirements, carried differently.

**Signalling** is an ordinary encrypted message (§13a, kind 2):

```
CallSignal = u8(1) || raw(call_id : 16) || bytes16(onion_address)
           || u16(port) || raw(media_secret : 32)
           || u64(sent_at) || u8(flags)                 -- Offer
           = u8(2) || raw(call_id : 16) || u8(accepted) -- Answer
           = u8(3) || raw(call_id : 16) || u8(reason)   -- End
           = u8(4) || raw(call_id : 16) || u8(n)
             || n × (raw(fingerprint : 32) || bytes16(name))  -- Roster

flags      = bit 0: video call | bit 1: group call (D-053);
             every other bit must be zero
reason     = 1 hung up | 2 declined | 3 missed | 4 failed | 5 busy
```

`sent_at` is Unix seconds by the caller's clock, inside the ciphertext. An offer
with an unknown flag bit is refused, not read as a voice call. A signal naming
a `call_id` other than the call in progress with that contact is ignored, so a
late `End` from a finished call cannot tear down the next one.

**Timing.** Offers wait in the mailbox like any message, so the receiver judges
each one on arrival:

- An offer more than `OFFER_MAX_AGE_SECONDS` (120) old by the receiver's clock
  is reported as a missed call and never rings. The allowance is wide because
  an offer can be four records long (a ratchet step with ML-KEM material,
  D-005) and so take over a minute to arrive, and because the age is measured
  across two clocks.
- An offer that arrives during any other call is answered with `End(busy)`
  and reported as missed.
- The callee rings for `RING_TIMEOUT_SECONDS` (60) from arrival, then sends
  `End(missed)`. The caller gives up after `CALLER_TIMEOUT_SECONDS` (180, the
  two added) if nothing has come back, and sends `End(missed)` too — a backstop
  for a callee who went offline mid-ring.
- Call signals go ahead of queued message fragments in the outbox and are never
  written to disk. They still leave one record per emission slot: priority
  changes which record fills a slot, never when a slot happens.

**Connecting.** The caller starts accepting on its service as soon as the offer
is queued. The callee dials when the user answers, and also sends `Answer`;
whichever reaches the caller first ends the ring, and in practice that is the
callee's first authenticated media frame, which only the holder of
`media_secret` can produce. So connecting costs one mailbox delay, not two. The
service accepts streams only for `CALL_PORT` and refuses any other.

**Media** is a direct connection over paired ephemeral onion services and never
touches the relay. The caller publishes; the callee dials. That direction is
chosen so the descriptor upload overlaps the peer's retrieval delay rather than
adding to it, and so declining a call leaves nothing published anywhere.

```
k_c2e   = KDF("void/v1/call/media/c2e", media_secret)
k_e2c   = KDF("void/v1/call/media/e2c", media_secret)
frame   = u32(seq) || AEAD(k_dir, nonce = seq, aad = call_id,
                           u16(len) || audio || padding)
MEDIA_PAYLOAD_LEN = 120, fixed
```

Directional keys are required, not stylistic: both ends begin at sequence zero,
so one shared key would collide nonces on the first frame.

`media_secret` travels only inside a ratchet-encrypted offer. The onion address
authenticates the *service* (a v3 address is an Ed25519 public key) but says
nothing about whose service it is; that comes from the offer having arrived
through a channel only the contact can write to. A compromised onion service
therefore carries media it cannot read.

**Constant bitrate, no voice-activity detection.** Every frame is padded to one
size and emitted on a fixed cadence whether or not anyone is speaking. Packet
sizes that track speech leak phonetics, which is a published attack rather than
a theoretical one.

**Replay and reordering.** A frame at or below the highest sequence already
opened is refused. Voice tolerates loss but not reordering into the past: a
late frame played anyway is a syllable out of order, and a replayed one is a
repeated syllable.

**Frames stay whole.** Frames carry no framing of their own, so a reader or
writer that abandoned one halfway would misalign every later frame, and each
would fail to authenticate for the rest of the call. A receive that times out
mid-frame keeps what it has and resumes; a send finishes a partly written frame
before starting the next, and drops new frames rather than queue behind a
stalled circuit, since late audio is only delay.

**Video calls (D-033)** are the same call with a bigger frame. The offer's
video flag fixes the frame size for the whole call, at both ends:

```
voice frame = u32(seq) || AEAD(k_dir, nonce = seq, aad = call_id,
                              u16(len) || audio || padding)            -- 142 bytes
video frame = u32(seq) || AEAD(k_dir, nonce = seq, aad = call_id,
                              u16(len) || audio || padding             -- 120 + 2
                              || u16(vlen) || slice || padding)        -- 560 + 2
                                                                       -- 704 bytes
```

Audio is padded to `MEDIA_PAYLOAD_LEN` and the slice to `VIDEO_SLICE_LEN`
inside the encryption, so a frame is one size whatever either carries: about
282 kbit/s each way, against a voice call's 57. Video does not get packets of
its own, because an encoder's output tracks motion the way a variable-bitrate
voice codec tracks speech.

A slice carries a piece of one encoded video *unit* (a frame of video), and the
sender's state:

```
slice = u8(sflags) || u16(unit_seq) || u32(offset) || raw(unit_bytes)
      | u8(sflags) || raw(zeros : 6)                    -- nothing to send

sflags = 0x01 has data | 0x02 wants a keyframe | 0x04 camera off
unit   = u8(uflags) || u32(timestamp_ms) || u32(len) || raw(data : len)
uflags = 0x01 keyframe | bits 1–2: quarter turns clockwise to display upright
```

A unit is cut into slices in order, `offset` counting bytes of the encoded unit
(header included), and is complete when `9 + len` bytes have arrived. `data` is
opaque to the protocol; the apps carry H.264 in Annex B form with the sequence
and picture parameter sets before every keyframe, so a receiver can begin at
any keyframe. Anything malformed in a slice (a flag bit not listed, a unit over
512 KiB, a piece that does not continue the unit in progress) is treated as
loss, never as an error that could end the call.

Loss is handled by the sequence numbers the frames already carry. Any gap
discards the unit in progress and every unit after it until a keyframe arrives,
and while it waits the receiver sets *wants a keyframe* in its own slices. The
sender makes one unless one is queued, in flight, or finished less than
`KEYFRAME_HOLDOFF_SLICES` (one second) ago, so two ends cannot ask each other
into a loop. A sender more than a second of slices behind drops delta frames
and makes the next one a keyframe. *Camera off* is a flag inside the
encryption: the other end shows a placeholder rather than a frozen picture,
and the frame on the wire is unchanged.

**Turning video on in a voice call (D-041).** Every frame, voice or video, can
carry a control byte in the last byte of its audio area — whenever the audio is
at most `MEDIA_PAYLOAD_LEN − 1` bytes, which the 16 kbit/s CBR voice codec
always is. A receiver reads it only when the audio leaves it free; a receiver
from before it reads the audio's length and ignores the padding, so to it the
byte is invisible rather than malformed.

```
control = 0x01 can switch       -- on every frame a client that knows this sends
        | 0x02 switch to video  -- "my next frame is video-call size"
        | 0x04 wants a keyframe -- for an end whose own frames have no slices
```

Each direction is a stream of its own. To turn its camera on in a voice call,
an end sets *switch to video* on its next frame with room for it, once the
other end's frames have said *can switch*; the frame after the one that
carried it — once that one is on its way — is a video frame, and so is every
frame after it in that direction. The receiver opens video frames from the
frame after the one carrying the flag. Frames are written whole and in order
(the writer drops whole frames before writing, never part of one), so both
ends change at the same frame. There is no switch back: as in any video call,
turning the camera off afterwards empties the slices and leaves the frame its
size. A client that never says *can switch* is never sent a switch, and its
calls stay voice calls.

*Tests:* `call::tests::*` and `video::tests::*` in `void-proto`,
`call::tests::*` in `void-tor`, and the call tests in
`void-client/tests/end_to_end.rs` (see D-028, D-033).

**Measured cost.** `experiments/onion-call/RESULTS.md`: 0% loss over 4,500
packets, round-trip p50 376–528 ms, p95 635–1112 ms, mouth-to-ear 470–870 ms.
ITU-T G.114 puts interactive conversation's limit at 400 ms, so a call works for
turn-taking and not for interruption. The interface states the delay rather than
designing around it.

**What a call costs the user, and what it does not.** Media is Tor in both
directions, so neither end learns the other's IP address and neither does the
relay. Two things do change relative to messaging, and `CALL_DISCLOSURE`
(shown before connecting, in both directions) names both: the peer learns you
are online *now*, which the mailbox model otherwise hides; and a call is a
sustained stream where messaging is one fixed-size record every
`PAD_INTERVAL_MS` regardless of activity, which is a materially better
correlation target. Any claim that a call exposes location would be false and is
asserted against in `the_call_disclosure_says_what_is_true_and_not_what_is_not`.

---

### 13b.1 Group calls (D-053)

A group call is a star: the person who placed it is the **host**, and everyone
else has an ordinary one-to-one call with the host — its own offer, onion
service, `call_id` and `media_secret`. Nobody on a group call connects to
anyone but the host, and nobody learns another's onion address.

- The host adds someone by sending them an offer with the group bit set, and
  sets it on every leg it already has. Only the side that placed every call it
  is on can add; a callee cannot.
- **Caps.** `MAX_GROUP_VOICE` (8) people on a voice call and `MAX_GROUP_VIDEO`
  (4) on a video call, the host included. An add beyond it is refused before
  anything is sent.
- **Roster.** Whenever someone joins or leaves, the host sends each connected
  leg a `Roster` naming the *others* — fingerprint and the host's own name for
  them, at most `MAX_ROSTER_NAME_LEN` (64) bytes, at most 7 entries. A client
  shows its own name for a fingerprint it knows. A roster from anyone but the
  host of the call it names is ignored.
- **Audio.** The host decodes every leg, and for each leg encodes one stream:
  its own microphone mixed with every other leg — never the listener's own
  voice back. Frames keep the media framing of a two-person call, so a leg is
  indistinguishable on the wire from a one-to-one call.
- **Video** is speaker view. The host forwards to each leg the coded units of
  whoever is loudest (or its own camera), switching a leg's source only at a
  keyframe, and asks for one when it switches. Units are forwarded, not
  re-encoded.
- **Leaving.** When a leg ends, the others continue. When the host hangs up,
  every leg ends. If the first person called leaves, the host carries on with
  the rest.

The host carries everyone's media and sees who is on the call, as each
participant does through the roster. Media between the host and each leg is
encrypted end to end as before; the host necessarily hears and sees all of it.

---

## 13c. Attachments (D-032)

A file does not travel as a message: the messaging lane carries one record per
`PAD_INTERVAL_MS`, about a kilobyte a second. Its bytes are sealed under a key
made for that file and parked on the relay as a *blob*; what travels through
the ratchet is a pointer to it, content kind 3 (§13a).

**Secrets.** Each file gets a fresh random 32-byte `token`, which addresses the
blob, and a fresh random 32-byte `key`, which opens it. Both leave the sender's
phone only inside the ratchet.

```
blob_id     = BLAKE3-derive_key("void/v1/attachment/blob-id", token)[0..16]
data_chunks = max(1, ceil(size / CHUNK_LEN))
count       = padme(max(data_chunks, MIN_CHUNKS))
chunk_i     = file[i·CHUNK_LEN ..][..CHUNK_LEN], zero-filled to CHUNK_LEN
              (all zeros for i ≥ data_chunks)
sealed_i    = AEAD(key, nonce = i, aad = blob_id || u32(i) || u32(count), chunk_i)
```

Every sealed chunk is `SEALED_CHUNK_LEN` bytes. The associated data binds each
chunk to its place and to its blob, so a relay cannot reorder, drop, swap or
truncate chunks, or splice two blobs, without the recipient noticing. Each
`(key, nonce)` pair is used once: a file sent twice gets a new key.

`padme(n)` (Nikitin et al., PETS 2019) is `n` for `n ≤ 2`; otherwise, with
`E = floor(log2 n)` and `S = floor(log2 E) + 1`, it is `n` rounded up to a
multiple of `2^(E − S)`. It leaks O(log log n) bits of the size and costs at
most about 12%; with the floor of `MIN_CHUNKS`, every file up to 15,872 bytes
has the same count.

**The pointer:**

```
Attachment = raw(token : 32) || raw(key : 32) || u64(size) || u32(count)
          || bytes16(name) || bytes16(mime) || u16(width) || u16(height)
          || bytes16(caption)
```

`size` is at most `MAX_ATTACHMENT_BYTES`; `count` must hold `size` (at least
`data_chunks`) and be at most `MAX_CHUNKS`, and a sender pads it as above. `name` is at most 255 bytes, `mime` 127, `caption` 4,096.
`width` and `height` are pixels for an image or video, else zero. The receiver
sanitises `name` and `mime` on decode, whatever the sender did: a name becomes
its last path component with control and bidirectional-override characters
removed (`file` if nothing is left), and a media type not of the form
`type/subtype` becomes `application/octet-stream`.

**On the relay** (§9, types 10–13), a blob is keyed by `blob_id`, so the
relay's table holds addresses and never the capability that names them. The
first chunk to arrive fixes `count`; chunks are write-once, and an identical
resend is acknowledged, so an interrupted upload is simply run again. An upload
not finished within an hour is deleted, as is every blob after `Blob TTL`. The
relay holds a bounded number of blob bytes in all, counted as chunks arrive
rather than as blobs are announced, and refuses chunks past it.

**Transfer.** The sender uploads every chunk, padding included, and only then
queues the pointer. The receiver fetches every chunk, padding included, opens
each, keeps the first `size` bytes, and deletes the blob. Both send their blob
frames on a stream of their own over an isolated circuit (§9).

**At rest,** each end keeps the sealed chunks as they travelled, and the
`Attachment` — with its key — in the encrypted store (§12), so destroying the
store's key leaves every kept file unreadable.

*Tests:* `attachment::tests::*` in `void-proto`, `blobs::tests::*` in
`void-relay`, `attachment::tests::*` and the attachment tests in
`tests/end_to_end.rs` and `tests/persistence.rs` in `void-client`, and
`a_file_crosses_the_boundary_end_to_end` in `void-ffi`.

---

## 13d. Groups (D-035)

A group has no key of its own. Every group message is an ordinary pairwise
ratchet message, kind 4, sent separately to each member it is for, so it has
every property in §15 that a pairwise message has, and the relay cannot tell
it from one.

```
GroupMessage = raw(group_id : 32) || u8(body_type) || body
body_type 1 = State   u64(epoch) || u16(name_len) || name
                      || u8(n) || n × ( raw(fingerprint : 32) || u16(len) || name )
body_type 2 = Post    raw(post_id : 16) || raw(author : 32)
                      || u8(1) || u32(len) || UTF-8 text
                      || u8(2) || u32(len) || Attachment (§13c)
body_type 3 = Leave   (empty)
```

`group_id` and `post_id` are random. Names are at most 64 bytes, text 64 KiB,
and a group at most `MAX_MEMBERS` (32) members; a state that lists one
fingerprint twice is malformed.

**The admin.** The member who makes a group is its admin, and the only member
whose `State` anyone applies. A receiver learns a group from a `State` that
lists both the receiver and the sender; after that it applies a `State` only
from that admin and only with a higher `epoch`. A `State` without the receiver
means the receiver was removed; an empty member list means the group was
closed. Either way the receiver stops sending to it. `Leave` goes to the admin,
who removes the sender and sends everyone the new state.

**Delivery.** A member sends a `Post` to every member it has a session with.
The admin has a session with every member, since a group can only be made of
the admin's contacts, so it forwards every `Post` it receives directly from its
author to all other members. A receiver accepts a `Post` whose `author` is not
its sender only from the admin, and only for an author on the roster. Copies
share a `post_id`, and a receiver keeps the first. Forwarding means two members
who are strangers still hear each other, through the admin's device, while it
runs.

**Files.** A `Post` can carry an `Attachment`; every member fetches the same
blob. A member who fetches a group's file does not delete it from the relay, as
the recipient of a one-to-one file does, because others still need it. It
expires after the blob TTL instead.

*Tests:* `group::tests::*` in `void-proto`, `tests/groups.rs` in
`void-client`.

---

## 14. Constants

| Constant | Value |
|---|---|
| `RECORD_SIZE` | 1,024 |
| `RECORD_BODY_CAPACITY` | 1,009 |
| `SEALED_RECORD_SIZE` | 1,064 |
| `FRAME_SIZE` | 2,048 |
| `PAD_INTERVAL_MS` | 1,000 (D-040; was 5,000) |
| Mailbox day (`EPOCH_SECONDS`) | 86,400 (D-048) |
| Skew around midnight (`EPOCH_SKEW_SECONDS`) | 3,600 |
| Cover mailboxes per day | 4 |
| Lane poll interval, contact / invitation / cover | 2–12 s / 0.5–4 s / 3–15 s |
| `KEM_RATCHET_INTERVAL` | 4 |
| `MAX_SKIP` | 1,000 |
| `MAX_SKIPPED_STORED` | 2,000 |
| `MAX_FRAGMENTS` | 512 |
| Queue TTL | 14 days |
| Deposit rate limit | 1,200/queue/hour (D-048) |
| Wake epoch | 6 hours |
| Invitation TTL | 24 hours |
| `MEDIA_FRAME_LEN` (voice call frame) | 142 |
| `VIDEO_SLICE_LEN` | 560 |
| `VIDEO_FRAME_LEN` | 704 |
| `KEYFRAME_HOLDOFF_SLICES` | 50 (one second) |
| `CHUNK_LEN` | 1,984 |
| `SEALED_CHUNK_LEN` | 2,000 |
| `MIN_CHUNKS` | 8 |
| `MAX_ATTACHMENT_BYTES` | 48 MiB |
| Blob TTL | 7 days |
| Blob upload window | 1 hour |
| Blob capacity, per relay (default) | 1 GiB |
| `MAX_MEMBERS` (group) | 32 |

---

## 15. Security properties, and where each is enforced

| Property | Enforced by | Test |
|---|---|---|
| Confidentiality against a quantum adversary | hybrid handshake + ratchet | `full_handshake_and_conversation` |
| Forward secrecy | one-way chain step | `replay_is_rejected` |
| Post-compromise security (classical) | DH step per direction change | `ratchet_actually_steps` |
| Post-compromise security (PQ) | KEM step per 4 DH steps | `kem_ratchet_runs_on_schedule` |
| Relay cannot read | sealed deposits | `the_relay_never_sees_plaintext` |
| Relay cannot identify sender | no sender field exists | `the_deposit_contains_no_sender_field` |
| Relay cannot link queues | independent per-pair derivation | `the_relay_cannot_link_two_queues_of_one_user` |
| Relay cannot link one client's queues by the circuit that collects them | a lane per queue | `each_mailbox_is_collected_over_a_connection_of_its_own_and_the_send_stream_only_deposits` |
| Relay cannot follow a conversation's mailbox across days | a mailbox per day | `a_days_mailbox_is_the_same_for_both_ends_and_unlinkable_to_the_next` |
| Relay cannot tell cover from a real deposit when it arrives | cover is a sealed deposit, collected back | `cover_deposits_go_to_mailboxes_the_device_empties_itself` |
| Relay cannot move records | queue id is AEAD associated data | `a_relay_that_moves_a_deposit_between_queues_is_detected` |
| Relay cannot forge messages | ratchet authentication | `a_relay_returning_forged_records_cannot_inject_messages` |
| Relay cannot destroy a session by replay | receive commits after the tag (§6.5.1) | `a_relay_redelivering_an_old_record_cannot_kill_a_conversation` |
| Relay cannot tell a call from a message | content kind is inside the ciphertext | `call_signalling_is_indistinguishable_from_a_message_to_the_relay` |
| Call media is confidential to the two ends | keys derive from a secret sent inside the ratchet | `the_two_directions_use_different_keys` |
| Camera off is invisible on the wire | fixed-size video slices, padded inside the encryption | `every_slice_fits_the_lane_whatever_is_queued`, `a_video_frame_carries_audio_and_a_slice_at_one_size` |
| A broken video stream costs pictures, never the call | malformed slices are loss | `hostile_slices_cost_pictures_never_the_call` |
| Relay cannot tell a file's pointer from a message | content kind is inside the ciphertext | `an_attachment_pointer_is_indistinguishable_from_a_message_to_the_relay` |
| Relay cannot rearrange or splice a file | blob id, index and count are AEAD associated data | `a_relay_cannot_reorder_truncate_or_move_chunks` |
| A seized relay's table cannot fetch a file | blobs keyed by a hash of the token | `the_table_holds_the_id_not_the_token` |
| Small files are one size | chunk count padded, floor of 8 | `padding_hides_small_files_entirely` |
| Relay cannot tell a group message from a pairwise one | groups are pairwise messages, kind inside the ciphertext | `a_group_reaches_members_who_are_not_each_others_contacts` |
| Only a group's admin changes who is in it | receivers apply states from the admin only | `only_the_admin_changes_a_group_or_speaks_for_someone_else` |
| Relay cannot stall delivery with partial messages | reassembly evicts, never fails | `a_flood_of_stalled_messages_does_not_block_a_real_one` |
| Relay holds no key material | intrinsic proof verification | `a_key_that_does_not_address_the_queue_is_refused` |
| No message-length leak | fixed record size | `every_deposit_the_relay_sees_is_the_same_size` |
| Send timing independent of typing | constant-rate scheduler | `emission_is_constant_rate_regardless_of_traffic` |
| Fail closed without Tor | no fallback path exists | `a_client_that_loses_the_relay_queues_rather_than_failing_open` |
| MITM at first contact | signed bundle + out-of-band verification | `tampered_bundle_is_rejected_before_any_secret_is_computed` |
| Silent key change | blocked in the engine, one place | `sending_to_a_contact_whose_key_changed_is_blocked` |
| Duress destruction total | vault key destroyed | `a_destroyed_vault_makes_the_database_unopenable` |

---

## 16. What this protocol does not do

Restated from PRD §9.3, because a specification that lists only its guarantees
is misleading:

- It does not protect a compromised device. Spyware reads plaintext at the UI
  layer regardless of anything here.
- It does not hide that Void is installed.
- It does not prevent Apple or Google from observing push delivery timing.
- It does not defeat an adversary who can watch both endpoints over a long
  period and correlate.
- It does not stop a relay that keeps logs from correlating by time: which
  circuits are active while one phone's app is open, or a collection soon after
  a deposit. Lanes and day mailboxes remove the identifiers it could link by,
  not the clock (D-048). Nor does it hide which mailboxes are cover from a
  relay that counts deposits per mailbox.
- It does not hide from someone watching your connection that you sent or
  fetched a file, or roughly how big it was: a transfer is a burst about the
  size of the padded file (D-032).
- It does not hide a video call from a voice call: a video call's stream is
  five times the size (D-033).
- It does not authenticate a forwarded group message end to end. When the
  admin passes on a post from a member who is not your contact, you have the
  admin's word for who wrote it (D-035).
- It does not hide group size from someone watching a member's connection:
  a post costs one message per member.
- It provides no plausible deniability. It provides fast, verifiable destruction
  instead.
