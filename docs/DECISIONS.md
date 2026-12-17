# Void — Decisions Log

Every decision here was open in PRD v2.0 and had to be closed to write code.
Each entry states what was decided, why, what it costs, and what it would take
to reverse. Entries that resolve a numbered PRD open question say so.

The point of this file is that a future reader — an auditor, a funder, or the
person who picks this up in two years — can tell the difference between a
decision that was reasoned about and one that was defaulted into.

---

## D-001 — ML-KEM-1024, not ML-KEM-768

**Resolves:** PRD §13.1 (partially)

ML-KEM-1024 throughout. Signal's PQXDH chose Kyber-1024 and matching a widely
reviewed deployment has real value: it means our parameter choice is not a novel
one an auditor has to reason about independently.

**Cost.** 1,568-byte encapsulation keys and ciphertexts, against 1,184/1,088 for
ML-KEM-768. At the ratchet's KEM step that is ~3.2 KB versus ~2.3 KB — four
records instead of three at the current record size.

**Reversal.** One constant in `void-crypto/src/mlkem.rs` (`K`) plus the derived
size constants. The protocol identifier in `void-proto::handshake::PROTOCOL_ID`
must change with it, so old and new clients cannot silently interoperate.

---

## D-002 — ML-DSA-87, confined to the handshake

**Resolves:** PRD §13.1's sharper question, in the affirmative

PRD §13.1 asks: *"can the protocol authenticate per-message from ratchet state
alone, restricting ML-DSA to handshake and re-keying? If yes, ML-DSA-87 costs
little and should stay."*

Yes, and it does. Per-message authentication comes from the ratchet's AEAD tag:
possession of the message key proves membership in the chain, and the chain is
rooted in a handshake both parties signed. An identity signature per message
would add nothing that the ratchet does not already provide, and would put a
4,627-byte floor under every "ok".

So ML-DSA-87 signatures appear in exactly two places: the prekey bundle, and the
initiator's transcript signature. Both are once per conversation.

**Cost.** A hybrid signature is 4,693 bytes encoded. A prekey bundle is
therefore about 9 KB — far more than one QR code carries, which is why an
invitation is a short link with the bundle parked on the relay (D-027).

**Reversal.** Dropping to ML-DSA-65 saves 1.3 KB per signature. The parameter
lives in `void-crypto/src/mldsa.rs`.

---

## D-003 — Three identity keys, not XEdDSA

Void's identity is Ed25519 + ML-DSA-87 + a **separate** X25519 key. Signal
derives its DH key from its Ed25519 key using XEdDSA, avoiding the third key at
the cost of a birational map between Edwards and Montgomery forms plus sign
handling that has historically been a source of subtle bugs.

**Cost.** 32 extra bytes in every identity encoding, and a third seed to back
up.

**Why it is worth it.** The bug class XEdDSA introduces is precisely the kind
that passes tests and fails audits. Thirty-two bytes is a cheap price for
deleting it.

---

## D-004 — Proquints for fingerprints, not BIP-39

**Relates to:** FR-ID-03, which says "BIP-39-style"

BIP-39's English wordlist is the obvious choice and Void does not use it.
Proquints — consonant-vowel-consonant-vowel-consonant syllables from a
20-character alphabet — are generated from ten lines of code, so there is no
2,048-word data file whose integrity has to be established and pinned, and the
syllables are pronounceable by most readers of Latin script rather than only by
English speakers.

**Cost.** `lusab-babad` is less memorable than `abandon-ability`. Void does not
ask users to *recall* a fingerprint, only to *compare* one, and for comparison
the difference is small.

**Mitigation.** Both renderings are offered: syllables, and Signal-style decimal
groups for reading aloud. The accessibility path spells syllables letter by
letter, because a screen reader pronouncing an invented word is not something
two people can reliably match.

---

## D-005 — The ML-KEM ratchet runs on a schedule

**The decision that took the most thought.**

The Diffie-Hellman half of the ratchet steps on every direction change, as in
the original Double Ratchet. The ML-KEM half steps every
`KEM_RATCHET_INTERVAL` = 4 DH steps.

**Why not every step.** A KEM step must carry a 1,568-byte encapsulation key and
a 1,568-byte ciphertext, and — the part that is easy to miss — it must repeat
them in *every* header of that sending chain. If only the first message of a
chain carried the KEM material, losing that message would leave the peer unable
to take the matching step, and the session would be dead. That repetition is
what makes per-step KEM unaffordable: a 50-message unidirectional burst would
carry 3.2 KB fifty times, which is 200 records where 50 would do, and
NFR-PERF-03's 50 MB/month budget does not survive it.

**What this costs, precisely.** Post-compromise security against a *quantum*
adversary is restored within four ratchet steps of an intrusion rather than one.
Post-compromise security against a *classical* adversary is unchanged — that is
the DH half, which still runs every step.

**What it does not cost.** G1 — harvest-now-decrypt-later resistance — is
unaffected and holds unconditionally from the first message, because the initial
handshake is fully hybrid. An adversary recording traffic today cannot decrypt
it with a future quantum computer regardless of the schedule.

This is the same structural choice Apple's PQ3 and Signal's SPQR make, for the
same reason.

**Reversal.** One constant. Setting it to 1 restores per-step KEM at the
bandwidth cost above; the code path is identical.

---

## D-006 — The PQC implementations are not production-ready — migration landed

`void-crypto`'s `mlkem` and `mldsa` were clean-room implementations written
from FIPS 203 and FIPS 204. They passed round-trip, cross-key, tamper,
determinism, and structural tests, and their NTTs were checked against
schoolbook multiplication — but they had never been validated against the
NIST ACVP vector set, because the original build environment had no network
access to fetch it.

**The migration this entry originally proposed has landed.** `mlkem` and
`mldsa` are now thin wrappers over the RustCrypto `ml-kem` and `ml-dsa`
crates — network access to fetch and pin them was available by the time
this migration was done, closing the reason the original implementation
existed at all. `scripts/check_deps.sh` allows exactly these two
dependencies, exact-version-pinned, and nothing else. The clean-room
implementations are kept as `mlkem_reference` / `mldsa_reference`, compiled
only for tests, and `void-crypto/src/differential.rs` runs both
implementations against the same deterministic inputs and asserts
agreement — the tests pass, which is the closest thing to independent
confirmation this codebase can produce without ACVP access of its own.

Everything above the `Kem` and `SignatureScheme` traits — `void-proto` and
everything built on it — is written against `mlkem` and `mldsa`'s function
*signatures*, not their internal types, so the swap touched no protocol
code. It changed two things worth knowing about, both covered in their own
module docs and in D-018: the ML-KEM decapsulation key and ML-DSA secret key
are now stored as seeds rather than expanded forms (smaller, and it's what
the audited crates prefer; neither ever crossed the wire, so nothing
interoperability-relevant changed), and ML-DSA signing is now deterministic
rather than hedged.

**What this migration does not close.** RustCrypto's `ml-kem`/`ml-dsa` are
widely reviewed, but this codebase has not independently run NIST's ACVP
vectors against them either — that claim belongs to upstream, and repeating
it here without having done so would be exactly the kind of claim
non-negotiable #10 forbids. What changed is *whose* implementation Void now
trusts for this: a maintained, widely-depended-on crate instead of a
from-scratch one nobody but this codebase had ever exercised.

---

## D-018 — ML-DSA signing is deterministic, not hedged, after the RustCrypto swap

**Deviates from:** the pre-migration implementation's choice

FIPS 204 permits two signing variants: *deterministic* (the randomizer `rnd`
is fixed at all-zero) and *hedged* (`rnd` is fresh random bytes mixed into
every signature). The clean-room implementation D-006 replaced used hedged
signing in its public `sign()` — defence in depth against fault-injection
attacks, where an attacker who can induce a hardware glitch during signing
tries to recover the secret key from a corrupted signature.

The RustCrypto `ml-dsa` crate's ergonomic `Signer` trait implementation uses
the deterministic variant, and does not expose hedged signing without
reaching into `ExpandedSigningKey`'s lower-level randomized-signing API and
bridging Void's own RNG into `rand_core`'s traits to use it.

**The choice: take the deterministic variant as-is.** Fault injection is a
threat model for smartcards, HSMs, and other hardware under an attacker's
physical control during the signing operation — not a phone running Void as
an ordinary app under the OS's normal process isolation. Bridging a custom
RNG adapter into a lower-level API to preserve a defence against a threat
outside Void's model was judged not worth the additional code in the trusted
crypto path (NFR-SEC-07 makes every line there expensive to justify).

**What is unaffected.** Signature *unforgeability* — the property that
actually protects the handshake and key-change events D-002 confines ML-DSA
signatures to — does not depend on which variant produced the signature;
both are secure signing procedures under FIPS 204. `void-crypto/src/differential.rs`
pins the deterministic variant specifically, comparing `mldsa::sign` against
the reference implementation's `sign_with_rnd(..., &[0u8; 32])`.

**Reversal.** If Void's threat model ever needs to account for physical
fault-injection (for example, a hardware wallet-style deployment), bridging
`ExpandedSigningKey`'s `RandomizedSigner` into `crate::rand` is a contained
change inside `mldsa.rs` — nothing in `void-proto` or above would need to
change, for the same reason the original swap didn't touch it.

---

## D-007 — An encrypted record log, not SQLCipher

**Deviates from:** FR-STOR-01, which names SQLCipher

Same shape — a database encrypted under an Argon2id-derived, hardware-wrapped
key — implemented as a self-contained encrypted record log because this build
environment has no package registry and SQLCipher is a C library.

The `Backend` trait is the seam. The migration is: implement `Backend` over
`rusqlite` with the `sqlcipher` feature, keep the per-record AEAD as defence in
depth, change nothing above it.

**What the current implementation does that SQLCipher would not.** Per-record
keys derived from the DEK and the record id, and a header authenticated as
associated data by every record — so a header edit invalidates the whole file
rather than being silently accepted. Both are worth keeping after the migration.

---

## D-008 — Thread-per-connection, no async runtime

The relay uses standard-library sockets and one thread per connection. This is
not performance-optimal and it is deliberate: NFR-SEC-07 makes every dependency
in the trusted path expensive to justify, and an async runtime is a very large
one.

A relay serves fixed-size frames over Tor, where circuit latency dominates by
orders of magnitude. Thread-per-connection is comfortably sufficient at any
plausible scale for this product.

**Reversal.** If a relay ever needs tens of thousands of concurrent circuits,
`serve_connection` is a pure function of (frame, store, clock) and can be driven
by anything.

---

## D-009 — Arti, via a platform-supplied stream

**Resolves:** PRD §13.2

Arti, for the reason NFR-SEC-02 gives for everything else: Rust, memory-safe,
matching the posture of the rest of the core. Void needs only the *client* side
of onion services — connecting outward to a relay's onion address — which is the
mature half of Arti's onion support, not the service-hosting half.

**How it is integrated.** `void-tor` bootstraps Arti and hands the core a
connected stream through `TorTransport::from_stream`. The async Tor runtime
therefore never enters `void-client`'s dependency graph — `void-tor` is the
only crate in the workspace depending on `arti-client` or `tokio`, and
`scripts/check_deps.sh`'s per-crate `#![forbid(unsafe_code)]` check still
applies to it like every other crate outside `void-ffi`.

**What `TorTransport::from_stream` actually takes.** Not a `TcpStream` — a
`DataStream` from an Arti circuit is not one; it is a layered, encrypted
stream with no OS socket of its own to hand out. The signature is generic
over anything `Read + Write + Send` (the `TorStream` marker trait in
`transport.rs`), and `void-tor` bridges Arti's async `DataStream` to that
blocking contract itself, one call at a time, on the runtime it owns. Nothing
about `void-client`'s side of the seam changed: it still just reads and
writes bytes.

**What this means for the claim.** `TorTransport::from_stream` *trusts* its
caller to have actually routed the stream. Nothing in the core can verify that.
The verification that matters is the CI check in
`scripts/check_no_direct_network.sh`, which fails the build if any crate outside
`void-tor` and the documented seam can open a socket.

**Bootstrap has no partial-success path.** `TorHandle::bootstrap` blocks until
Arti has enough directory material to build circuits, or returns `Err`. A
caller gets a working way to reach the network or a reason to queue and
retry — never a client in some third, in-between state that might tempt a
caller into sending through it anyway (FR-TRANS-05).

---

## D-010 — A hand-written C ABI, not UniFFI

**Deviates from:** PRD §11 Phase 3, which says "UniFFI bindings"

UniFFI is the right tool and should be adopted. This crate is a hand-written C
ABI because no package registry was reachable, and because writing the boundary
out once makes it explicit — which for the one place a memory-safe core meets
platform-managed memory is worth doing deliberately.

`void-ffi` is the only crate in the workspace without `#![forbid(unsafe_code)]`,
which is exactly the "small, explicitly enumerated and separately reviewed FFI
boundary" NFR-SEC-02 permits.

---

## D-011 — Queue retrieval is a signature, not a MAC

**Not an open question in the PRD. It became one while building.**

The obvious construction for "prove you may collect from this queue" is a MAC
over a relay-issued challenge. It does not work, and the reason is worth
recording because it is not obvious until you try to deploy it.

A MAC is checkable only by someone holding the key. So the relay needs a
registry mapping queue id to verification key. That registry has two problems it
cannot solve:

1. **A first-registration race.** Whoever registers a queue id first owns it. A
   contact who knows your queue id — and they must, to deposit — could claim it.
2. **Key material on the relay.** §9.1 assumes a relay will eventually be
   seized. A pile of per-queue verification keys is exactly the "user record to
   produce" the design promises does not exist.

**What Void does instead.** The queue identifier *is* a hash of an Ed25519
public key:

```
retrieval seed = KDF(queue secret, "queue/auth", generation)
signing key    = Ed25519(retrieval seed)
queue_id       = KDF("queue/address", public key)[0..16]
```

A collector presents the public key and a signature over the challenge. The
relay recomputes the identifier from the key, checks it addresses the queue
being requested, and verifies the signature. **It holds nothing and registers
nothing.** There is no race, because only a party who can derive the queue
secret can produce a key that hashes to that identifier.

**Cost.** A `Retrieve` frame grows from 80 to 144 bytes, which disappears
entirely into the fixed 2,048-byte frame.

**Bonus property.** Publishing a `DepositKey` — which an invitation must do —
stays safe, because it carries a *hash* of the public key, never the key.

---

## D-012 — Deposit and retrieval capabilities are separate types

`DepositKey` carries a queue id and an envelope key. `QueueSecret` carries the
seed from which both that and the retrieval signing key derive.

This exists because a prekey bundle must be publishable. The initiator of a
handshake holds only what the bundle gave them and has no shared secret with the
responder yet — so they cannot derive an envelope key, and the bundle must
publish one. Publishing the whole `QueueSecret` would also hand out collection
authority.

Making it a distinct type rather than a documented convention means the compiler
enforces it: `envelope::seal` takes a `DepositKey`, and there is no function
anywhere that turns one back into a `QueueSecret`.

---

## D-013 — Post-handshake queues are derived, not negotiated

An earlier draft had each party choose a queue and send it to the other. That
works, but it puts a party-chosen value in the transcript and creates a
question — what if they choose badly, or maliciously?

Instead the handshake's KDF produces 64 bytes: 32 seed the ratchet root, 32 seed
a pair of per-direction queues. Both parties derive both queues; neither chooses
anything. The bundle's published queue is used for the first message only and
then abandoned.

**Consequence worth stating.** Both parties can derive both queues, so either
could collect from the other's. That is not a weakness: they are the two
endpoints of the conversation and already share the full ratchet state. The
trust boundary that matters is the relay, and the relay has neither.

---

## D-014 — Retrieval jitter is quantised to the emission grid

**Refines:** FR-MSG-07

FR-MSG-07 asks for randomised retrieval timing so a relay cannot pair a deposit
with the collection that followed it. The first implementation drew a random
delay and retrieved whenever it elapsed.

That is wrong in a way that took a failing test to notice: a retrieval landing
off the constant-rate emission grid produces a frame at a moment no other frame
would have appeared. The *contents* are hidden, but the *event* is not — an
observer learns "this client just checked its queue", which is close to learning
"this client is expecting something".

So a retrieval now occupies a scheduled slot rather than creating one. Every
frame is on the grid; the jitter only decides which of three
identically-sized frames fills a given slot.

**Cost.** The effective delay is quantised to multiples of the pad interval, so
the jitter range was widened to span six slots to keep the distribution useful.

---

## D-015 — Cover traffic flows only while connected, and we say so

**Confirms:** the PRD §2.3 downgrade, and refuses to soften it

Void does **not** claim continuous cover traffic. On iOS the app is suspended
within seconds of backgrounding, so cover traffic that stops when the app closes
is a direct signal of when the user has the app open — worse than none.

The claim Void makes instead is narrower and true: *while a connection is open,
the traffic on it is constant-rate and uniform-size, so an observer cannot tell
whether any given emission carries a message.*

The scheduler enforces the part of that which is enforceable: emission timing
does not depend on outbox contents, and there is no API to change the rate,
because a user-configurable rate is a per-user fingerprint — which is exactly
the flaw §2.3 identifies in PRD v1.0.

---

## D-016 — A `Store` trait, not a generic `Engine<B: Backend>`

Wiring `void-client::Engine` to `void-store::Database<B>` (FR-STOR-01) needed
`Engine` to hold storage somehow. `Database<B>` is generic over `Backend`,
which is the right shape inside `void-store` but the wrong one for `Engine`:
making `Engine` generic over a storage backend would infect every type that
touches it — `VoidEngine` in `void-ffi`, every test helper, everything.

`Engine` already solved the equivalent problem for networking: it holds its
transport as `Box<dyn Transport>`, not `Engine<T: Transport>`. `Store`
(`void-store/src/db.rs`) is the same move applied to storage — an object-safe
trait covering `Database`'s operations, with a blanket `impl<B: Backend> Store
for Database<B>`. `Engine::new_persisted` and `Engine::restore` take `Box<dyn
Store>`, and a caller that does not want persistence (most of this crate's own
tests) never has to name a backend at all.

The one place this costs something: `Store::get` and `Store::list` return
owned `Record`s rather than `&Record`, because a trait object cannot express
the lifetime `Database::get`'s borrow depends on. `Record` was already
`Clone`, so this is a copy, not a redesign.

**Reversal.** If `Engine` ever needs `Database`-specific operations `Store`
does not expose, widening the trait is the fix; nothing about this shape
prevents it.

---

## D-017 — Duress destruction splits at the FFI boundary by who can act

FR-STOR-02's destruction is two calls, not one, and they cross the FFI
boundary in different directions:

1. **Destroying the hardware vault key** is a platform API call —
   `SecItemDelete` on iOS, `KeyStore.deleteEntry` on Android. `void-ffi` does
   not wrap it, because `void-ffi` has no platform code of its own (see its
   module docs) and the call has nothing to do with anything Rust holds — a
   `KeyVault` trait object bridged over the FFI boundary through C callbacks
   was considered and rejected as complexity with no corresponding benefit:
   the platform can call its own Keychain/KeyStore API directly, faster and
   with fewer moving parts than round-tripping through Rust.
2. **Erasing the local store and RAM** is `Engine::duress_destroy`, exposed as
   `void_engine_duress_destroy`. This is Rust's job because the store and the
   sessions it holds are Rust's state.

The lock screen's flow is therefore: classify the PIN with `void_pin_check`
(wraps `PinVerifier::check`, which never touches `KeyVault` at all); on
`Duress`, the platform destroys its own vault key directly, then calls
`void_engine_duress_destroy`; then the platform shows a first-run screen —
pure UI navigation, nothing left for the core to do.

What makes destruction *irreversible* is step 1, not step 2 — losing the vault
key makes every byte of the database permanently undecryptable whether or not
the erase in step 2 completes. Step 2 is defence in depth: it means a forensic
tool does not find intact ciphertext sitting next to an unrecoverable key, and
it clears sessions and contacts out of the running process's memory.

**Reversal.** If a platform ever wants Rust to own vault destruction too (for
example, a desktop build with a software-only vault and no separate Keychain
API to call), a `KeyVault`-backed `Engine::duress_destroy` variant can be added
alongside this one without changing the FFI functions that already exist.

---

## D-019 — xcodegen, cbindgen, and an XCFramework, not a hand-edited `.xcodeproj`

Building a real iOS app needed an Xcode project, and a `project.pbxproj` is
not a format meant to be hand-written or reviewed as a diff — it is a
serialization of Xcode's own object graph, and two edits to the same file
routinely produce spurious conflicts even when they touch unrelated targets.

**The pipeline `scripts/build_ios.sh` implements:**

1. `cbindgen` generates `VoidFFI.h` from `void-ffi`'s actual source
   (`crates/void-ffi/cbindgen.toml`), so the header cannot drift from the
   functions it describes the way a hand-maintained one could.
2. `void-ffi` is cross-compiled for `aarch64-apple-ios` (device) and both
   `aarch64-apple-ios-sim` / `x86_64-apple-ios` (simulator, `lipo`'d into one
   fat library).
3. `xcodebuild -create-xcframework` packages both slices, with the header, as
   `Void.xcframework`.
4. `xcodegen` (a `project.yml` → `.xcodeproj` generator) produces the actual
   project from a declarative, diffable spec (`ios/project.yml`), rather than
   the pbxproj itself being the source of truth.

Everything `xcodegen` and `build_ios.sh` produce is gitignored — the
`.xcodeproj`, the XCFramework, the generated header — because all of it is a
deterministic function of the Rust source and `project.yml`; committing it
would just be a second copy that could go stale.

**Two build-time issues worth recording, because they will recur if anyone
changes the FFI surface without knowing why:**

- **C enum variants are not namespaced by their enum, unlike Rust's.**
  `VoidStatus::Offline` and `VoidTickOutcome::Offline` compiled fine as Rust
  and then failed as a C redefinition the moment cbindgen emitted both as
  bare `Offline`. `cbindgen.toml`'s `[enum] prefix_with_name = true` fixes
  this for every current and future `#[repr(C)]` enum in one place, rather
  than requiring every new enum's variants to be manually kept globally
  unique.
- **`arti-client`'s `rusqlite` dependency links against the system
  SQLite.** `void-tor` (bundled into `void-ffi`) needs `libsqlite3.tbd`
  linked into the app target explicitly (`ios/project.yml`'s
  `dependencies:`) or the link fails with undefined `sqlite3_*` symbols —
  this is Arti's own state storage, unrelated to `void-store`, which has no
  SQLite dependency at all.

**Verified, not just built.** `xcodebuild build` and `xcodebuild test` both
succeed for `iphonesimulator`, and the app was installed and launched on a
booted Simulator — `AppState.init()` throws unless `VoidCore.init()`
succeeds, and `VoidCore.init()` calls `void_engine_new`, so reaching the
onboarding screen at all is a live Rust identity generated through the full
cross-compiled pipeline, not a mock.

**Reversal.** None of this is load-bearing for anything above it: `xcodegen`
could be swapped for a hand-maintained project, or for Swift Package
Manager's newer executable-target support, without `void-ffi` or the header
it generates changing at all.

## D-020 — The Android app is Gradle-scaffolded, not JNI-wired, and says so

Item 5's Android work needed the same three things iOS got: a build that
actually produces an app, native libraries cross-compiled from `void-ffi`,
and a bridge from the platform language to the C ABI. Only the first was
achievable here: this build environment has no Android SDK, no NDK, and no
`adb` — `android/`'s Gradle project, `AndroidManifest.xml`, and Kotlin files
were written without ever running `./gradlew` or `cargo build --target
aarch64-linux-android` against them, unlike everything in `crates/` and
`ios/`, all of which is proven working in this same revision.

**What is real.** The Gradle project structure (`settings.gradle.kts`,
`build.gradle.kts`, `app/build.gradle.kts` with `minSdk = 30` per
NFR-COMP-02), `AndroidManifest.xml` (`allowBackup="false"` for FR-STOR-05,
`FLAG_SECURE` in `MainActivity` for FR-STOR-06 — the OS-level equivalent of
iOS's manual snapshot-cover overlay), and `scripts/build_android.sh`
documenting the NDK cross-compilation steps.

**What is missing, specifically.** `android/.../VoidCore.kt`'s `external
fun` declarations (`engineNew`, `fingerprintWords`, and the rest) expect JNI
symbols named `Java_app_void_VoidCore_engineNew` and so on — standard JNI
calling convention, which is *not* what `void-ffi`'s C ABI exports (`void_engine_new`
et al., callable directly from Swift via a bridging header, but not from
Kotlin without a shim in between). Per the build prompt's own instruction —
"JNI glue goes in `void-ffi`, not in a new crate that quietly permits
`unsafe`" — the missing piece is a `#[cfg(target_os = "android")]` module
inside `void-ffi` using the `jni` crate, exposing exactly the JNI-convention
names `VoidCore.kt` already calls, each one a thin `unsafe` wrapper around
the same `Engine`/`VoidEngine` this crate already has. Writing that module
blind, with no NDK to compile it against and no emulator to run it on, would
have produced code that *looked* finished while being exactly the kind of
unverified claim non-negotiable #10 exists to prevent — so it was left
undone and documented here instead of guessed at.

**Reversal — this is closer to "next task" than "decision".** Once an NDK is
available: `cargo build -p void-ffi --release --target aarch64-linux-android`
(and `x86_64-linux-android`) needs to succeed, the JNI shim module needs
writing and testing against `VoidCore.kt`'s exact declarations, and
`scripts/build_android.sh` needs an actual run to confirm it does what its
comments claim.

**Superseded in part by D-023.** The shim described above as missing has since
been written, as its own crate rather than a module inside `void-ffi`. What
remains true is everything about the *build*: no NDK, no cross-compilation, no
emulator, nothing in `android/` run even once.

**Closed by D-029.** `scripts/build_android.sh` has run, cross-compiling
`void-jni` for arm64-v8a and x86_64, and the app has run end to end on two
emulators over the live Tor network. CI's `android` job cross-compiles, builds
and lints it on every push. No physical device has run it.

---

## D-023 — The JNI shim is its own crate, and it is unverified on Android

D-020 said the missing piece was a `#[cfg(target_os = "android")]` module
inside `void-ffi`, per the build prompt's "JNI glue goes in `void-ffi`, not in
a new crate that quietly permits `unsafe`". It was written as
`crates/void-jni` instead. The instruction's concern was a crate that *quietly*
permits `unsafe`; the answer is a crate that does so loudly —
`scripts/check_deps.sh` names both `void-ffi` and `void-jni` explicitly, so
adding a third is a failing build, which is what the instruction was protecting.

**Why the split.** `void-ffi` is unsafe in exactly one shape: a caller pointer
and a length. JNI's unsafety is a different shape — `JNIEnv`, `jobject`,
exceptions, a garbage collector — and holding both ABIs in one file makes
neither boundary the single reviewable shape NFR-SEC-02 asks for. `void-jni`
depends on `void-ffi` as an ordinary library, holds only the opaque pointers
that crate hands back, and every entry point is a type conversion around a
`void_*` call. No engine logic is duplicated.

**What is not true about it.** It compiles for the host and nothing more. There
is no NDK here, so `cargo check -p void-jni --target aarch64-linux-android`
fails in `cc-rs` before reaching any Rust of ours, and no JNI symbol has ever
been called from a JVM. Every symbol name matching `VoidCore.kt`'s `external
fun` declarations is a claim checked by reading, which is exactly the kind of
claim non-negotiable #10 exists to distrust.

**What would close it.** An NDK, then in order: the cross-compile succeeds;
`scripts/build_android.sh` runs rather than merely documenting; the app
launches on an emulator against a real cross-compiled core, as `ios/` already
does under D-019. Until the third one happens, this row stays honest by saying
so.

**Closed by D-029.** All three have happened: the cross-compile succeeded with
NDK r30, the script ran, and the app ran end to end on two emulators against
the core it produced. Every symbol has also been called from a desktop JVM, by
`scripts/check_android_bindings.sh` in CI's `app-bindings` job, so a mismatched
`external fun` now fails a build rather than a phone.

## D-021 — The receive path stages its state changes and commits after the tag

A `Ratchet::decrypt` that mutated as it went had a flaw worth naming plainly,
because the fix is cheap and the failure was not: **a relay could permanently
kill a conversation by handing back one sealed record it had already
delivered.**

The mechanism. Deposits are deliberately unauthenticated — that asymmetry is
what keeps senders anonymous to the relay (`void-proto::queue`), so anyone who
can reach a queue can put bytes into it, and the relay holds every record it
ever accepted. A record from a chain the receiver has since left carries a
ratchet public key the receiver no longer holds, which is indistinguishable
from a chain *starting*. The old receive path therefore performed the
asymmetric step — overwriting the root key and the receiving chain — and only
then discovered the AEAD tag did not verify. The root key had already moved
somewhere the peer would never follow. Every subsequent message failed, and the
next send persisted the wreckage to disk.

Two smaller versions of the same mistake sat beside it: a stored skipped key
was removed from the map *before* the message claiming it was opened, so one
flipped bit in a copied record permanently silenced the real message; and up to
`MAX_SKIP` derived keys were inserted on the strength of an unverified header.

**Decided.** The receive path computes into a `Staged` value that owns its
copies and zeroizes them on drop, and writes to the `Ratchet` only in `commit`,
reached only after `try_open` returns. `stage` takes `&self`, so the invariant
is enforced by the borrow checker rather than by a comment. This is the
discipline the Double Ratchet specification calls for and libsignal implements
by cloning session state; staging is the same guarantee without copying the
skipped-key map on every message.

Sending is deliberately not staged. Nothing an attacker controls reaches it.

**Cost.** One `Vec` allocation per received message carrying skipped keys, and
a receive path that is longer to read than the in-place version was. The
serialized state format is unchanged — `RATCHET_STATE_VERSION` stays at 1,
because what changed is *when* fields are written, not which fields exist.

**Reversal.** None wanted, but the shape of the fix is worth keeping legible:
`decrypt` is three lines, and any future field added to the receive path has to
be added to `Staged` and `commit` or it will not persist — which is the failure
mode you want, since a field that never commits is visible in the first test,
where a field that commits early is visible only to an attacker.

**Enforced by.** `a_relay_replaying_an_old_chain_cannot_kill_the_session`,
`a_forgery_cannot_destroy_a_stored_skipped_key`, and
`a_failed_decrypt_leaves_no_trace_in_the_state` in `void-proto`, plus
`a_relay_redelivering_an_old_record_cannot_kill_a_conversation` in
`void-client/tests/end_to_end.rs`, which runs the attack through the real
stack: a relay that hoards every deposit, replays the lot, and must not cost
the conversation a single message.

---

## D-022 — A full reassembly buffer evicts its stalest message rather than failing

`Reassembler` bounded itself at `max_messages` partial messages and returned an
error on the one that would exceed it. The engine turned that error into an
aborted collection — and the buffer had no eviction, so the partials that
caused it were there for good.

That makes an ordinary event fatal. A multi-fragment message loses fragments
for entirely mundane reasons: records expire off the relay after
`DEFAULT_TTL_SECONDS`, a queue rotates mid-message, a client is destroyed and
restored between fragments. Each one leaves a partial that will never complete.
Sixty-four of them, hostile or not, and the contact goes silent permanently —
a ratchet step spans four to five records, so a relay that wants to cause this
has plenty of material and needs no key to use it.

**Decided.** The bound evicts the least recently touched partial instead of
erroring, tracked by a monotonic tick rather than a clock — this type has no
business knowing the time, and relative order is all an eviction policy needs.
Last-touched, not first-seen, so a message still actively arriving outranks one
that stalled. Both engine call sites now discard a record that will not
reassemble and keep collecting, on the same terms as one that will not open:
corruption or an attacker probing, and neither earns a distinguishable
response. `poll_intro_queue` needed this most — its deposit key is published in
every copy of the invite link, so strangers depositing into it is the expected
case, not the exceptional one.

**Cost.** A message whose fragments arrive spread across more than
`max_messages` other in-flight messages can now be evicted mid-reassembly and
lost, where before it would have errored. Both outcomes lose the message; only
one of them also loses every message after it.

**Enforced by.** `a_flood_of_stalled_messages_does_not_block_a_real_one` and
`eviction_takes_the_stalest_message_not_an_arriving_one`.

---

## D-024 — Calls run over paired onion services, and say what they cost

**New scope.** Voice appears nowhere in PRD v2.0. This entry is the whole
argument.

### What was ruled out first

"Calls like Signal or Discord" means WebRTC: media as RTP over UDP, with ICE
for connectivity. **Tor carries TCP streams only** — it has no UDP transport at
all — so that construction cannot run over Tor at any effort level. Running it
*outside* Tor means putting both endpoints' IP addresses on the wire, which is
the single thing FR-TRANS-03 exists to prevent, and `check_banned_symbols.sh`
and `check_no_direct_network.sh` fail the build on both halves of it.

Signal is instructive rather than a counter-example: its 1:1 calls ship with
"Always Relay Calls" **off**, so by default a Signal call hands your IP to the
person you called. That is a reasonable trade for a product whose threat model
is content confidentiality attached to a phone number. It is the opposite trade
from Void's.

Carrying media over the relay was also ruled out, for a different reason: a
relay hop plus the retrieval schedule (FR-MSG-07) puts mouth-to-ear delay in
the tens of seconds, and the schedule is a metadata defence, not an
inefficiency to optimise away.

### What was built, and what it measures

The caller publishes an ephemeral onion service; the callee dials it; media
never touches the relay. Signalling — offer, answer, end — is an ordinary
ratchet-encrypted message in the peer's mailbox queue, so a call costs the
relay's view exactly what a few text messages cost it.

Before writing any of it, `experiments/onion-call/` measured the real network:
1,500 packets at Opus cadence, three runs, three fresh circuits.

| | run 1 | run 2 | run 3 |
|---|---|---|---|
| loss | 0.0% | 0.0% | 0.0% |
| RTT p50 | 528 ms | 376 ms | 497 ms |
| RTT p95 | 1112 ms | 635 ms | 983 ms |
| mouth-to-ear | 868 ms | 467 ms | 755 ms |

Zero loss across 4,500 packets. Latency alone would almost pass — the minimum
round-trip was 228–313 ms — but p95 runs two to four times the minimum, and
that spread forces a 259–584 ms jitter buffer that every packet then pays.
Head-of-line blocking is visible as runs of 23–45 consecutive late packets:
460–900 ms of audio arriving in a clump, which is the failure UDP voice
transports exist to avoid and TCP-only Tor cannot.

### The decision that follows from the numbers

ITU-T G.114 puts the limit for natural interactive conversation at 400 ms. At
~750 ms, two people speaking freely collide constantly; two people taking turns
do fine.

The first cut of this shipped as push-to-talk for that reason. It now ships as
**calls** — microphone open both ways, a mute button rather than a hold-to-talk
one — because a hold-to-talk button does not remove the latency, it just makes
the user operate around it. The latency is handled by saying so instead: one
line on the call screen (*"About a second of delay each way — leave a beat
before you reply"*) and the disclosure below before the call connects. Users who
are told about lag adapt to it; users who are not conclude the app is broken.

Muting stops the microphone, not the emission. Silence frames go out on the
same cadence either way, so a muted call and a talking one are identical on the
wire — the same reasoning as `Record::dummy`.

### The disclosure, and why it does not say "location"

`void_proto::call::CALL_DISCLOSURE` is shown before a call connects, in **both
directions** — placing and answering. The costs it names land on whoever is on
the call, not whoever started it, so warning only the caller would leave the
person answering uninformed about their own exposure. It lives in the core, like
`DURESS_DISCLOSURE`, so Swift and Kotlin cannot soften it or drift apart.

It deliberately does **not** say a call reveals your location. That would be
false here: media runs over paired onion services, Tor in both directions, so
neither end learns the other's IP and neither does the relay. A false security
warning is worse than none — a user told their location is exposed reaches for a
VPN, concludes they are covered, and never learns what a call actually costs.

What it says instead is the two things that are true:

- **Presence.** A direct connection only works if both people are online at
  once, so a call tells your contact you are there right now. The mailbox model
  hides exactly that, and this is the one feature that trades it away.
- **Traffic shape.** Messaging emits one fixed-size record every
  `PAD_INTERVAL_MS` whether or not you are saying anything. A call cannot: it is
  a sustained bidirectional stream for minutes. Anyone watching your connection
  can tell you are on a call, and anyone watching both ends has a far easier
  correlation problem than messaging has ever given them. This is the closest
  real thing to "a call exposes me", and it is worth stating plainly.

`the_call_disclosure_says_what_is_true_and_not_what_is_not` asserts both claims
are present and that the location claim is absent — so if media ever stops going
over Tor, that test is where the now-wrong disclosure surfaces.

**Cost, stated plainly.** A direct connection tells each end the other is
online, for the call's duration. The mailbox model hides exactly that, so this
is the one feature in Void that trades away presence. It is why calls are
per-call opt-in rather than a background capability: nothing publishes a
service until the user presses the button.

**Metadata that is preserved.** Media is constant-bitrate with no
voice-activity detection, and every frame is padded to one size
(`MEDIA_PAYLOAD_LEN`), because packet sizes that track speech leak phonetics —
a published attack. The service is fresh per call and its keys are deleted on
hang-up, so the address is not a stable identifier across calls. The signalling
kind byte lives *inside* the ratchet ciphertext, so the relay cannot tell a
call offer from a greeting.

**The codec is on the platform, not in Rust.** iOS and Android both ship Opus.
Linking libopus would mean C in the workspace, `unsafe` outside the two FFI
crates, and a `check_deps.sh` exemption, for a codec both platforms already
have. The core moves opaque bytes and never learns what codec produced them.

**Wire format.** Plaintexts now carry a one-byte kind (`void_proto::content`),
because "assume the plaintext is text" stops being true the moment anything
else shares the channel. `PROTOCOL_ID` moved to `v2` with it: a v1 client and a
v2 client would otherwise decrypt each other successfully and then misread
every message, and a failed handshake is the correct outcome there.

**Reversal.** Delete `void_proto::call`, `void_tor::call`, and the platform
call files; drop `onion-service-service` from `void-tor`'s arti features. The
`content` framing should stay regardless — it is right on its own merits.

**Enforced by.** `a_call_rings_answers_and_ends_through_the_relay`,
`a_declined_call_leaves_no_message_and_no_state`,
`call_signalling_is_indistinguishable_from_a_message_to_the_relay`, and
`a_second_offer_from_the_same_contact_is_refused_not_silently_swapped` in
`void-client/tests/end_to_end.rs`, plus the media-layer tests in
`void-proto/src/call.rs` — of which the one that matters most is
`the_two_directions_use_different_keys`, since both ends start their sequence
numbers at zero and a shared key would be an immediate nonce collision.

### What is not done

The media path has never run between two real devices. `experiments/onion-call`
proved the transport carries a packet stream at this rate, and the protocol and
platform layers are built and compile — iOS builds, links, and passes
`xcodebuild test` against the real cross-compiled core — but no call has been
placed end to end, because that needs two devices with microphones and this
environment has none. Android additionally cannot be built at all (D-020,
D-023). Treat "calls work" as unproven until someone has held a conversation.

---

## D-025 — Invitations belong to the engine, and only a verified handshake consumes one

**Found, not planned.** Adding a contact failed in practice for four
independent reasons. The tests exercised none of them, because each flushed the
whole handshake to the relay before the inviter looked once.

1. The apps polled the intro queue every 2 s through `poll_intro_queue`, which
   built a new, empty `Reassembler` on every call. The relay deletes each
   record as it hands it over, and a handshake is about thirteen records
   uploaded one per 5 s slot, so nearly every poll landed mid-upload and threw
   away what it had collected. The contact never appeared.
2. `accept_conversation` removed the invitation's prekey secrets *before*
   decoding or verifying anything. The intro queue's deposit key is in every
   copy of the link, so one junk deposit from anyone holding it destroyed the
   invitation for the person it was meant for — D-021's mistake, one layer up.
3. The apps held a single pending invitation; making a second freed the first.
4. The Android app passed milliseconds where the boundary expects seconds. Its
   invitations expired 3.6 s after creation for another Android phone, every
   iOS invitation read as expired on Android, and Android's never expired on
   iOS.

**Decided.**

- The engine owns invitations (`Engine::create_invite`, `cancel_invite`,
  `take_contact_events`). It polls every outstanding intro queue inside the
  retrieval slot, after the session queues, and keeps each invitation's
  reassembler between polls. There is no platform timer — and so no
  off-grid retrieval, which the old 2 s timer was (D-014).
- `accept_conversation` verifies everything first — decoding, the transcript
  signature, decryption of the first message, that it is text — and consumes
  the invitation only after all of it passes.
- Any number of invitations can be outstanding. Each is forgotten
  `INVITE_ACCEPT_GRACE_SECONDS` (24 hours) after its link expires, because a
  handshake started in time can still be uploading and the initial message
  carries no timestamp to judge it by.
- Every `now` crossing the FFI is in seconds, and one later than the year 3000
  is refused as `BadArgument`. A millisecond value lands far past that, so the
  Android mistake now fails loudly instead of silently.
- Message ids are random, not a counter. A counter restarted at 1 whenever the
  outbox was empty at launch, so a stalled partial in the peer's reassembler
  could absorb a new message's fragments; and on an intro queue it was
  predictable, so a stranger holding the link could aim junk fragments at a
  handshake still arriving.
- Starting a conversation with an identity already in the contacts is refused
  (`AlreadyConnected`). Replacing the session on one side only leaves the two
  ends on different queues and every later message silently vanishes — and
  users retry exactly when adding a contact seems not to have worked. An
  accepted re-handshake from a known identity keeps that contact's
  verification and name, since its fingerprint is the same.

**Cost.** Intro queues are collected in the same retrieval burst as session
queues, so the burst grows by two frames per outstanding invitation. It already
grows with the number of contacts; see "Retrieval shape" under *Open* below.

**Enforced by.** `an_invite_polled_while_it_is_still_arriving_completes`,
`a_stranger_depositing_junk_cannot_spend_an_invite`,
`two_outstanding_invites_both_complete`, `an_expired_invite_is_forgotten`,
`rescanning_a_known_contact_is_refused_not_a_silent_session_swap`,
`a_new_handshake_from_a_known_identity_keeps_trust_and_name`,
`a_cancelled_invite_is_never_answered`, and `scanning_your_own_invite_is_refused`
in `void-client/tests/end_to_end.rs`; `a_millisecond_timestamp_is_rejected_not_misread`
and `a_full_conversation_works_end_to_end_across_the_ffi_boundary` in `void-ffi`.
The first was checked against the old behaviour: with a per-poll reassembler it
fails.

---

## D-026 — Persistence reaches the apps, behind a key the platform holds

**Found, not planned.** The README said the engine persists. That was true in
Rust and nowhere else: no FFI function called `Engine::new_persisted` or
`Engine::restore`, and `void_engine_new` generated a fresh identity at every
launch — so every launch lost every contact, and every contact then saw a
stranger. On Android, rotating the screen did the same.

**Decided.**

- `void_engine_open(data_dir, kek, backing, now_ms)` restores this device's
  engine, or creates it on first launch. A key that does not open the existing
  database — wrong, or destroyed by a duress PIN — is `Locked`, and it never
  falls back to creating a new database in its place: that would silently
  replace the user's identity.
- **The key.** The platform generates a random 32-byte key-encryption key once,
  keeps it wrapped by its hardware keystore — the Secure Enclave on iOS, behind
  user presence per FR-ID-02; the Android Keystore, in StrongBox where the device
  has one — and passes it in at launch. `PlatformVault` wraps the database key
  under it with exactly `SoftwareVault`'s construction and reports the backing
  the platform stated (NFR-COMP-02). Every copy the core makes is zeroized
  before `void_engine_open` returns. Duress destruction is unchanged (D-017):
  the platform deletes its hardware key, which makes the database permanently
  undecryptable, then calls `void_engine_duress_destroy`.
- **Invitations persist** (`Kind::Invite`), written before the link exists, so
  there is no moment when someone could accept an invitation this device would
  not remember after a restart.
- **Fragments persist** (`Kind::Inbox`). The relay deletes each record as it
  hands it over, so a fragment of a message still arriving existed only in RAM,
  and a restart between two retrievals lost every multi-record message in
  flight — including a handshake, which is thirteen records long and so almost
  always spans several retrievals. Stored fragments are re-fed on restore and
  deleted once their message completes.
- **Outbox records carry the id of the message they deliver**, so a message
  queued before a restart moves to "Sent" after one.
- **`void_engine_messages`** gives the apps the stored history to show after a
  restart.
- **The app libraries unwind on panic.** They are built with a `mobile` profile
  (`panic = "unwind"`) instead of `release` (`panic = "abort"`). Under
  `release`, every `catch_unwind` in `void-ffi` and `void-jni` compiled to
  nothing and any panic in the core killed the app. `check_reproducible.sh` now
  checks the mobile artifacts too, since those are what ship.

**Why not a `KeyVault` across the FFI.** D-017 already rejected bridging a vault
through C callbacks, for good reason: it makes the boundary two-directional.
Passing the key in once keeps it one-directional.

**What it costs.** The key-encryption key is in application memory for the
duration of `void_engine_open`, as the database key already is for as long as
the database is open. `vault.rs`'s module docs already make the only claim this
supports — *not extractable from a locked device*, never *never in memory*.
Android does not yet gate the key behind user presence; iOS does. The
difference is stated here rather than hidden.

**Enforced by.** `a_pending_invite_survives_a_restart`,
`a_handshake_half_received_before_a_restart_still_completes` (checked against
the old behaviour: without stored fragments it fails),
`a_message_queued_before_a_restart_is_marked_sent_after_it` in
`void-client/tests/persistence.rs`; `an_engine_opened_twice_with_the_same_key_keeps_its_identity`
and `a_wrong_key_reports_locked_and_replaces_nothing` in `void-ffi`;
`a_platform_vault_reports_the_backing_it_was_given` in `void-store`.

---

## D-027 — Invitations are short links, with the invitation parked on the relay

**Relates to:** FR-DISC-01; replaces the multi-QR workaround in `QRCode.swift`

A full invitation carries the signed prekey bundle — an ML-DSA-87 identity key
and signature and an ML-KEM-1024 prekey, about 9 KB — so its link was about
14,600 characters and took thirteen QR codes to show. The apps split it into
`VOID1/i/n/` frames for the user to swipe through, and the scanners
reassembled them by frame count; every invitation had the same count, so frames
from two invitations mixed silently.

**Decided.** The apps hand out a short link, `void://i/<relay>#<secret>`, about
130 characters: one small QR code, and short enough to paste anywhere. From the
32-byte secret both sides derive the key the full invitation is encrypted under
and a queue on the relay (PROTOCOL.md §5.6). The inviter parks the encrypted
invitation in that queue through its ordinary outbox; whoever opens the link
collects it, opens it exactly as a full link, and sees who it is from before
choosing to connect (`Engine::open_invite`, then `Engine::confirm_invite`).
Full `void://c/` links still open.

- The name on an invitation comes from an encrypted setting (`invite_name`,
  empty by default) and is shown to whoever opens it. The inviter also names
  the invitation for its recipient, locally; whoever accepts takes that name.
  Contacts can be renamed. A first message is optional.
- Opening a short link expedites the next retrieval: the next emission slot
  collects instead of waiting out the jitter. It is still a slot — nothing
  leaves the grid (D-014) — and the jitter hides the link between a deposit and
  its collection, which does not exist here: the deposit was someone else's,
  made earlier, and the collection follows the user's own tap.
- An invitation that never arrives — its maker offline, or it was already
  collected — is reported after `INVITE_FETCH_TIMEOUT_SECONDS` rather than
  waited on forever. One opened on a different relay from this client's is
  refused at once (`WrongRelay`).
- The engine refuses to collect its own parked invitation: the relay deletes as
  it hands over, so collecting it would destroy it for the person it was made
  for.

**What it costs.**

- Opening a short link needs the relay reachable, where a full link opened
  offline. The handshake that follows needed the relay anyway.
- The inviter's outbox carries about ten extra records per invitation, at one
  per slot — so an invitation shown the moment it is made is collectable
  about fifty seconds later, and the person scanning it waits for that.
  `Engine::invite_upload_remaining` lets the app say so.
- The relay sees one more queue per invitation receive about ten records and
  later be emptied — the same shape an intro queue already has.
- An opened invitation is held in memory only while it is collected and
  confirmed. A restart in that minute costs a new invitation, because the relay
  has already handed the parked copy over.

**Reversal.** The full-link path is intact; making `create_invite` return
`invite::create(...).to_link()` again is one change.

**Enforced by.** `a_short_invite_link_fits_one_qr_code`,
`a_short_invite_opens_the_invitation_it_parked`,
`a_short_invite_derives_independent_key_and_queue`,
`malformed_short_links_are_rejected`, and
`a_multibyte_label_truncates_without_panicking` in `void-proto`;
`an_invite_polled_while_it_is_still_arriving_completes` (which opens the link
before the inviter has finished parking it), `scanning_your_own_invite_is_refused`,
`an_invite_on_another_relay_is_refused_clearly`, and
`a_cancelled_invite_is_never_answered` in `void-client`;
`an_expedited_retrieval_still_lands_on_the_grid` in the scheduler.

---

## D-028 — A call connects when its media arrives, and neither end rings forever

**Relates to:** D-024. **Found, not planned.** No call had been placed between
two devices (D-024, *What is not done*), and reading the path end to end showed
it could not have worked:

1. `void_call_media_send` and `_recv` each took `&mut` to the same struct with
   no lock, and both apps call them from two threads at once — a data race.
   Hanging up freed the handle while the receiving thread could still be inside
   `recv` (Android waited 500 ms for a receive that blocks for two seconds; iOS
   freed it from the main thread).
2. A receive that timed out partway through a frame threw away the bytes it had
   read, and every later frame was misaligned and failed to authenticate: any
   pause of two seconds made the rest of the call silent. A closed connection
   looked the same as silence, so a dropped call spun at full CPU still showing
   "Connected".
3. The caller only started accepting on its service once the relayed answer
   arrived — a second mailbox delay, about half a minute, during which the
   callee's audio was already queuing in a stream nobody read. That audio was
   then played, adding a delay the call never recovered from.
4. An offer carried no timestamp, so one that waited in the mailbox rang hours
   later. Nothing timed out: the caller rang forever. An offer arriving during
   another call was ignored by the apps while the engine kept it, refusing that
   contact's calls until restart.

**Decided.**

- **Separate halves.** The media stream splits into a sealer and an opener
  (`void_proto::call`), and the Tor stream into a reader and a writer
  (`void_tor::call`), each behind its own lock. The FFI handles are reference
  counted, so a free racing a call in flight leaves that call a live object.
  `void_call_media_close` wakes a blocked receive within about a tenth of a
  second; the platforms close, join their audio threads, then free.
- **Frames stay whole.** The reader keeps a partial frame across timeouts; the
  writer finishes a partial frame before the next, and drops new frames while
  the circuit is backed up rather than queue audio that is only delay.
- **Receive says what happened:** audio, authenticated silence, nothing, or
  closed. The apps end the call on closed, or after ten seconds of nothing.
- **The first authenticated frame is the answer.** The caller accepts on its
  service from the moment the offer is queued, and the callee's first frame —
  which only the holder of the offer's media secret can produce — marks the call
  connected (`mark_call_connected`). The relayed answer still goes out, and is
  ignored if the media got there first. The service accepts streams only for
  `CALL_PORT`, as its comment always claimed.
- **Timing.** An offer carries `sent_at`; one older than
  `OFFER_MAX_AGE_SECONDS` on arrival is a missed call and does not ring. The
  callee rings for `RING_TIMEOUT_SECONDS` and then tells the caller; the caller
  gives up on its own after `CALLER_TIMEOUT_SECONDS`. An offer arriving during
  any call is declined with the new `EndReason::Busy` and shown as missed.
- **Signals jump the queue.** Call signals go ahead of queued message fragments
  in the outbox and are never written to disk — one record per slot as before,
  but a ring no longer waits behind a long message or a parked invitation.
- **`PROTOCOL_ID` is `v3`**: the offer gained a field, and a v2 client would
  misread it. `void_protocol_id` is checked against the core's constant at
  compile time, and `PROTOCOL.md`'s header and `PROTOCOL_VERSION` now agree
  with it.

**The offer's age allowance is two minutes, not one.** It was first set to a
minute, from the reasoning that an offer takes one slot to leave and then
the callee's jittered retrieval. But an offer is four records whenever its
ratchet chain carries an ML-KEM step (D-005), and the caller's own retrievals
take some of its slots. Simulated, offers arrived after 15–60 seconds with a
tail beyond, and about one call in 300 was reported missed without ringing —
which showed up as two intermittently failing tests. Two minutes covers the
delay with room for the clocks of two phones to disagree. The cost is a caller
who waits up to three minutes when the callee's phone is off; when it is on,
the callee's own timeout reaches the caller sooner.

**What it costs.** A caller's service is reachable for the whole ring rather
than only after an answer, so the window in which it can be probed is longer.
Anyone who can reach it still has to produce a frame under the media secret,
which travels only in the ratchet-encrypted offer. A clock more than two
minutes behind the other phone's makes every call from it arrive as missed;
nothing detects that yet.

**What is still not done.** Everything D-024 says under *What is not done* is
still true: no call has been placed between two devices, and the platform
audio code cannot be exercised here.

**Enforced by.** `a_stale_offer_is_missed_not_ringing`,
`an_unanswered_call_times_out_as_missed_at_both_ends`,
`a_callee_that_stops_ringing_tells_the_caller`,
`an_offer_during_a_call_is_declined_busy`,
`call_signals_go_ahead_of_queued_messages`, and
`media_that_connects_first_is_the_answer` in `void-client/tests/end_to_end.rs`;
`media_survives_a_stall_mid_frame`,
`a_backed_up_writer_drops_new_frames_but_never_splits_one`,
`a_cancelled_receive_returns_promptly`, and
`the_service_waits_exactly_as_long_as_the_caller_does` in `void-tor`;
`the_split_halves_talk_to_the_other_end_independently` in `void-proto`;
`call_handles_survive_being_freed_mid_call_and_refuse_null` and
`call_events_encode_to_their_documented_layout` in `void-ffi`.

---

## D-029 — The apps run the engine on one thread, and can place a call

**Relates to:** D-025 to D-028, which changed the core's surface; the apps had
not followed. **Found, not planned,** while moving them onto it:

1. Neither app could place or answer a call. Both had the call screen, the
   incoming-call screen, and the disclosure, but nothing presented them, and no
   conversation had a call button.
2. "I've checked, continue", on a contact whose code changed, changed only the
   screen. The engine still blocked sending, so every send after it failed.
3. An Android release build would have broken every JNI call that returns an
   object. `void-jni` constructs `NativeTickResult` and its siblings by class
   name, which R8 cannot see, so it would rename or strip them — and every tick
   would read as offline.
4. From Android 12, `allowBackup="false"` no longer covers device-to-device
   transfer.
5. Android silences the microphone of an app in the background, so a call
   would have gone mute the moment the screen locked.
6. On Android the back button left the app from any screen, and the key
   storage screen was unreachable.

**Decided.**

- **One engine thread.** Every engine call runs on one serial queue: iOS's
  `CoreQueue` (a dispatch queue, not an actor, because the calls block and an
  actor would park a thread of Swift's small cooperative pool), and on Android
  a single-thread dispatcher. A tick holds the engine's lock while it waits on
  the network, up to two minutes over a stalled circuit; the interface never
  waits on it. Tor bootstrap and the relay attach run on their own threads,
  since neither holds the lock while it waits.
- **Launch opens the persistent engine** (D-026) with the key `KeyVault`
  releases. iOS: a P-256 key generated in the Secure Enclave, usable only after
  Face ID, Touch ID or the passcode, with the KEK sealed to it by ECIES in
  Application Support (excluded from backup, complete file protection); where
  no such key can be made — the Simulator, or no passcode set — a
  `ThisDeviceOnly` Keychain item, reported as Software. Android: a Keystore
  AES-GCM key in StrongBox, else the TEE, with the backing read back from
  `KeyInfo` rather than assumed, and the KEK sealed under it in
  `noBackupFilesDir`. A key that does not open the database is reported, and
  nothing is replaced.
- **The engine is the source of truth.** Contacts, names, trust, history, and
  delivery state are read back from it after each tick that changed something.
  A sent message shows "Waiting to send" until the scheduler has deposited it.
- **Tor at launch, and back after a drop.** Bootstrap, then attach the relay;
  when a tick reports offline, attach again, waiting from five seconds up to
  five minutes between tries.
- **Adding a contact, both ways round.** Show my code: one QR code, share and
  copy, and how long until it can be collected (from
  `invite_upload_remaining`), then "Sam joined". Scan or paste: "Getting their
  invitation…", then "Connect with Alex?" with the name it carried, editable,
  and an optional first message. Several invitations can be outstanding.
- **Calls are reachable.** A call button, the incoming-call screen, and the
  disclosure before connecting in either direction, with the microphone asked
  for at that moment and never at launch. The caller accepts from the moment
  the offer is queued and takes the first authenticated frame as the answer
  (D-028). A call ends when its connection closes or ten seconds pass with
  nothing authenticated. Hanging up while the offer is still being queued
  withdraws it; before, the hang-up reached the engine first, found no call,
  and the offer went out anyway. iOS declares background audio; Android runs a
  foreground service of type microphone while a call's audio runs, whose
  notification says a call is in progress and not with whom.
- **Audio, as planned.** iOS: voice processing for echo cancellation, 16 kHz
  mono cut into exact 20 ms frames, a paced sender thread instead of network
  sends from the audio tap, the player connected in the decoder's format, Opus
  packet descriptions set, playback capped at about 400 ms, interruptions
  handled. Android: the encoder's setup buffers are no longer sent as audio,
  every ready packet is drained, the decoder is given the Opus identification
  header and delays it never had, capture feeds a bounded queue that a paced
  sender drains, playback never blocks and is capped at about 400 ms, echo
  cancellation and communication mode are on, and teardown is close, join,
  release, free — in that order.
- **R8 keeps the JNI result classes**, and `dataExtractionRules` excludes
  everything from cloud backup and device transfer. The database and the
  sealed key are in `noBackupFilesDir` regardless.

**How this was checked, and what was not.** No Mac and no Android device were
available.

- *Swift.* The files that call the core — `VoidCore.swift`, `VoidCall.swift`,
  `CoreQueue.swift` — were type-checked on Linux with Swift 6.4 against the
  header cbindgen generates from the current source, then compiled and run
  against the real core: in-memory and persisted engines, invitations, error
  mapping, the milliseconds guard, the right key and a wrong one. That found a
  crash before it shipped: the byte reader indexed an array slice from zero,
  and would have trapped on every contact list. `AppState.swift` and
  `CallAudio.swift` were type-checked against minimal stand-ins for Combine
  and AVFoundation. The SwiftUI views and `KeyVault.swift` were only
  syntax-checked. Nothing has been built with Xcode.
- *Kotlin.* The app compiles against SDK 34 and assembles
  (`./gradlew assembleDebug`), and lint reports no errors — it found one, a
  missing microphone permission check, now fixed. `VoidCore.kt` and
  `Engine.kt` were run on a desktop JVM against the real core through
  `void-jni` built for Linux, so D-023's "never run in a JVM" no longer holds
  for the shim itself.
- *Android, running.* `scripts/build_android.sh` cross-compiled `void-jni`
  for arm64-v8a and x86_64 with NDK r30 — the first time it was built for
  Android at all — and the app ran on two emulated phones (API 34, x86_64),
  with a local `void-relayd` published as an onion service by C-tor, over the
  live Tor network. Every item on the plan's device list passed except the QR
  camera (the emulators have none; the link was pasted instead): launch and
  onboarding; the Keystore key and persistent engine, surviving a restart and
  a rotation; Arti bootstrapping inside the app; an invitation made offline;
  adding a contact both ways round, the invitation carrying its maker's name;
  messages both ways, "Waiting to send" becoming "Sent", history surviving a
  restart; a call placed, rung in eight seconds, answered, connected in six,
  muted, and hung up from either end; the call held for over a minute with the
  callee's screen locked; killing the callee ended the call on the caller at
  once; airplane mode, with backoff, reconnection, and a message held by the
  relay delivered after it. The audio was a silent virtual device, so the media
  path is proven and what a voice sounds like is not.
- *What running found, fixed:* an attach that hung for over six minutes
  inside Arti's onion-service connect, keeping the phone offline with no retry
  (both `void-tor` connects now give up after `CONNECT_TIMEOUT`, and the app's
  backoff retries); Android's Opus decoder always producing 48 kHz, played into
  a 16 kHz track (playback now follows the decoder's output format); a hang-up
  shown to the other end as "The connection dropped" (a closed connection now
  reads "Call ended", and "dropped" means ten seconds of nothing on an open
  one); and the key-storage screen promising "your passphrase" on a phone
  with software-only key storage, where the app never asks for one (the core's
  description is now true of every software case).
- *Seen once: a stalled circuit.* One call ended itself after about 40
  seconds. Its logs show both phones' decoders receiving their last frame at
  the same moment, and both phones' ten-second stall timers ending the call
  ten seconds later, a tenth of a second apart. The circuit carrying the call
  stalled in both directions; neither app hung up. The logs do not say why.
  The callee's screen had locked seven seconds earlier, but the next call held
  for over a minute with it locked, and a circuit on the live network can
  stall with no help. Nothing reconnects a call whose circuit stalls: it ends,
  and the user calls again.
- The iOS app has not run, and no build of either app has run on physical
  hardware. D-024's rule — treat calls as unproven until someone has held a
  conversation — stands for iOS, and for real audio on both. *(The iOS app
  has since run on the Simulator: D-031.)*

**Enforced by.** `QRCodeRenderTests` (a real short link from the core renders
as a code that CoreImage's detector reads back as the same link),
`InvitationBoundaryTests`, and `QRCodeUITests`, in CI's macOS job; the
bindings checks in CI's `app-bindings` job (`scripts/check_ios_bindings.sh`,
`scripts/check_android_bindings.sh`); and the Android build, lint, and
cross-compile in CI's `android` job.

---

## D-030 — A deposit the relay refuses waits its turn, and duress leaves no identity behind

Two items the review that produced D-025 to D-028 deferred.

**A refused deposit held up every contact.** The outbox sends one record per
slot, always the one at its head, and a refused record stayed at the head. A
refusal carries no reason — one would be an oracle — and its causes (one
queue's deposit rate, its capacity) pass, so the record is kept. But every slot
went to retrying it, and every other contact's messages waited behind one
queue's limit. Now a refused record moves to the back of its class (a call
signal behind the other signals, a message fragment behind everything) and is
retried in turn. Retrying costs nothing a relay or observer can see: the slot
carries a frame either way. Nothing is ever given up on.

**Duress left the identity in memory.** `Engine::duress_destroy` cleared
sessions, invitations and calls, and destroyed the store, but the identity's
secret keys stayed in the process until the platform freed the engine. Now it
replaces them with a stand-in derived from fixed zero seeds, which belongs to
nobody — dropping the real keys, which wipe themselves — resets the settings
(the name the user went by) and the relay address, and drops the store once it
is destroyed, so nothing writes to it afterwards. D-017's split is unchanged:
the platform still destroys its hardware key first.

**Enforced by.** `a_queue_the_relay_keeps_refusing_does_not_hold_up_other_contacts`
(checked against the old behaviour: the other contact never received) in
`void-client/tests/end_to_end.rs`; `duress_destroy_wipes_memory_and_leaves_the_database_unopenable`,
which now also requires the identity and the name to be gone, in
`void-client/tests/duress.rs`.

---

## D-031 — The iOS app runs: the core gets the stack it needs, and Tor a private directory

**Found, not planned,** the first time the iOS app was built with Xcode since
D-029, on a Mac with Xcode 26.6 and the iOS 26.5 Simulator. CI's iOS job had
failed on every run since D-029 because of the first of these.

1. **It crashed at launch, before any screen.** SIGBUS, "Thread stack size
   exceeded", inside `ml_dsa::VerifyingKey::new`: opening the engine generates
   the identity, and that ran on a dispatch queue, whose threads have 512 KiB
   of stack on iOS. The core's own end-to-end tests, built with the profile
   the app links, overflow at 512 KiB and pass at 576. In CI the unit tests'
   host app crashed the same way before a test began ("Early unexpected exit,
   operation never finished bootstrapping"). Android is spared by margin, not
   by design: its threads default to about 1 MiB.
2. **Once it launched, it was offline for good.** Arti refused to bootstrap,
   "problem with filesystem permissions", in well under a second, and the app
   retried with backoff indefinitely with nothing on screen to say why.
   `FileManager` creates directories 0755, and Arti wants its state and cache
   readable by their owner only.

**Decided.**

- **Every thread that calls the core is the app's own, with 8 MiB of stack.**
  `CoreQueue` is now a thread rather than a dispatch queue, with its own
  repeating timer, and keeps D-029's rules: an engine call never overlaps
  another, and a slow tick delays the next rather than piling up. Unlocking,
  Tor bootstrap, the relay attach, and call setup run on `CoreThread.detach`;
  the call audio threads set the same stack size. The stack is address space
  reserved up front; only the pages a call touches are ever backed.
- **Every directory the app makes is 0700,** and one an earlier build left
  0755 is closed again at the next launch.

**How this was checked.** `xcodebuild test` on the Simulator: the unit tests
and the QR code UI test pass. Then the app ran on two Simulators over the live
Tor network, against a local `void-relayd` published as an onion service by
C-tor, driven by a UI test on each phone. In order: Tor bootstrapped and the
relay attached inside the app; an invitation was made, its link read back off
the screen's QR code with CoreImage's detector, and parked on the relay in
about a minute; the other phone pasted the link, collected the invitation in
ten seconds, showed "Connect with Ada?" with the name it carried, and
connected; the inviter showed "Bea joined" ninety seconds later. Both apps
were then relaunched: each contact came back from the encrypted database, a
message went from the inviter ("Sent" ten seconds after sending) and arrived
thirty-four seconds after it was sent, and was still there after the
receiver's own restart; and the reply was "Sent" eight seconds after sending
and arrived sixteen seconds after it was sent.

What this did not check: the Secure Enclave key (the Simulator has none, so
the app used the Keychain and said Software), the QR camera, calls, and any
physical device. D-024's rule on calls stands for iOS.

**Enforced by.** `AppDirectoriesTests` (both fail against the old code, which
left the directories 0755); the bindings check, which now requires the core
queue's thread to have `CoreThread.stackSize` of stack, a cancelled timer to
stop, and an identity to be made on it; and CI's iOS job, whose host app no
longer crashes.

---

## D-032 — Files travel beside a message: sealed, padded, and parked on the relay

**The constraint.** A message leaves the phone as one 1,024-byte record per
five-second slot whether or not there is anything to send (D-015). That rate
is the defence against traffic analysis, and it is about 200 bytes a second: a
1 MB photo would take an hour and a half, and `MAX_FRAGMENTS` caps a message at
about half a megabyte anyway. Files cannot go that way.

**Decided** (PROTOCOL.md §9, §13a, §13c).

- **A file is a blob on the relay; only a pointer goes through the ratchet.**
  The sender seals the file in 1,984-byte chunks under a key made for that file
  alone, each chunk bound to its index, the chunk count and the blob by the
  AEAD's associated data, and uploads them. The pointer (token, key, real
  size, chunk count, name, media type, dimensions, caption) is message content
  kind 3: a record or two, like a short message, and to the relay
  indistinguishable from one.
- **The chunk count is padded** with Padmé (Nikitin et al., PETS 2019), with a
  floor of eight chunks, so every file up to 15.5 KiB looks the same and a
  larger one leaks O(log log n) bits of its size for at most 12% more bytes.
  The limit is 48 MiB.
- **Four relay frames carry blobs**: `BlobPut`, `BlobGet`, `BlobChunk`,
  `BlobDelete`, still 2,048 bytes each (`CHUNK_LEN` was chosen so a sealed
  chunk with its token, index and count fills a frame body exactly). A client
  sends them on a Tor stream of their own over an isolated circuit, 48 frames
  in flight, at whatever speed the circuit allows.
- **The relay keys a blob by a hash of its token,** so its table holds
  addresses, not the capability that names them. Chunks are write-once and the
  first fixes the count; an upload unfinished after an hour is deleted, and
  every blob after seven days; the store holds at most 1 GiB, counted as chunks
  arrive rather than as blobs are announced (`--blob-ttl-days`,
  `--blob-capacity-mb`). Blobs live in memory, like queues.
- **The recipient fetches every chunk, padding included, then deletes the
  blob,** so a download is the size of the upload. The apps fetch a file of up
  to 12 MB as soon as its pointer arrives and wait for a tap above that.
- **Files at rest stay sealed.** Both ends keep the chunks as they travelled,
  under `attachments/` in the app's private data directory; the key lives only
  in the encrypted database. Destroying the vault key therefore leaves every
  kept file unreadable even before duress deletes the directory, which it
  also does. Files no message points at any more are swept every ten minutes.
- **A name from the other end is hostile input.** It is cut to its last path
  component, with control and bidirectional-override characters removed, and a
  media type that is not `type/subtype` becomes `application/octet-stream`: on
  decode, whatever the sender did. The iOS app re-encodes a photo as JPEG at
  most 2,048 pixels on a side before sending it, which drops its location and
  camera metadata.
- A file to a contact whose key changed is blocked, as a message is.

**What it costs, said rather than hidden.**

- **A transfer is visible on the sender's connection** as a burst about the
  padded size of the file, and on the recipient's when they fetch it. The
  constant-rate lane covers messages, not files. The send sheet says so: "Files
  travel to the relay encrypted, over a connection of their own. Someone
  watching your connection can see that you sent something about this size."
- **A relay that logs can link a blob to its pointer by time.** The upload and
  the deposit of its pointer happen seconds apart, and so do the recipient's
  retrieval and download. Isolated circuits take away the circuit as a link,
  not the clock. This joins the retrieval-shape item under "Open".
- The recipient downloads the padding too, and a blob nobody collects occupies
  the relay for a week. A full relay refuses uploads, which the sender sees as
  a send that failed and can be retried.

**Reversal.** Additive: a client that never sends kind 3 never touches the blob
frames. Kind 3 is half of why `PROTOCOL_ID` is now `v4` (D-033 is the other
half): a `v3` client cannot read an attachment, so the two must not complete a
handshake at all.

**Enforced by.** In `void-proto`: `a_relay_cannot_reorder_truncate_or_move_chunks`,
`a_chunk_round_trips_and_every_sealed_chunk_is_one_size`,
`padding_hides_small_files_entirely`, `padme_matches_the_published_examples`,
`the_blob_id_is_not_the_token`, `a_decoded_name_is_sanitised_whatever_the_sender_did`.
In `void-relay`: `the_table_holds_the_id_not_the_token`,
`a_chunk_cannot_be_replaced_but_can_be_resent`,
`capacity_counts_bytes_that_arrived_not_bytes_announced`,
`unfinished_uploads_and_expired_blobs_are_swept`,
`deleting_is_silent_about_whether_there_was_anything`. In `void-client`:
`a_blob_crosses_the_relay_and_opens_at_the_other_end`,
`an_interrupted_upload_can_simply_run_again`,
`an_attachment_pointer_is_indistinguishable_from_a_message_to_the_relay`,
`an_attachment_to_a_contact_whose_key_changed_is_blocked`,
`an_attachment_and_its_key_survive_a_restart_at_both_ends`. In `void-ffi`:
`a_file_crosses_the_boundary_end_to_end` (two engines and a relay, a file in at
one end and the same bytes out at the other),
`duress_removes_every_sealed_attachment_too`,
`an_attachment_too_large_to_send_is_refused_before_anything_is_written`.

---

## D-033 — Video calls: the voice call's lane, bigger, and still one size

**Decided** (PROTOCOL.md §13b).

- **A video call is a call whose offer says so.** The offer gains a flags byte,
  inside the ciphertext like the rest of it; bit 0 is video, and an offer with
  any other bit set is refused rather than read as a voice call. Both ends then
  use the video frame size for the whole call.
- **Video does not get packets of its own.** Every 20 ms frame carries its 120
  bytes of audio and a 560-byte video slice, sealed together: 704 bytes on the
  wire against a voice call's 142, about 282 kbit/s each way. An encoder's
  output tracks motion the way a variable-bitrate voice codec tracks speech,
  so the encoded stream is cut into slices and padded, and when there is
  nothing to send (between frames, or with the camera off) the slice is empty
  and the frame is the size it always is. Turning the camera off is a flag
  inside the encryption, so the other end shows a placeholder rather than a
  frozen picture, and nothing on the wire changes.
- **The core does not know the codec,** as it does not know Opus. A unit of
  video is opaque bytes with a keyframe flag, a rotation and a timestamp. The
  apps agree on H.264 in Annex B form, with the parameter sets before every
  keyframe so a receiver can start at any keyframe.
- **Loss costs pictures, never the call.** The media writer drops frames
  rather than queue behind a stalled circuit (D-028), so a unit can lose a
  slice. The receiver notices any gap in frame sequence numbers, discards the
  broken unit and everything after it until a keyframe (a decoder fed a frame
  whose reference is missing shows garbage), and asks for a keyframe in its own
  slices. The sender makes one unless one is queued, in flight, or less than a
  second old, so two ends cannot ask each other into a loop; and a sender a
  second behind drops delta frames and makes a keyframe. Anything malformed in
  a slice is loss too, never an error that could end the call.
- **iOS** encodes with VideoToolbox (H.264 baseline, 360×480 at 15 frames a
  second, about 150 kbit/s on average and capped at 22 KB/s, under the lane's
  27.6 KB/s) and shows the picture with `AVSampleBufferDisplayLayer`. The
  Simulator has no camera, so there the app sends a moving test pattern.
- **Android** has the same design over Camera2 and MediaCodec, written with
  this change but not yet built or run.
- **The disclosure grows.** Before a video call, in both directions, the app
  shows `VIDEO_CALL_DISCLOSURE` after D-024's: "On a video call they see what
  your camera sees until you turn it off. A video call is a bigger stream than
  a voice call, and someone watching your connection can tell the two apart.
  Turning your camera off does not change what they see: the stream stays the
  same size either way."

**What it costs.** A video call is distinguishable from a voice call by its
rate to anyone watching either end's connection, and the disclosure says so.
The picture is small and soft: a 224 kbit/s video lane is what an onion
circuit sustains comfortably, and several times that is not. Turning the
camera off saves no bandwidth, by design. Latency is the voice call's (D-028),
plus a frame or two of encoding.

**Reversal.** An offer without the flag is a voice call, and the voice path is
unchanged; dropping video means never setting the bit. The flags byte is the
other half of `v4`.

**Enforced by.** In `void-proto`: `a_video_frame_carries_audio_and_a_slice_at_one_size`,
`the_two_modes_cannot_open_each_others_frames`, `the_video_flag_travels_in_the_offer`,
`the_video_disclosure_says_what_is_true`, `every_slice_fits_the_lane_whatever_is_queued`,
`camera_off_travels_in_every_slice`,
`a_dropped_frame_mid_unit_loses_the_unit_and_asks_for_a_keyframe`,
`keyframe_requests_are_held_off_while_one_is_on_its_way`,
`hostile_slices_cost_pictures_never_the_call`, and the rest of `video::tests`.
In `void-client`: `a_video_offer_rings_as_a_video_call`. In `void-ffi`:
`a_video_call_says_so_in_its_events`, `video_entry_points_refuse_null_and_voice_calls`.

---

## D-034 — The iOS app's look, and the relay it talks to is configuration

**The look.** One palette, avatar and set of controls (`ios/Void/Theme.swift`)
across every screen: a chats list with search and the connection's state in
words, a conversation with day separators, grouped bubbles, delivery state in
words and a menu for photos and files, call screens that carry video, and a
Security tab. Two rules hold throughout. FR-UI-03: security state is words,
never only a colour or an icon to learn — a badge says "Verified", "Not
verified" or "Code changed", and colour only reinforces it. NFR-COMP-04: every
control has a spoken label, and decoration (avatars, the mark) is hidden from
VoiceOver. An avatar's colours come from the contact's fingerprint, stable and
different between contacts, and are decoration only: comparing people is what
the security code is for. The icon, an eclipse, is drawn by
`tools/icon/make_icon.swift`, so it can be rebuilt from source.

**The relay address** was a constant in `RelayConfig.swift`. It is now the
`VOID_RELAY_ONION` build setting in `ios/project.yml`, carried through
Info.plist and read at run time; Android's `RelayConfig.kt` holds the same
address. `scripts/run_dev_relay.sh` runs a development relay on one machine
with its onion key in `.dev-relay/` (gitignored), so the address survives
restarts. It is a development relay, not a deployment: PRD §13.3 is still open.

**A physical device.** The app was built, signed with a development profile,
installed on an iPad Air (M3) running iPadOS 27.2.1, and launched, from Xcode
26.6. That is all this entry claims about hardware.

---

## D-035 — Groups are pairwise messages, with the maker as the one source of truth

**Decision.** A group is a member list and a name, held by every member. Its
messages travel as ordinary pairwise messages (content kind 4), one copy per
member, each over the session with that member (PROTOCOL §13d). The member who
makes the group is its admin: the only one who adds, removes or renames, and
the one who forwards each post to the members its author cannot reach.

**Why pairwise, not a group key.** A shared sender key (Signal's approach) or
MLS would send one copy instead of N, but each brings a second key schedule
with its own forward-secrecy and post-compromise story, its own state to
persist and repair, and its own post-quantum question, all to answer again.
Pairwise copies inherit everything the existing sessions already have: the
hybrid handshake, the ratchet's PQ steps, fixed-size records, the
constant-rate scheduler. The cost is traffic, N copies of every post, which is
why `MAX_MEMBERS` is 32: at the scheduler's one record per five seconds, a
short post to a full group takes about two and a half minutes to leave.

**Why one admin.** With every member able to change the roster, two changes
made at once need a merge, and a merge done differently on two devices splits
the group. One writer, with an epoch that only rises, cannot diverge. The
admin is also the one member guaranteed a session with everyone, which is what
makes forwarding possible.

**What forwarding costs, said plainly.** Members who are not each other's
contacts have no session between them. Without forwarding, half of a typical
group would never hear the other half. With it, they do, but for those posts
they have the admin's word for who wrote them, not the author's own
authentication, and the forwarded copy flows only while the admin's app runs.
A receiver accepts that claim only from the admin and only about someone on the
roster. The app says that members who are not your contacts are named by the
group's maker, and the group screens say that messages pass through the maker.
A member who is your contact also sends to you directly, and whichever copy
arrives first is the one kept.

**Leaving.** A member's `Leave` goes to the admin, who removes them and tells
everyone. The admin leaving closes the group, since no one else may change it.
A removed or departed member keeps the history, which retention then expires.
A new member sees messages from when they joined, not before: there is no
history to give them that was ever encrypted to them.

**Files.** Every member fetches the same blob, so no member deletes it after
fetching, unlike a one-to-one file (D-032). It expires after the blob TTL.

**Not done.** Calls in groups (D-024 calls are two onion services meeting).
Handing a group to a new admin. Reading the roster's names from anywhere but
the admin: a member you do not know is shown by the name the admin gave them.

**How this was checked.** `tests/groups.rs` in `void-client` runs three
engines through one relay: Ada makes a group with Bea and Cal, who are not
each other's contacts. Bea's post reaches Cal once, credited to Bea; Cal's
reaches Bea; Ada removes Cal, who can then no longer send; Bea leaves, and Ada
drops her. A second test shows a member cannot rename the group or change its
members, and no one can add someone who is not a contact. `tests/persistence.rs` shows a
group, its roster and its history survive a restart. The two-Simulator
UI test (`scripts/run_ios_e2e.sh`) makes a group over Tor and exchanges a
message each way in it.

---

## D-036 — Adding a contact survives leaving the app

**Reported:** adding a contact did not work between two physical phones,
either way round (a scanned code or a sent link). Every earlier end-to-end run
kept both apps in the foreground throughout; on a phone, adding someone almost
always means leaving Void — to send the link in Messages, or to copy one from
there — and iOS suspends an app within seconds of that.

What leaving did, and what changed:

- **The link could be sent before the invitation existed.** "Share link" and
  "Copy" worked the moment the code appeared, while the invitation was still
  being parked on the relay at one record per slot (about a minute). Switching
  apps to send it suspended the upload, and the other person's phone waited
  for an invitation that was not there, giving up after ten minutes. Now both
  buttons wait until the invitation is on the relay, and the status line says
  to keep Void open until then. The QR code still shows at once: scanning in
  person happens with both apps open, and the collecting phone waits.
- **Coming back froze the app for minutes.** iOS drops the connection while
  the app is suspended, without the Tor stream noticing. The first exchange
  after returning blocked for `void-tor`'s I/O timeout — two minutes — holding
  the engine; only then did the app learn it was offline, and then it waited
  out a backoff that could have grown to five minutes. Now the timeout is
  thirty seconds (the relay answers every frame at once, so a healthy circuit
  never comes near it), and returning to the foreground resets the backoff
  and attaches a fresh circuit straight away if the app was gone for more than
  twenty seconds or was offline.
- **Leaving cut work off mid-step.** The app now asks iOS for the usual
  finishing-up grace (about thirty seconds) when it goes to the background,
  and keeps ticking through it. It is not background messaging: nothing runs
  after the grace ends, and D-015 is unchanged.
- **A tapped link opened nothing.** `void://` is now registered, so a link
  tapped in another app opens Void on the invitation. The shared text says
  what to do if the messaging app does not make it tappable, and pasting the
  whole message works: Void finds the link inside it. A Paste button reads
  the clipboard without iOS's paste prompt.
- **The scanner said scanning was unavailable on a phone that had never used
  the camera.** `DataScannerViewController.isAvailable` is false until camera
  access is granted, and nothing asked for it. The scan sheet now asks, and if
  access was refused, says so and links to Settings.

**How this was checked.** The two-Simulator run (`scripts/run_ios_e2e.sh`)
now does what a person does: Ada waits for the code to be ready, goes to the
home screen for a minute while "sending" the link, and comes back; Bea is
also away for a minute before pasting the whole message, not just the link.
Not yet checked on two physical phones.

---

## D-037 — The relay keeps a record until the client says it arrived

**Problem.** `Retrieve` deleted a record as it handed it over. If the answer
never reached the client — a circuit that died, a phone that slept, a thirty-
second I/O timeout — the record was gone, and nothing anywhere knew. A parked
invitation and a handshake are each about a dozen records; losing any one lost
the contact, permanently and silently. On a phone, over Tor, that is not rare.

**Decision.** A new frame, `Collect` (type 14): the client names, by digest,
the record it received last; the relay deletes that one and hands over the next
without deleting it. The client processes each record, and flushes anything it
stashed, before the request that acknowledges it goes out. A lost answer costs a
second delivery; the client recognises the repeat by its digest and processes
it once. An acknowledgement that matches nothing is ignored, so retrying is
always safe. The relay learns nothing new — it could compute the digest itself
— and keeps no per-delivery state.

`Retrieve` still works, for clients from before this. A client meeting a relay
from before this gets `Refuse` to its first `Collect`, asks once with
`Retrieve`, and collects from that relay the old way for the rest of the
connection; so the app and the relay can be updated in either order.

**Also: an opened invitation keeps what it collected.** Every fragment of a
parked invitation is stored as it arrives (`FragmentSource::Fetch`) and kept
until the invitation is used. Cancelling, scanning the same code again, or a
restart used to throw those away — and the relay, having handed them over,
would not hand them over again, so the second attempt waited forever. Now
opening the same link again starts from what is stored. And the scanning side
waits for an invitation as long as one can be valid (a day), not ten minutes:
the code's maker putting their phone away before it finished parking made the
wait run out, and it finishes as soon as their Void is open again.

---

## D-038 — Two sessions with one contact are settled, not dropped

**Problem.** A new session with someone who is already a contact replaced the
old one on this side only. Two people scanning each other's code at once each
replaced the session the other was about to use: both ends listed each other,
and no message ever arrived either way. Someone who scanned a code whose maker
then withdrew it held a session the other side never would — and was then
refused (`AlreadyConnected`) when trying again with a new code.

**Decision.** The replaced session is kept as a *standby*: still collected
from, never sent on. Whatever arrives on it is delivered. When something
arrives on the standby, the other side holds it and is using it, and both ends
settle on one session the same way: the one with the lower session id
(a hash both compute from the session's queue pair), unless the primary has
never heard back at all, in which case the standby, which just did. Each end
then sends a `Confirm` (content kind 5) on the session it settled on. A
`Confirm` arriving on a primary that is the lower id means the other end is
there for good — nobody steps down from the lower one — and the standby is
dropped after one more full collection: the other end's outbox goes out in
order, so whatever it sent on the standby before confirming is already on the
relay by then, however long either phone was away. (A ten-minute grace was
tried first; the randomised trials found a phone away longer than that with a
message still queued.) A standby never heard on is kept until its handshake
could no longer be accepted (three days), then dropped.

`Confirm` also goes out from whoever accepts a handshake, so the person who
scanned a code is told they are connected — not just that their half left.
Connecting again with someone this side has heard from asks first
(`confirm_invite_again`); with someone it never heard from, it is a retry and
just happens. Intro queues are collected oldest invitation first, so two
handshakes from one person collected together leave the session they made
last.

**How this was checked.** `crates/void-client/tests/adding_contacts.rs`: two
persisted engines and a relay, with requests and answers lost on the way
(including after the relay acted), cancelling and rescanning, restarts
mid-way, both people scanning each other, retrying the other way round after a
withdrawn code, and a second code while the first handshake waits — with
phones away for up to twenty minutes at a time. A trial passes only if, at the
end, a message each way arrives. Run as 10,000 randomised trials; and 1,000 of
both people scanning each other with both phones away three-quarters of the
time and one exchange in eight lost.

---

## D-039 — The scanner and the code are built for one phone reading another

**The scanner** now drives the camera through AVFoundation instead of
VisionKit's `DataScannerViewController`, which needs an A12 or later, which
this app never restarted after an interruption — a call, a notification
banner, Control Center — and which leaves the choice of lens and focus to
itself. Every frame is
read by both AVFoundation's QR reader and Vision's; the back camera is the
kind that switches to its ultra-wide lens for a close subject where there is
one, or else zoomed by Apple's recipe so that a code filling the frame is also
far enough away to focus; an interruption pauses and resumes it; a code that
isn't Void's says so. The Simulator has no camera, so in debug builds
`VOID_TEST_SCAN_IMAGE` gives the scanner a picture to read instead, through
the same decoder; the two-Simulator run uses it with a screenshot of the other
phone's code.

**The code** is black on white whatever the appearance, with the four-module
white margin the QR standard asks for (CoreImage's generator leaves one), every
module a whole number of pixels, larger on screen, untouched by Smart Invert,
and shown at full screen brightness, as Wallet does. Error correction stays at
M: against glare, L, M and Q read the same share of damaged pictures, and Q's
denser code read fewer small ones.

**Both phones stay awake** while the add-contact screen is open, and after
"Connect" the screen stays, showing the reply leave and then the other side
confirm, instead of closing at once — the step most often lost was a phone put
away the moment Connect was tapped.

---

## D-040 — Faster: one record a second, collection within five, queues asked at once

**Asked:** messaging, files and adding contacts as fast as possible. Nearly all
the waiting was the pacing D-014 chose: one record every five seconds, and
collection at a random point up to thirty seconds out. A parked invitation and
a handshake are about a dozen records each, so adding a contact took minutes.

**Decided by the owner, knowing the costs:**

- `PAD_INTERVAL_MS` is 1,000. Everything leaves five times sooner. The cost is
  data and battery while the app is open — about 15 MB an hour, both
  directions counted, against about 3 before — and NFR-PERF-03's 50 MB/month
  no longer holds; the budget test now pins the new figure. It is still one
  constant for everyone, so it identifies no one; during the changeover an
  older app at five seconds is distinguishable from a newer one, and the two
  still talk.
- `RETRIEVAL_JITTER_MS` is 5,000. Messages arrive in seconds. The cost is the
  one D-014 named: a relay comparing deposit times with collection times
  matches them within five seconds, not thirty. It still sees only that, not
  content or identities, and every frame is still on the grid.

**Free, and done regardless:** collection asked each queue in turn — a
challenge and an answer per queue, two Tor round trips each — while the send
slots waited, so the more contacts someone had, the slower everything was.
Now every queue is asked in one batch per round (`Transport::exchange_batch`;
the relay answers frames in order on one stream), so a collection costs two
round trips however many queues there are. The relay sees exactly the frames it
did. And a retrieval never takes two slots in a row while something waits to be
sent: with the shorter jitter, a circuit slower than a slot found a retrieval
due at every slot and sent nothing. The relay already tells a real deposit from
padding, so letting the deposit go first tells it nothing new. The app ticks four times a slot so a slot is not missed by most of a
second, and wakes the interface only when something changed.

**Measured** on two Simulators over the live Tor network: a code ready in
13 seconds (was 61–130), the scanning side's invitation in 12–19 (was 69–125),
confirmed 23–31 seconds after Connect (was 165–187), and a message across in
2–5 seconds. Files themselves were already sent at the circuit's speed on a
circuit of their own (D-032); only their one-record pointer is paced, and that
now goes in about a second. 10,000 randomised contact trials and 1,000 of both
people scanning each other, at the new pace: none failed.

---

## Open, and deliberately so

**PRD §13.3 — who runs the relays.** Not resolved. The code supports any
deployment model: relays are interchangeable, hold no keys, and a client can
point at any onion address. The decision is operational and political rather
than technical, and making it in code would be pretending otherwise.

**PRD §13.4 — push on or off by default.** Implemented as off (FR-NOTIF-04),
with the anonymity-set argument for on-by-default recorded but not acted on.
Changing it is one field in `Settings::default()`. The UI is built so that
either default is presented honestly (FR-UI-06).
*Superseded by D-052: on iOS, push is now always on.*

**PRD §13.5 — Path A versus Path B.** The PRD recommends Path B and this
codebase implements it. §2.3's own caveat stands: if the product's purpose is
specifically to resist an adversary with visibility into both endpoints, Path A
is correct and the honest move is to contribute to Briar.

**PRD §13.6 — build versus contribute to SimpleX.** Unanswered here, because
it is not a question code can answer. The PRD is right that it deserves a
written answer before this goes further.

**Retrieval shape, and what a hostile relay can link.** Recorded here as
open until D-048, which closed the part that was identifiers: one connection
collecting all of a client's queues in a burst, and a conversation keeping one
queue id for life. What remains open is timing — which lanes are active
together, a collection soon after a deposit — and counting deposits per
mailbox to tell cover from real; D-048 says why it stops there.

**Blob timing (D-032).** The same kind of exposure, for files: a relay that
logs can pair a blob's upload with the deposit of its pointer seconds later,
and a retrieval with the download that follows it. Isolated circuits remove
the circuit as the link but not the clock. Delaying the pointer, or the
download, by a random interval would blunt it at the cost of the file arriving
later; that choice is recorded here rather than made.

---

## D-041 — A call can be left on screen and come back, and a voice call can turn video on

**Asked:** use the rest of the app during a call, and turn video on and off in
a call.

- **The call screen tucks away.** A button at its top returns to the app; the
  call carries on, and a bar across the top of every screen shows who, for how
  long, mute and hang up, and goes back to the call when tapped. In a video
  call the other person's picture floats over the app in a small window that
  can be dragged to any corner. An incoming call always comes up full screen.
- **A voice call can turn video on, one direction at a time** (PROTOCOL.md
  §13b). Frames carry a control byte in the padding of their audio area —
  invisible to a client from before it — saying "I can switch", "my next frame
  is video-call size", and "send me a keyframe". An end whose camera turns on
  sends the switch on its next frame once the other end has said it can, and
  is video-sized from the frame after; the other end follows at the same frame
  because frames go whole and in order. Its picture appears at the other end,
  which can turn its own camera on the same way. Turning a camera off
  afterwards leaves the frames video-sized, as in any video call.
- **Before the camera turns on, the user reads what it costs**: the video
  call disclosure, from the core, as before a video call.

**What it costs.** From the moment an end turns its camera on, its stream is a
video call's — about 282 kbit/s against 57 — for the rest of the call, and
someone watching the connection can see when that happened, as they can tell a
video call from a voice one (D-033). A call with an older Void stays a voice
call; the camera button says they need the latest version.

**Enforced by.** In `void-proto`:
`control_flags_ride_in_the_padding_and_never_cost_audio`,
`a_receiver_from_before_the_flags_hears_the_audio_and_nothing_else`,
`a_voice_call_switches_to_video_size_at_one_frame_both_ends_agree_on`. In
`void-tor`: `a_voice_call_grows_to_video_size_mid_stream_without_losing_a_frame`.
The two-Simulator test turns a voice call's camera on and checks the picture
arrives, and leaves and returns to the call screen.

---

## D-042 — Profile pictures travel like files, and are kept like contacts

**Asked:** allow a profile picture.

- **One upload, a reference to every contact.** The picture is squared to 512
  pixels (about 40 KB), sealed and parked on the relay like any file, and each
  contact gets `Content::Profile` — the reference — through its ratchet on the
  ordinary schedule. Removing it sends `Profile(None)`. Nothing appears in a
  conversation.
- **Kept as `Kind::Profile` records**, never expired by retention: this user's
  own, sent again to each contact made later, and each contact's. Their sealed
  copies are kept by the sweep that removes files no message points at.
- **Fetched and never deleted from the relay** by whoever fetches it, because
  one blob serves every contact; the relay expires it with any other blob.

**What it costs.** A contact offline for longer than the relay keeps blobs (a
week on the development relay) keeps the picture they had until it changes
again. An older Void drops the message and shows initials. Going back to a
build from before this would not open a database holding a picture, as with
`Kind::Group` (D-035).

**Enforced by.** `void-proto` `content::tests::a_profile_picture_or_its_removal_roundtrips`;
`void-client` `persistence::a_profile_picture_reaches_a_contact_and_survives_a_restart_at_both_ends`;
the two-Simulator test sets one and waits for it to show at the other end.

---

## D-043 — Notifications while Void runs, voice messages, and the camera

**Asked:** notifications for messages and calls; voice messages; taking a
photo or video and sending it straight from a chat.

- **Notifications are local.** Void makes them itself from what it has
  received: a message, an incoming call, a missed call; in the app, a line at
  the top instead. Nothing goes through Apple and there is no device token, so
  they come only while Void is running — open, for the half minute iOS allows
  after leaving it, or for as long as a call keeps it going. Real push needs a
  relay that can reach Apple's push service and an Apple push key: FR-NOTIF-03's
  rotating wake identifier is designed and the relay accepts registrations, but
  nothing sends a push yet. The settings screen says all of this.
  *Superseded by D-052, which sends real pushes on iOS and keeps Android
  connected in the background.*
- **What a notification says** is the user's choice, least revealing first, and
  defaults to the store's own default: only that something arrived
  (FR-NOTIF-06). The conversation a notification is about is kept with it only
  when its text already names who it is from. An incoming call rings while Void
  is open, quiet when the phone is set to silent; the buzz still comes.
- **Voice messages** are recorded straight to AAC, mono, 32 kbit/s (about
  240 KB a minute, up to five minutes), and sent as a file. They play from the
  sealed copy's bytes in memory; nothing is written out in the clear.
- **The camera** takes a photo or a video. Photos are re-encoded from their
  pixels like library photos; videos are re-encoded to 960 by 540 at most with
  their metadata filtered for sharing, which drops location. Videos from the
  library are now offered too, the same way.

**What it costs.** A notification's text is visible to anyone holding the
phone and kept by iOS until cleared. A voice message and a video are files: a
burst on a connection of their own, sized like the file (D-032).

---

## D-044 — A file transfer opens another circuit rather than fail

**Seen:** sending a photo said it couldn't reach the relay. Measured against
the development relay, circuits to it opened in two to five seconds, except
the occasional one that waited a whole minute and failed; each transfer tried
exactly one circuit.

- **A transfer tries up to four fresh circuits**, each given 30 seconds
  (`ISOLATED_CONNECT_TIMEOUT`, against the messaging circuit's 60), waiting two,
  four and eight seconds between them.
- **It carries on from where the last one stopped.** An upload resumes at the
  first chunk the relay did not acknowledge; a download keeps what it fetched —
  each chunk authenticated before it was written — cuts off a chunk half
  written, and fetches the rest. Between them the streams still fetch every
  chunk, padding included, so the relay learns no more about the size than one
  stream would.
- **The app keeps a transfer going** for the half minute iOS allows after the
  user leaves it.

**Enforced by.** `void-client`
`attachment::tests::a_transfer_whose_stream_breaks_carries_on_where_it_stopped`;
`void-ffi` `partial_copy_tests::a_partial_copy_keeps_whole_chunks_and_cuts_a_torn_one`.

---

## D-045 — The primitives are the audited crates now, and Argon2id was wrong

**Found** in the 15 December security review: every primitive in
`void-crypto` except ML-KEM and ML-DSA was this project's own code — written
when the build had no network and could take no dependencies — and one of
them, Argon2id, gave non-standard output. In the first quarter of the first
pass the reference implementation generates the first block of pseudo-random
addresses before its loop; this one did not, so blocks 2 to 127 of every
lane were indexed from an all-zero address block. RFC 9106's single test
vector uses 32 KiB over four lanes — two-block segments — and could not see
it. 299 of 300 random parameter sets disagreed with the reference `argon2`.
Nothing depended on the output: the PIN lock, the duress PIN and export had
not reached the app, and the database key on a phone comes from the Secure
Enclave, not a passphrase.

**Decided.** `void-crypto` keeps its functions and loses its implementations:

| Primitive | Now |
|---|---|
| SHA-256/512, SHA-3, SHAKE | RustCrypto `sha2`, `sha3`, `shake` |
| HMAC, HKDF | RustCrypto `hmac`, `hkdf` |
| BLAKE3 | `blake3`, the BLAKE3 team's crate |
| ChaCha20-Poly1305, XChaCha20-Poly1305 | RustCrypto `chacha20poly1305` (NCC Group audit, 2020) |
| X25519, Ed25519 | `x25519-dalek`, `ed25519-dalek` |
| Argon2id | RustCrypto `argon2` |
| compare, wipe, entropy | `subtle`, `zeroize`, `getrandom` |

Most of these were already compiled into the app by Arti, at these
versions. Each is pinned exactly and allowed by name in
`scripts/check_deps.sh`; BLAKE2b, ChaCha20 and Poly1305 were only ever
internals and are gone. The two Void-specific behaviours that sat in the old
code stay in Void's: X25519 refuses an all-zero shared secret, and Ed25519
verifies cofactorlessly and refuses a non-canonical `s` (`ed25519-dalek`'s
`verify`, not `verify_strict`), exactly as before.

**Why replace rather than patch.** The Argon2id fix is five lines, and was
verified on a copy. But the finding was really that a hand-written primitive
can be wrong in a way its one published vector cannot see; the honest
remedy is to stop being the only people who have read the code. The
alternative — keep it, add Wycheproof vectors and continuous fuzzing against
these same crates — costs more and ends with the same crates as the oracle.

**How the swap was checked.** Before deleting the old code, it (with the
Argon2id fix) and the new wrappers were run side by side on 846,003 random
cases: every length of BLAKE3 input from 0 to 5,000 bytes and random ones to
17,000, in every mode and split anywhere; both AEADs sealing and opening each
other's output and refusing one-bit tampering; X25519 on random and
small-order points; Ed25519 keys, signatures and verification of tampered
signatures, messages and keys, and `s + L`; HMAC and HKDF at every key and
output length; Argon2id on random parameters with secrets and associated
data. No case differed. So fingerprints, queue ids, stored-record keys and
sessions made before the swap are the ones made after it. The modules'
published vectors still run, now as checks on the wrapping, and Argon2id
gained the vectors that would have caught the bug: the reference
implementation's own (64 and 256 MiB) and Void's two parameter sets at full
size, 64 MiB and 256 MiB.

**Cost.** Fifteen dependencies in the crypto crate instead of two, each a
review on update; `cargo audit` and `cargo deny` cover them in CI. Argon2id
at 256 MiB runs on one thread (the crate's `parallel` feature would bring in
`rayon`), about a second on a recent phone.

**Enforced by.** `scripts/check_deps.sh`; `void-crypto`'s module tests,
including `argon2::tests::voids_own_parameters_match_the_reference_implementation`.

---

## D-046 — The dependency audit is green again, and Arti is 0.49

**Found** with D-045: `cargo audit` had failed on every push since 24
November, with thirteen advisories. One reached Void's own post-quantum
code — `ctutils` 0.4.2 under `ml-dsa`, whose mask generation and `u128`
comparisons could compile to branches (RUSTSEC-2026-0385) — and the rest
came through Arti: four in `rustls`, one in `rustls-webpki`, SQLite (through
`rusqlite`), three in `serde_json`, one in `url`, an AVX-512 bug in
`curve25519-dalek` 4, and `crypto-bigint` 0.5.

**Decided.** Arti 0.45 → 0.49 (its 1 December release), which moves the
dalek crates to `curve25519-dalek` 5.1; `ml-kem` 0.3.8 and `ml-dsa` 0.1.3,
which bring `ctutils` 0.4.9; `rusqlite` pinned at 0.42, the newest
`tor-dirmgr` accepts and the first whose bundled SQLite is fixed; and
`cargo update` for the rest. One code change in `void-tor` (a stream's port
is now `NonZero<u16>`), and an explicit `allow` for `rustls`'s deprecation
of the `ring` provider — it has no post-quantum key exchange, but that TLS is
only Tor's link to a relay, and nothing Void sends relies on it for secrecy.

`crypto-bigint` 0.5 remains in `Cargo.lock` as an optional dependency of
`elliptic-curve` 0.13 under Arti's SSH-key fork, behind a feature nothing
turns on; it is built into no binary. `.cargo/audit.toml` ignores its
advisory with that reason, and `cargo deny`, which reads the built graph,
does not see it at all. What remains are four "unmaintained" warnings, all in
Arti's tree, which `cargo audit` reports and does not fail on.

**Held back on purpose.** `libc` stays at 0.2.189 (with `mio` 1.2.4,
`socket2` 0.6.5 and `getrandom` 0.4.3, the newest that accept it): libc 0.2.190
made `PROC_PIDLISTFDS` macOS-only, and `sysinfo` 0.38 — which Arti 0.49's
`tor-memquota` requires — then fails to build for iOS. None of the four has an
advisory at these versions. Lift the hold when Arti moves to a `sysinfo` that
builds for iOS; CI's iOS job fails if an update brings the newer libc back
first.

**Keeping it that way.** `.github/dependabot.yml` asks weekly for Cargo
updates, with Arti's crates grouped so a release arrives as one pull request,
and leaves alone what is held above and `rusqlite`, which moves with Arti;
`.github/workflows/audit.yml` runs `cargo audit` every day against the
advisory database, so an advisory published between pushes still shows up.
Arti releases about monthly; each one is read for onion-service changes
before merging, because calls host onion services on the phone (D-024).

**Enforced by.** CI's audit job; `cargo deny check`.

---

## D-047 — Removing, blocking, the history setting, timers, the PIN and the recovery file reach the app

**Found** in the 15 December review: the core had `revoke_contact`, a
`RetentionPolicy`, a `DisappearingTimer` on every contact, a `PinVerifier`
and `void_store::export`, and the app could reach none of them — while its
onboarding told people they could shorten how long messages are kept. App
Store guideline 1.2 also asks that people can block whoever bothers them.

**Decided**, each end to end — core, FFI, app:

- **Remove** a contact: their sessions and mailboxes are forgotten, as
  `revoke_contact` did, and optionally every message with them and the picture
  they sent. They are not told.
- **Block**: remove, and keep their fingerprint (`Kind::Blocked`). A handshake
  from that identity is refused in both directions — through an old invitation
  of ours they still hold, or theirs opened here (`ClientError::Blocked`).
  Unblocking is in Security → Blocked.
- **Message history**: the device-wide setting, shortest first. Shortening it
  now counts from each message's own time, so anything already older than the
  new limit goes at once — the border-crossing case the setting exists for was
  only protected a day later before. Lengthening it never extends a message.
- **Disappearing messages**, per conversation, for both people: a new content
  kind, `Timer` (7), carries the timer's code; both ends keep new messages for
  the shorter of it and the history setting, and each history says who set it.
  A code a client does not know is ignored, never read as "off". The app
  re-reads a history when messages expire (`ContactEvent::HistoryChanged`).
- **A PIN and a duress PIN**: the hashes (Argon2id at the database's own cost)
  are kept in the encrypted database (`Kind::Pin`), never the PINs. With a PIN
  set, Void asks for it at launch, after the Face ID that releases the key, and
  whenever it locks again. The duress PIN goes in the same box: the Enclave key
  is deleted, then the engine wipes itself (D-017), then leftover files, and
  Void opens empty. The check runs outside the engine's lock, so messages keep
  moving during its second.
- **Locking again**: after five minutes away by default — immediately, a
  minute, fifteen, an hour or only at launch are the other choices — Void asks
  for Face ID or the passcode again (or the PIN). Before, it asked only at
  launch, so anyone handed the phone unlocked could open it.
- **The recovery file**: identity seeds, contacts, settings and, by choice,
  messages, sealed under a passphrase with Argon2id at 256 MiB. **No
  sessions**: a ratchet restored from a file is behind the one still in use and
  would reuse its keys. A phone restored from it has the same identity, so the
  same security code and the same verifications; each contact comes back
  *dormant* — history and name kept, nothing sendable — and is theirs again
  when either side shares a new invitation. Restoring replaces only a Void
  nobody has used yet, and a wrong passphrase changes nothing.
- **Onboarding** says what is true: the relay sees anonymous mailboxes that are
  hard, not impossible, to link (D-048); notifications are made on the phone,
  with nothing through Apple; and the history setting exists.

**Not done:** reporting abuse to anyone. There is nobody to report to — Void
runs no service that could read the report — and the screens do not pretend
otherwise.

**Enforced by.** `void-client/tests/managing.rs` (blocking both ways,
removal with and without history, timers set across, history tightened at
once, PIN hashes surviving a restart, a recovery file restoring identity and
history and a contact reconnecting).

---

## D-048 — A circuit per mailbox, a mailbox per day, and cover that looks like a deposit

**The problem**, from the "Open" section below and the 15 December review: a
phone collected every mailbox it reads in one burst over the stream that also
carried its deposits; each conversation kept one mailbox id for its life; and
an idle send slot was a `Padding` frame the relay could see was padding. A
relay that chose to log could group a phone's mailboxes, pair the phone that
deposits into one with the phone that collects from it, and so draw a contact
graph of anonymous phones.

**Decided** (protocol v5):

- **A lane per mailbox** (`void_client::lanes`). Each queue the engine reads is
  collected over a stream of its own, on circuits shared with nothing else —
  Arti's isolated client, as files already used (D-032) — and polled at random
  intervals drawn for that lane alone. The deposit stream never collects. A
  lane runs on its own thread, so a slow circuit never holds the engine; the
  engine alone decides what a record means and when to acknowledge it (D-037).
  `Collect` can ask for the next challenge, so a poll after the first is one
  round trip.
- **A mailbox per day.** Each direction's mailbox for UTC day `e` derives from
  the session's queue secret and `e`, so both ends know it and the relay sees a
  new id every midnight. A record queued before midnight is sealed again for
  the new day; yesterday's mailbox stays polled an hour past midnight, and
  tomorrow's the hour before, for clock skew; after an absence every day since
  each contact's mailboxes were last emptied is collected once, a few days at a
  time (`Kind::Mailboxes` remembers where each contact got to).
- **Cover that looks like a deposit.** An idle slot deposits a sealed dummy
  record into one of four cover mailboxes of the phone's own (from a seed that
  never leaves it), which it collects back over their lanes. The relay cannot
  tell, when it arrives, a cover deposit from a real one, and both are
  collected. The per-mailbox deposit limit went from 600 to 1,200 an hour so
  that a cover mailbox is never refused for it.

**What it does not do**, and the docs and onboarding now say so: a relay that
keeps logs can still correlate by *time* — which lanes are busy while one
phone's app is open, a collection a few seconds after a deposit — and can tell
cover mailboxes by how many deposits one stream makes into each. Defeating
that takes mixing delays or many relays, at a cost in speed this does not pay.
What is gone is the identifiers: one connection's list of mailboxes, and one
mailbox id followed for months.

**Cost.** More circuits: one per mailbox read — about one per contact, four for
cover, and briefly a few more after time away or around midnight. Data while
open is about the same as before for one contact and less for many, since a
mailbox is now asked one at a time every 2–12 seconds instead of every one of
them every few seconds: roughly 4 KB a second for the deposit stream, 4 for
collecting cover back, and under 1 per contact. A message arrives in about
seven seconds on average instead of three.

**Compatibility.** `void/v5`: a v4 client deposits into the one mailbox a v5
client never reads, so the two must not make a session. A session from before
carries on under the new rules once both ends have updated — the day mailboxes
derive from the secrets it already has — and the relay moved (D-049), so
nothing was waiting on the old one.

**Enforced by.** `void-client/tests/lanes.rs`: over logged connections, the
deposit stream carries only deposits and no connection collects more than one
mailbox; cover is collected back; a contact's mailboxes change daily and days
missed are caught up; a record sealed before midnight arrives; a contact whose
clock runs ahead across midnight gets through. 10,000 randomised contact trials
and 1,000 of both people scanning each other pass under the new collection.

---

## D-049 — The relay runs on Railway, and keeps what it holds across restarts

**Decided** by the owner on 15 December: move the relay off the Mac mini, to
Railway, built from this repository (`railway.toml`, `deploy/relay/`), with a
new onion address generated there — the Mac mini's key stays where it is.

- One container runs Tor and `void-relayd`; the relay listens on loopback only
  and Tor reaches out, so nothing in it accepts a connection from the internet.
- The onion key, Tor's state and the relay's snapshot are on a Railway volume
  at `/data`, so the address survives redeploys. The address is
  `cs32buogi5cfmvfakpq3d5kyfrzf7kqguauzictsvtcjqfgqjrpwozyd.onion`
  (`ios/project.yml` and both apps' `RelayConfig`); the container prints it
  at start.
- `void-relayd --state` writes what it holds — sealed records and finished
  attachments with their expiry times, nothing else; no challenges, rate
  counters or wake identifiers — every five seconds when something changed and
  on SIGTERM, and reads it back at start. Until now a restart lost everything
  waiting to be collected.
- One replica: two would each hold half the mailboxes.
- Only relay changes redeploy it (`watchPatterns`).

**What this does not change.** Whoever runs the relay is still the party
everyone trusts with the metadata D-048 narrows; Railway, as host, can read
the container's memory and its volume — sealed records, never content — as the
Mac mini's owner could. A second relay, run by someone else, is still the
remedy, and still open.

---

## D-050 — Android catches up with iOS, and ships as a signed APK

**Decided** by the owner on 16 December: Android is back in scope. It had been
set aside on 24 November, so nothing after ab15709 had reached its screens.
Bring it level with iOS first, then publish a release-signed APK as a GitHub
Release tagged `android-0.1.0` — never `v*`, because a `v*` tag starts CI's
transparency-log job, which writes the release into a permanent public log.

**What reached Android.**

- `void-jni` gained the 32 functions it lacked — groups, the PIN and duress
  PIN, the recovery file both ways, profile pictures, removing and blocking,
  the history setting and timers, turning the camera on mid-call. Every
  `void-ffi` call but `void_free_bytes` now has a JNI counterpart, and
  `JniCheck.kt` runs the new ones against the real core (D-029).
- The app has what iOS has: groups (D-035); profile photos (D-042); voice
  messages, the camera and notifications made on the phone (D-043); files
  whose transfers resume (D-044); removing, blocking and the Blocked list, the
  history setting, disappearing messages, a PIN, a duress PIN, locking again,
  and the recovery file, made and restored (D-047); a call that turns video on
  and can be left on screen (D-041); and the same onboarding — what Void
  protects and what it doesn't, then what losing the phone means.
- Where iOS uses Face ID or the passcode, Android uses BiometricPrompt with
  the screen lock allowed, so a phone without biometrics still works. It is a
  gate in the app: the Keystore key is still not bound to user presence, the
  difference D-026 records. `FLAG_SECURE` keeps Void out of the app switcher
  and screenshots (FR-STOR-06). A trip to a picker, a permission dialog or the
  phone's own lock is not leaving Void, so it does not start the relock clock.
- Notifications are local, as on iOS: no Firebase, no Google push, no token
  anyone holds — so they arrive only while Void is running, and the settings
  say so.

**Found by running it, and fixed.**

- After a video call the preview's surface was torn down, and the call, its
  camera still marked on, opened the camera again — on a call that had ended,
  with no thread left to close it until garbage collection, about twenty
  seconds later. The privacy indicator stayed lit. A stopped call now never
  starts the camera.
- The lock screen's PIN field filled the screen and hid Unlock; a wrong PIN
  dropped the keyboard; coming back to a lock made in the background brought
  no keyboard; and a hardware Enter that unlocked also pressed "Add a contact"
  behind it.
- The onboarding's "I understand" switch turns from its sentence too, as a
  settings row does.
- In iOS UI tests only: a Simulator running with headless audio crashed on
  the first call frame that was not silence — the Android emulator's
  microphone sends a tone — because its player was never attached. DEBUG
  builds only; it now counts the frame and plays nothing.

**Verified** on 16 December between an iOS Simulator and an Android emulator,
over the live Tor network and the Railway relay (D-049), the last two runs on
the release APK itself — R8 and the release key — rather than a debug build:

- An invitation made on Android and opened on iOS arrived in 10 s; Android
  confirmed within 20 s of Connect; messages both ways.
- iOS's whole end-to-end script against Android: a timer set on Android
  reached iOS; a photo and a voice message from iOS arrived, showed and
  played; Android's profile photo showed on iOS; a group made on Android
  reached iOS, and its reply came back; Android called, turned its camera on
  mid-call, and iOS showed the video; iOS called back with video, Android rang
  within 16 s, and video went both ways.
- After each video call the camera was released at once.
- On the emulator alone: onboarding, saving a recovery file, a PIN with
  locking immediately, a wrong PIN refused.

**Not verified:** a physical Android phone; anyone hearing a voice — the
emulator's microphone is a tone and the iOS side sent silence; Android's
scanner reading a real code (codes were decoded off screenshots); restoring
a recovery file on Android.

**The release key.** RSA 4096, alias `void`, PKCS12, valid until 2076, made
on the owner's Mac and kept in `~/.void-release/` with its password in a file
beside it — never in this repository, which ignores keystores as a backstop.
`android/app/build.gradle.kts` signs a release build only where both files
exist, so CI's and anyone else's release builds come out unsigned. Signed with
APK Signature Scheme v2 and v3; no v1, which nothing from Android 11 (minSdk
30) reads. The certificate's SHA-256 is

    b3:d1:d4:1d:9e:1e:be:cb:ea:61:a1:52:50:f3:71:1f:b0:0e:96:32:af:ae:ee:9b:f3:7b:95:c7:90:9e:4a:e3

and an APK that does not show it under `apksigner verify --print-certs` is not
Void's. Losing the key means no installed copy can ever be updated — Android
refuses an update signed by another key, and there is no Play App Signing
behind it to recover from. It needs a backup somewhere other than that Mac.

## D-051 — Read receipts, and Void kept out of screenshots

**Asked for** by the owner on 16 December: block screenshots and screen
recording inside Void, and add read receipts — on both apps.

**Screenshots.** Android already set `FLAG_SECURE` (FR-STOR-06), which keeps
the window out of screenshots, recordings, casting and the app switcher; the
Privacy settings now say so. iOS has no such switch. What it has is the layer
a password field draws into, which the system leaves out of screenshots,
recordings, AirPlay and QuickTime capture. `ScreenShield` moves each window's
layer into one, so everything Void draws — sheets, alerts, calls — comes out
black. That layer is not public API, so as well, whenever iOS reports the
screen is being captured, a cover goes over the app; where the layer cannot be
found, the cover is the only protection. **Neither can stop a second camera
pointed at the screen,** and the settings say that too. UI tests pass
`-uiTestsAllowScreenshots` (DEBUG only), because the end-to-end test reads a
QR code off a screenshot.

**Receipts.** A new content kind, 8 (PROTOCOL §13a), names messages by a
16-byte hash of the ratchet message that carried them — nothing is added to
the message itself. "Delivered" is sent when a message is collected; "read"
when it is on screen, and only if the reader allows read receipts (on by
default, as in Signal and WhatsApp). Turning them off is reciprocal: you stop
seeing others' read ticks too. Groups get neither. A receipt is one more
sealed record in a send slot that would otherwise have carried cover (D-048),
so the relay sees nothing new. The contact learns when you were reading.

## D-052 — Notifications when the phone is locked, and calls that ring

**Asked for** by the owner on 16 December: notifications when the phone is
locked, and calls that ring. Asked how, on iOS, they chose push that is
always on.

**Why iOS needs push at all.** iOS suspends Void within seconds of leaving
the screen, so it cannot collect anything. Only Apple's push service can wake
it, and only the relay knows something arrived. So:

- The phone registers its push tokens and the mailboxes it reads for the next
  week with the relay (`WakeRegister`, PROTOCOL §10), again when they change
  and every six hours.
- A deposit that should wake someone carries a one-byte hint — message or
  call (`DepositWake`, frame 15). Receipts, confirmations and cover carry
  none, so they never buzz a phone.
- The relay pushes "New message" (after up to 5 s of random delay) or a VoIP
  push for a call. A push carries no sender, text or mailbox.
- A VoIP push must become a CallKit call at once, before Void can decrypt
  the offer, so a call rings on the lock screen as "Void call". Who it is
  from shows once Void is opened, before answering, with the call disclosure
  as before. Answering from the lock screen opens Void; Face ID unlocks it.
- The relay signs Apple's ES256 token with the `openssl` command line rather
  than a Rust crate: the P-256 crate pulled in an advisory `cargo deny`
  refuses (RUSTSEC-2026-0387). It needs `VOID_APNS_KEY` (or
  `VOID_APNS_KEY_FILE`), `VOID_APNS_KEY_ID`, `VOID_APNS_TEAM_ID` and
  optionally `VOID_APNS_TOPIC`; without them it logs "pushes: off" and
  everything else works.

**What it costs**, stated in the notification settings: the relay learns
which mailboxes belong to one iPhone for the coming week — undoing, for that
phone, what D-048's daily mailboxes hid — and which deposits are messages and
calls. Apple learns when the phone is woken. This reverses PRD §13.4's
off-by-default for iOS.

**Android has no push** — no Firebase, as before. Instead Void stays
connected: a minimal-priority foreground service with a partial wake lock
keeps Tor and collection running while the phone is locked (on by default,
"Stay connected" in Notifications, with a button for the battery-optimisation
exemption Android needs to leave it alone). An incoming call is a
full-screen-intent, CallStyle notification that wakes the screen over the
lock screen and rings until answered or declined; the call screen is shown
over the lock screen only while a call is on. The cost is battery, and the
settings say so.

## D-053 — Group calls, with a cap

**Asked for** by the owner on 16 December: more than two people on a call or
video call, with a cap.

**A star, not a mesh.** Every call in Void is a direct connection between two
onion services (D-024). A mesh of those multiplies Tor circuits and upload
with each person; a server that mixes would see everyone's media. So the
person who places the call hosts it: each person added is an ordinary call
with the host — their own offer, onion service and media key — and only the
host knows everyone's address. The host mixes audio for each person
(everyone but them) and forwards video as speaker view: whoever is loudest,
switched at keyframes, never re-encoded. A **roster** signal (PROTOCOL §13b.1)
tells each person who else is on.

**The cap** is what a phone can carry over Tor: **8 people on a voice call, 4
on a video call**, the host included. The host's upload grows with each
person, and video over Tor is already near its limit with one (D-041). A
voice call that turned video on cannot become a group call, and a group voice
call cannot turn video on.

**What it costs**, said in the add-someone sheet: the host carries the call,
so when they hang up it ends for everyone, and everyone's audio and video
pass through their phone — decrypted, as they must be to mix. Each person
sees the others' names as the host has them. If the first person called
leaves, the call goes on with the rest.

**Verified:** the engine's tests (`tests/group_calls.rs`) — adding, the cap,
rosters, a leg leaving. **Not verified:** a group call between apps.

**Added on 17 December, after a review of what the relay can learn:**

- *A wake hint no longer marks a deposit as real.* As first built, every
  message carried a hint — from Android too — and cover never did, so the
  relay could tell real messages and calls from cover for everyone, undoing
  much of D-048. Now one cover deposit in 12 carries a message hint and one
  in 600 a call hint, into cover mailboxes no phone registers: hundreds of
  hinted cover deposits an hour per client against a handful of real ones.
  A hinted deposit into a registered mailbox is still known to be real; that
  is the iPhone cost already stated above.
- *A registration proves it owns each mailbox* (registration version 2). Each
  mailbox comes with its retrieval public key and a signature over the
  phone's tokens with its retrieval key, checked statelessly as a collection
  is (PROTOCOL §4.2). Before, anyone who knew a mailbox's address — the
  contact who deposits there — could have moved its pushes to their own
  phone, silencing the owner's notifications. No build that registered with
  version 1 was released.
- *Tor and the relay no longer run as root* in the relay's container: Tor as
  `debian-tor`, the relay as `void`, both through `setpriv` with no
  capabilities. The entrypoint keeps root only to hand the volume to them.

