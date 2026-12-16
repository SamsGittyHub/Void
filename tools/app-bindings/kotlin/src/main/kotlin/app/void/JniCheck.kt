package app.void

import java.io.File
import java.nio.file.Files
import kotlin.random.Random
import kotlin.system.exitProcess

// Runs the Android app's JNI wrapper against the real Rust core on a desktop
// JVM (scripts/check_android_bindings.sh, D-029). Every call here crosses the
// real JNI shim: a wrong `external fun` signature is an UnsatisfiedLinkError,
// a wrong result-class constructor is a null result.

private var failures = 0

private fun check(condition: Boolean, message: String) {
    if (condition) println("  ok   $message") else { failures++; println("  FAIL $message") }
}

private fun expectStatus(expected: VoidStatus, message: String, block: () -> Unit) {
    try {
        block()
        check(false, "$message: nothing thrown")
    } catch (e: VoidException) {
        check(e.status == expected, "$message: ${e.status}")
    }
}

fun main() {
    val now = System.currentTimeMillis() / 1000

    println("in-memory engine")
    val engine = Engine.inMemory()
    check(engine.fingerprintWords.contains("-"), "fingerprint words render")
    check(engine.contacts().isEmpty(), "no contacts")
    check(engine.takeContactEvents().isEmpty(), "no contact events")
    check(engine.takeCallEvents().isEmpty(), "no call events")
    check(engine.tick(now * 1000) == Engine.TickResult.Offline, "tick without a transport reports offline")
    check(!engine.protectionAcknowledged, "protection not yet acknowledged")
    check(VoidCore.protocolId().startsWith("void/v5/"), "protocol id: ${VoidCore.protocolId()}")
    check(VoidCore.callPort() == 9999 && VoidCore.callFrameMs() == 20L, "call constants")
    check(VoidCore.textCallDisclosure().isNotEmpty(), "call disclosure text")

    println("invitations")
    val created = engine.createInvite(RelayConfig.ADDRESS, "Sam", "Alex", now, 3600)
    check(created.link.startsWith("void://i/"), "short link: ${created.link}")
    check(created.link.length <= 150, "fits one QR code (${created.link.length} chars)")
    check(created.id.size == 16, "16-byte invite id")
    check((engine.inviteUploadRemaining(created.id) ?: 0) > 0, "upload queued: ${engine.inviteUploadRemaining(created.id)}")
    check(VoidCore.inviteLink(0, created.id).isEmpty(), "a null engine handle gives nothing, not a crash")
    expectStatus(VoidStatus.OWN_INVITE, "own invitation refused") { engine.openInvite(created.link, now) }
    expectStatus(VoidStatus.BAD_ARGUMENT, "not an invitation") { engine.openInvite("https://example.com", now) }
    try {
        engine.createInvite(RelayConfig.ADDRESS, "", "", now * 1000, 3600)
        check(false, "milliseconds should be refused")
    } catch (e: VoidException) {
        check(true, "milliseconds refused (${e.status})")
    }
    check(engine.cancelInvite(created.id), "cancel succeeds")
    check(engine.inviteUploadRemaining(created.id) == null, "cancelled invite no longer outstanding")
    val other = Engine.inMemory()
    val theirs = other.createInvite(RelayConfig.ADDRESS, "Kim", "", now, 3600)
    val fetchId = engine.openInvite(theirs.link, now)
    check(fetchId.size == 16, "someone else's link opens and starts collecting")
    engine.cancelFetch(fetchId)
    expectStatus(VoidStatus.FAILED, "confirming a fetch that never arrived fails") {
        engine.confirmInvite(fetchId, "", "", now)
    }

    println("settings")
    engine.setInviteName("Sam Ü")
    check(engine.inviteName == "Sam Ü", "invite name round-trips UTF-8")
    engine.acknowledgeProtection()
    check(engine.protectionAcknowledged, "protection acknowledged")
    expectStatus(VoidStatus.FAILED, "renaming someone who isn't a contact fails") {
        engine.renameContact(ByteArray(32), "Nobody")
    }

    println("persistence")
    val dir = Files.createTempDirectory("void-kotlin").toFile()
    val key = Random.nextBytes(32)
    var words: String
    run {
        val kek = key.copyOf()
        val persisted = Engine.open(File(dir, "data"), kek, VaultBacking.TEE, System.currentTimeMillis())
        check(kek.all { it == 0.toByte() }, "caller's KEK copy is zeroed")
        words = persisted.fingerprintWords
        persisted.setInviteName("Robin")
        persisted.close()
    }
    run {
        val reopened = Engine.open(File(dir, "data"), key.copyOf(), VaultBacking.TEE, System.currentTimeMillis())
        check(reopened.fingerprintWords == words, "same identity after reopening")
        check(reopened.inviteName == "Robin", "invite name persisted")
        check(reopened.messages(ByteArray(32)).isEmpty(), "no history with a stranger")
        reopened.close()
    }
    expectStatus(VoidStatus.LOCKED, "a wrong key reports locked") {
        Engine.open(File(dir, "data"), Random.nextBytes(32), VaultBacking.TEE, System.currentTimeMillis())
    }
    run {
        val reopened = Engine.open(File(dir, "data"), key.copyOf(), VaultBacking.TEE, System.currentTimeMillis())
        check(reopened.fingerprintWords == words, "the wrong key replaced nothing")
        reopened.close()
    }

    println("groups, blocking, history (D-035, D-047)")
    check(engine.groups().isEmpty(), "no groups")
    expectStatus(VoidStatus.FAILED, "a group of someone who isn't a contact is refused") {
        engine.createGroup("Nobody's", listOf(ByteArray(32) { 7 }), now)
    }
    check(engine.blockedContacts().isEmpty(), "nobody blocked")
    check(VoidCore.protocolVersion() == 5, "protocol version ${VoidCore.protocolVersion()}")
    check(engine.ownFingerprint.size == 32, "own fingerprint is 32 bytes")
    check(engine.profilePictures().isEmpty(), "no profile pictures")
    check(engine.takeProfileChanges().isEmpty(), "no profile changes")
    engine.sweepAttachments()
    check(true, "sweeping attachments with none is fine")
    check(engine.pendingRecords(ByteArray(32)) == 0, "nothing pending for a stranger")
    check(!engine.heardFrom(ByteArray(32)), "nothing heard from a stranger")

    println("the PIN, history and the recovery file, on a stored engine")
    val pinDir = Files.createTempDirectory("void-kotlin-pin").toFile()
    val pinKey = Random.nextBytes(32)
    val stored = Engine.open(File(pinDir, "data"), pinKey.copyOf(), VaultBacking.TEE, System.currentTimeMillis())
    check(stored.pinState == PinState(false, false), "no PIN at first")
    check(stored.checkPin("2468") == PinCheck.WRONG, "with no PIN set, any PIN is wrong")
    stored.setPin("2468", null)
    check(stored.pinState == PinState(true, false), "PIN set")
    check(stored.checkPin("2468") == PinCheck.UNLOCK, "the PIN unlocks")
    check(stored.checkPin("1357") == PinCheck.WRONG, "another PIN does not")
    stored.setPin("2468", "9753")
    check(stored.pinState == PinState(true, true), "duress PIN set")
    check(stored.checkPin("9753") == PinCheck.DURESS, "the duress PIN is recognised")
    expectStatus(VoidStatus.FAILED, "the same PIN twice is refused") { stored.setPin("1111", "1111") }
    stored.clearPin()
    check(stored.pinState == PinState(false, false), "PIN cleared, duress PIN with it")
    check(stored.retention == RetentionPolicy.THIRTY_DAYS, "history kept thirty days by default")
    stored.setRetention(RetentionPolicy.ONE_WEEK, now)
    check(stored.retention == RetentionPolicy.ONE_WEEK, "history setting changed")
    stored.setInviteName("Restored Robin")
    val storedWords = stored.fingerprintWords
    val archive = stored.exportRecoveryFile("correct horse battery staple", includeMessages = true)
    check(archive.size > 100, "recovery file made (${archive.size} bytes)")
    stored.close()
    val freshDir = File(Files.createTempDirectory("void-kotlin-restore").toFile(), "data")
    val freshKey = Random.nextBytes(32)
    Engine.open(freshDir, freshKey.copyOf(), VaultBacking.TEE, System.currentTimeMillis()).close()
    expectStatus(VoidStatus.BAD_PASSPHRASE, "a wrong passphrase is refused") {
        Engine.restore(freshDir, freshKey.copyOf(), VaultBacking.TEE, archive, "wrong horse", System.currentTimeMillis())
    }
    val restored = Engine.restore(
        freshDir, freshKey.copyOf(), VaultBacking.TEE, archive, "correct horse battery staple", System.currentTimeMillis(),
    )
    check(restored.fingerprintWords == storedWords, "the restored Void has the same identity")
    check(restored.inviteName == "Restored Robin", "and its settings")
    check(restored.retention == RetentionPolicy.ONE_WEEK, "and its history setting")
    restored.close()
    run {
        val reopened = Engine.open(freshDir, freshKey.copyOf(), VaultBacking.TEE, System.currentTimeMillis())
        check(reopened.fingerprintWords == storedWords, "and it opens again as itself")
        reopened.close()
    }

    println("parsers")
    val reader = ByteReader(byteArrayOf(1, 0x34, 0x12, 0x78, 0x56, 0x34, 0x12, 0xff.toByte()))
    check(reader.u8() == 1, "u8")
    check(reader.u16() == 0x1234, "u16 little-endian")
    check(reader.u32() == 0x12345678L, "u32 little-endian")
    check(reader.u16() == null, "a read past the end is null, not an exception")
    val lying = ByteReader(byteArrayOf(0xff.toByte(), 0xff.toByte(), 0xff.toByte(), 0x7f, 0x68))
    check(lying.u32()?.let { lying.string(it.toInt()) } == null, "a length longer than the buffer is refused")
    check(CallEvent.parseAll(byteArrayOf(1, 2, 3)).isEmpty(), "a truncated call event parses to nothing")
    check(ContactEvent.parseAll(ByteArray(10)).isEmpty(), "a truncated contact event parses to nothing")
    run {
        fun event(kind: Int, fp: Byte) = byteArrayOf(kind.toByte()) + ByteArray(16) + ByteArray(32) { fp } +
            byteArrayOf(0, 0) + byteArrayOf(0, 0, 0, 0)
        val events = ContactEvent.parseAll(event(7, 1) + event(8, 2) + event(9, 0) + event(42, 0) + event(7, 3))
        check(events.size == 4, "contact events 7, 8, 9 parse, and an unknown kind is skipped (${events.size})")
        check((events[0] as? ContactEvent.Confirmed)?.fingerprint?.get(0) == 1.toByte(), "confirmed")
        check((events[1] as? ContactEvent.Changed)?.fingerprint?.get(0) == 2.toByte(), "changed")
        check(events[2] == ContactEvent.HistoryChanged, "history changed")
        check((events[3] as? ContactEvent.Confirmed)?.fingerprint?.get(0) == 3.toByte(), "the event after it")
    }
    run {
        fun le(value: Long, bytes: Int) = ByteArray(bytes) { ((value shr (8 * it)) and 0xff).toByte() }
        fun message(id: Long, text: String, group: ByteArray): ByteArray {
            val body = text.toByteArray()
            return le(id, 8) + byteArrayOf(2, 4) + le(1_700_000_000, 8) + le(body.size.toLong(), 4) + body +
                byteArrayOf(0) + group
        }
        val author = "Ada".toByteArray()
        val buffer = message(1, "plain", byteArrayOf(0)) +
            message(2, "Ada added Cal", byteArrayOf(1)) +
            message(3, "hello all", byteArrayOf(2) + ByteArray(32) { 9 } + le(author.size.toLong(), 2) + author) +
            message(4, "after", byteArrayOf(0))
        val history = StoredMessage.parseAll(buffer)
        check(history.map { it.id } == listOf(1L, 2L, 3L, 4L), "every message of a history parses (${history.map { it.id }})")
        check(history[1].isNotice && history[1].author == null, "a group notice")
        check(history[2].author?.name == "Ada" && history[2].author?.fingerprint?.get(0) == 9.toByte(), "a group post's author")
        check(!history[3].isNotice && history[3].text == "after", "the message after a group post")
    }

    println(if (failures == 0) "ALL PASSED" else "$failures FAILED")
    exitProcess(if (failures == 0) 0 else 1)
}
