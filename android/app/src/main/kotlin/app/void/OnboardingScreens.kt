package app.void

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBars
import androidx.compose.foundation.layout.systemBarsPadding
import androidx.compose.foundation.layout.windowInsetsBottomHeight
import androidx.compose.foundation.layout.windowInsetsTopHeight
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.MobileOff
import androidx.compose.material.icons.filled.RemoveCircle
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.graphics.Color
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/*
 * The two screens the PRD requires before a user can do anything — the
 * Kotlin mirror of `ios/Void/OnboardingViews.swift`:
 *
 * - FR-UI-05: "an in-app 'What Void does and does not protect' screen, written
 *   for a non-technical reader, reachable from settings and shown once during
 *   onboarding."
 * - FR-REC-01: "during onboarding the user is told, in one screen they must
 *   acknowledge, that losing the device means losing all messages and their
 *   identity, unless they set up a recovery method."
 *
 * Both are written to be read, not dismissed: a clear split between what is
 * protected and what is not, and no "Got it" button that works before the user
 * has plausibly reached the bottom.
 */

// --- What Void does and does not protect (FR-UI-05) -------------------------------------

/**
 * Derived from PRD §1 and §9.3. The negative list is longer, which is
 * deliberate: a user deciding whether Void is safe enough for their situation
 * needs the limits more than the features.
 */
private val protects = listOf(
    "Nobody can read your messages" to
        "Not us, not the servers that carry them, not anyone watching the network. " +
        "Only the person you are talking to.",
    "A future quantum computer still can't" to
        "Someone recording your messages today cannot decrypt them later, even with " +
        "technology that does not exist yet.",
    "We never learn who you talk to" to
        "There is no account, no phone number, no address book on any server. The " +
        "server that carries your messages sees only anonymous mailboxes: each " +
        "conversation's changes every day, and each is collected over a Tor " +
        "connection of its own, which makes them hard to link. Hard, not " +
        "impossible: a server watching closely when things arrive could still try.",
    "Your messages are deleted automatically" to
        "After 30 days unless you choose otherwise in Security, under Message history — " +
        "and in any chat with disappearing messages on, as soon as its timer says.",
)

private val doesNotProtect = listOf(
    "A phone someone else controls" to
        "If someone installs spyware on your phone, or takes it while it is unlocked, " +
        "they can read what you can read. No messaging app can prevent that.",
    "The fact that you use Void" to
        "Void appears on your phone like any other app. Anyone who looks can see it " +
        "is installed. In some places, that alone attracts attention.",
    // Android's version of the iOS line: the push service that is not used here is Google's.
    "What a notification shows" to
        "Void makes its notifications itself, on your phone; nothing goes through " +
        "Google's push service, so Google's servers see nothing. Void stays running in " +
        "the background for it, which uses some battery. A notification shows on your " +
        "lock screen to anyone holding the phone — choose what it says in Security.",
    "Someone watching both ends" to
        "An adversary who can watch your internet connection and your contact's, over " +
        "a long time, may be able to tell you are talking. Void makes this " +
        "expensive. It does not make it impossible.",
    "Anything you tell someone else" to
        "The person you message can screenshot it, repeat it, or hand over their phone.",
)

/**
 * What Void protects, and what it doesn't. With [onAcknowledge], the
 * onboarding version: a button at the bottom that works only once the end has
 * been on screen. Without it, the copy reachable from Security.
 */
@Composable
fun ProtectionScreen(onAcknowledge: (() -> Unit)?, modifier: Modifier = Modifier) {
    val scroll = rememberScrollState()
    var reachedEnd by remember { mutableStateOf(false) }
    // Not a dark pattern in reverse — just refusing to let the safety screen
    // be dismissed in under a second. `maxValue` is Int.MAX_VALUE until the
    // content is measured, and 0 if it all fits.
    LaunchedEffect(scroll) {
        snapshotFlow { scroll.maxValue != Int.MAX_VALUE && scroll.value >= scroll.maxValue - 4 }.first { it }
        reachedEnd = true
    }
    Column(modifier.fillMaxSize()) {
        Box(Modifier.weight(1f)) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .verticalScroll(scroll)
                    .padding(horizontal = 22.dp),
                verticalArrangement = Arrangement.spacedBy(24.dp),
            ) {
                if (onAcknowledge != null) Spacer(Modifier.windowInsetsTopHeight(WindowInsets.statusBars))
                ProtectionHero()
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(
                        "What Void protects, and what it doesn't",
                        style = MaterialTheme.typography.headlineMedium,
                        fontWeight = FontWeight.Bold,
                    )
                    Text(
                        "Please read this. It is the honest version, and it is short.",
                        style = MaterialTheme.typography.bodyLarge,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                ProtectionSection(
                    title = "What Void protects",
                    symbol = Icons.Filled.VerifiedUser,
                    tint = VoidColors.verified,
                    bullet = Icons.Filled.CheckCircle,
                    items = protects,
                )
                ProtectionSection(
                    title = "What Void does not protect",
                    symbol = Icons.Filled.Warning,
                    tint = VoidColors.warning,
                    bullet = Icons.Filled.RemoveCircle,
                    items = doesNotProtect,
                )
                Spacer(Modifier.height(8.dp))
                if (onAcknowledge == null) Spacer(Modifier.windowInsetsBottomHeight(WindowInsets.navigationBars))
            }
            // Full screen, the text scrolls up under the status bar: a veil there
            // keeps the clock and the icons legible over it.
            if (onAcknowledge != null) {
                Box(
                    Modifier
                        .fillMaxWidth()
                        .windowInsetsTopHeight(WindowInsets.statusBars)
                        .background(MaterialTheme.colorScheme.background.copy(alpha = 0.94f)),
                )
            }
        }
        if (onAcknowledge != null) {
            Surface(color = MaterialTheme.colorScheme.surfaceContainer) {
                Column {
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.4f))
                    PrimaryButton(
                        text = if (reachedEnd) "I've read this" else "Scroll to the end",
                        onClick = onAcknowledge,
                        enabled = reachedEnd,
                        modifier = Modifier
                            .navigationBarsPadding()
                            .padding(horizontal = 20.dp, vertical = 14.dp)
                            .testTag("acknowledgeProtection"),
                    )
                }
            }
        }
    }
}

/** Void's mark on deep space: what the app is, before what it does. */
@Composable
private fun ProtectionHero() {
    val dark = LocalDarkTheme.current
    Column(
        modifier = Modifier
            .padding(top = 12.dp)
            .fillMaxWidth()
            .background(VoidColors.heroBackground(dark), RoundedCornerShape(28.dp))
            .padding(horizontal = 24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        Spacer(Modifier.height(12.dp))
        VoidMark(size = 78.dp, dark = dark)
        Text("Void", fontSize = 34.sp, fontWeight = FontWeight.Bold, color = VoidColors.heroText(dark))
        Text(
            "Messages, calls and files that go only where you send them — over Tor, end to end.",
            style = MaterialTheme.typography.bodyMedium,
            color = VoidColors.heroText(dark).copy(alpha = 0.75f),
            textAlign = TextAlign.Center,
        )
        Spacer(Modifier.height(12.dp))
    }
}

@Composable
private fun ProtectionSection(
    title: String,
    symbol: ImageVector,
    tint: Color,
    bullet: ImageVector,
    items: List<Pair<String, String>>,
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(tint.copy(alpha = 0.07f), RoundedCornerShape(22.dp))
            .padding(18.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Icon(symbol, contentDescription = null, tint = tint)
            Text(title, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold, color = tint)
        }
        for ((heading, body) in items) {
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                Icon(bullet, contentDescription = null, tint = tint, modifier = Modifier.padding(top = 2.dp).size(20.dp))
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(heading, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                    Text(
                        body,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
    }
}

// --- If you lose this phone (FR-REC-01) ----------------------------------------------------

@Composable
fun DeviceLossScreen(
    onSetUpRecovery: () -> Unit,
    onAcceptTheRisk: () -> Unit,
    onRestore: (() -> Unit)? = null,
) {
    var understood by rememberSaveable { mutableStateOf(false) }
    BoxWithConstraints(Modifier.fillMaxSize().systemBarsPadding()) {
        Column(
            modifier = Modifier
                .verticalScroll(rememberScrollState())
                .heightIn(min = maxHeight)
                .padding(24.dp),
            verticalArrangement = Arrangement.spacedBy(24.dp),
        ) {
            Spacer(Modifier.height(12.dp))
            HeroIcon(Icons.Filled.MobileOff, tint = VoidColors.warning, size = 76)
            Text("If you lose this phone", style = MaterialTheme.typography.headlineLarge, fontWeight = FontWeight.Bold)
            // Straight from the core, so it cannot drift from the iOS copy.
            Text(VoidCore.textDeviceLossWarning(), style = MaterialTheme.typography.bodyLarge)
            Text(
                "This is not a limitation we can remove. Your keys never leave this device, " +
                    "which is the reason nobody else can read your messages — and the reason " +
                    "nobody, including us, can get them back for you.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            // The whole row is the switch, as a settings row is: the sentence
            // is the bigger target, and is read out with the switch's state.
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(18.dp))
                    .background(MaterialTheme.colorScheme.surfaceContainerHigh)
                    .toggleable(value = understood, role = Role.Switch, onValueChange = { understood = it })
                    .padding(16.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text(
                    "I understand that losing this phone means losing my messages and my identity.",
                    style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier.weight(1f),
                )
                Switch(
                    checked = understood,
                    onCheckedChange = null,
                    colors = SwitchDefaults.colors(checkedTrackColor = accent),
                    modifier = Modifier.testTag("understandDeviceLoss"),
                )
            }
            Spacer(Modifier.weight(1f))
            Column(verticalArrangement = Arrangement.spacedBy(12.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                PrimaryButton(
                    text = "Set up a recovery file",
                    onClick = onSetUpRecovery,
                    enabled = understood,
                    modifier = Modifier.testTag("setUpRecoveryFile"),
                )
                // Both options are real choices and are presented as such.
                // Non-negotiable #8: no dark patterns on security choices.
                OutlinedButton(
                    onClick = onAcceptTheRisk,
                    enabled = understood,
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp).testTag("continueWithoutRecovery"),
                ) {
                    Text("Continue without one", fontWeight = FontWeight.SemiBold, fontSize = 17.sp)
                }
                if (onRestore != null) {
                    TextButton(onClick = onRestore, modifier = Modifier.testTag("restoreRecoveryFileButton")) {
                        Text("I have a recovery file — restore it")
                    }
                }
            }
        }
    }
}

// --- The flow -------------------------------------------------------------------------------

private enum class OnboardingStep { PROTECTION, DEVICE_LOSS }

/** The protection screen, then the device-loss one; a recovery file made, or one restored. */
@Composable
fun OnboardingFlow(state: AppState) {
    var step by rememberSaveable { mutableStateOf(OnboardingStep.PROTECTION) }
    var makingRecoveryFile by rememberSaveable { mutableStateOf(false) }
    var restoring by rememberSaveable { mutableStateOf(false) }

    BackHandler(enabled = step == OnboardingStep.DEVICE_LOSS) { step = OnboardingStep.PROTECTION }

    Surface(modifier = Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
        AnimatedContent(
            targetState = step,
            transitionSpec = {
                if (targetState == OnboardingStep.DEVICE_LOSS) {
                    slideInHorizontally { it } + fadeIn() togetherWith slideOutHorizontally { -it / 3 } + fadeOut()
                } else {
                    slideInHorizontally { -it / 3 } + fadeIn() togetherWith slideOutHorizontally { it } + fadeOut()
                }
            },
            label = "onboarding",
        ) { current ->
            when (current) {
                OnboardingStep.PROTECTION -> ProtectionScreen(onAcknowledge = { step = OnboardingStep.DEVICE_LOSS })
                OnboardingStep.DEVICE_LOSS -> DeviceLossScreen(
                    onSetUpRecovery = { makingRecoveryFile = true },
                    onAcceptTheRisk = { state.finishOnboarding() },
                    onRestore = { restoring = true },
                )
            }
        }
    }

    // FR-REC-01's "set up a recovery method", here and now. Closing it, made
    // or not, finishes onboarding — as dismissing the iOS sheet does.
    if (makingRecoveryFile) {
        BackHandler {
            makingRecoveryFile = false
            state.finishOnboarding()
        }
        RecoveryFileScreen(
            state = state,
            onClose = {
                makingRecoveryFile = false
                state.finishOnboarding()
            },
            closeLabel = "Done",
        )
    }
    if (restoring) {
        BackHandler { restoring = false }
        RestoreScreen(
            state = state,
            onRestore = { archive, passphrase -> state.restore(archive, passphrase) },
            onCancel = { restoring = false },
        )
    }
}

// --- Restoring a recovery file ----------------------------------------------------------------

/** A recovery file read into memory, with the name it had. */
private class ChosenFile(val bytes: ByteArray, val name: String)

/**
 * Restore a recovery file, at first launch. On success this whole state is
 * replaced by the restored one, so there is nothing to close.
 */
@Composable
fun RestoreScreen(
    state: AppState,
    onRestore: suspend (ByteArray, String) -> String?,
    onCancel: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var chosen by remember { mutableStateOf<ChosenFile?>(null) }
    var passphrase by remember { mutableStateOf("") }
    var working by remember { mutableStateOf(false) }
    var problem by remember { mutableStateOf<String?>(null) }

    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            val file = withContext(Dispatchers.IO) { readChosen(context, uri) }
            if (file == null) {
                problem = "That file couldn't be read."
            } else {
                problem = null
                chosen = file
            }
        }
    }

    FormScreen(title = "Restore", onBack = onCancel, backLabel = "Cancel") {
        FormSection {
            Text(
                "Restoring brings back your identity, contacts and settings, and your messages if " +
                    "the file has them. It replaces this new, empty Void. Each contact appears as " +
                    "waiting to reconnect: send them a new invitation, or scan theirs.",
                style = MaterialTheme.typography.bodyMedium,
                modifier = Modifier.padding(16.dp),
            )
        }
        FormSection {
            ButtonRow(
                title = chosen?.let { "Chosen: ${it.name}" } ?: "Choose the file",
                onClick = {
                    state.expectSystemUi()
                    picker.launch(arrayOf("*/*"))
                },
                enabled = !working,
                modifier = Modifier.testTag("chooseRecoveryFile"),
            )
            RowDivider()
            VoidTextField(
                value = passphrase,
                onValueChange = { passphrase = it },
                placeholder = "Passphrase",
                password = true,
                enabled = !working,
                inCard = true,
                modifier = Modifier.testTag("restorePassphraseField"),
            )
        }
        problem?.let { ProblemSection(it) }
        FormSection {
            WorkingButtonRow(
                title = "Restore",
                workingTitle = "Opening — a few seconds",
                working = working,
                enabled = chosen != null && passphrase.isNotEmpty() && !working,
                modifier = Modifier.testTag("restoreButton"),
                onClick = {
                    val file = chosen ?: return@WorkingButtonRow
                    working = true
                    problem = null
                    scope.launch {
                        val failure = onRestore(file.bytes, passphrase)
                        // On success this screen is gone with the state it belonged to.
                        working = false
                        if (failure != null) problem = failure
                    }
                },
            )
        }
    }
}

private fun readChosen(context: Context, uri: Uri): ChosenFile? = runCatching {
    val name = context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor ->
        if (cursor.moveToFirst()) cursor.getString(0) else null
    } ?: uri.lastPathSegment ?: "Recovery file"
    val bytes = context.contentResolver.openInputStream(uri)?.use { it.readBytes() } ?: return null
    ChosenFile(bytes, name)
}.getOrNull()

/** Something that went wrong, said in a section of its own, in the warning colour. */
@Composable
fun ProblemSection(text: String) {
    FormSection {
        Text(
            text,
            color = VoidColors.warning,
            style = MaterialTheme.typography.bodyMedium,
            modifier = Modifier.padding(16.dp).testTag("problemText"),
        )
    }
}

/** A button row that turns into a spinner and a line saying what is happening. */
@Composable
fun WorkingButtonRow(
    title: String,
    workingTitle: String,
    working: Boolean,
    enabled: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    destructive: Boolean = false,
) {
    if (working) {
        FormRow(
            title = workingTitle,
            modifier = modifier,
            titleColor = MaterialTheme.colorScheme.onSurfaceVariant,
            leading = { CircularProgressIndicator(modifier = Modifier.size(20.dp), strokeWidth = 2.dp) },
        )
    } else {
        ButtonRow(title = title, onClick = onClick, enabled = enabled, destructive = destructive, modifier = modifier)
    }
}

/** Fills the space it is given, centred — for a screen with one thing on it. */
@Composable
fun CenteredBox(modifier: Modifier = Modifier, content: @Composable () -> Unit) {
    Box(modifier.fillMaxSize(), contentAlignment = Alignment.Center) { content() }
}
