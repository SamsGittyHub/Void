package app.void

import android.app.Activity
import android.app.KeyguardManager
import android.content.Context
import android.hardware.biometrics.BiometricManager.Authenticators
import android.hardware.biometrics.BiometricPrompt
import android.net.Uri
import android.os.CancellationSignal
import android.provider.OpenableColumns
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.systemBarsPadding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.GppGood
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextField
import androidx.compose.material3.TextFieldDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.input.key.KeyEventType
import androidx.compose.ui.input.key.key
import androidx.compose.ui.input.key.onPreviewKeyEvent
import androidx.compose.ui.input.key.type
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.withResumed
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/*
 * Locking Void again, the PIN and the duress PIN, the recovery file, and the
 * blocked list (D-047) — the Kotlin mirror of `ios/Void/AppLock.swift`.
 *
 * - **The phone's own lock again on return.** After the chosen time away Void
 *   asks for the fingerprint, face or screen lock — BiometricPrompt, with the
 *   screen lock allowed, so a phone without biometrics still works.
 * - **A PIN, and a duress PIN.** With a PIN set, Void asks for it instead. The
 *   duress PIN is typed into the same box; it destroys the key and the
 *   database (D-017) and Void opens empty, as if just installed. Both are
 *   checked in the core, which keeps only Argon2id hashes, and take the same
 *   second either way.
 * - **The recovery file**, made here and restored at first launch.
 */

/** Whether this phone has a screen lock to ask for. Not on one with none set. */
fun deviceCanAuthenticate(context: Context): Boolean =
    context.getSystemService(KeyguardManager::class.java)?.isDeviceSecure == true

/** The phone's own lock: fingerprint, face, or the screen lock's PIN, pattern or password. */
object DeviceLock {
    /** Ask. [onDone] comes once it is over, whichever way; then [onSuccess] or [onUnavailable] if either applies. */
    fun prompt(activity: Activity, onDone: () -> Unit, onSuccess: () -> Unit, onUnavailable: () -> Unit) {
        val prompt = BiometricPrompt.Builder(activity)
            .setTitle("Unlock Void")
            .setAllowedAuthenticators(Authenticators.BIOMETRIC_WEAK or Authenticators.DEVICE_CREDENTIAL)
            .setConfirmationRequired(false)
            .build()
        val callback = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                onDone()
                onSuccess()
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                onDone()
                // Cancelled or locked out: the lock screen stays, with its button.
                // Nothing to ask with at all: AppState decides whether that is so.
                when (errorCode) {
                    BiometricPrompt.BIOMETRIC_ERROR_NO_DEVICE_CREDENTIAL,
                    BiometricPrompt.BIOMETRIC_ERROR_HW_NOT_PRESENT,
                    BiometricPrompt.BIOMETRIC_ERROR_HW_UNAVAILABLE,
                    -> onUnavailable()
                }
            }
        }
        runCatching { prompt.authenticate(CancellationSignal(), activity.mainExecutor, callback) }
            .onFailure {
                onDone()
                onUnavailable()
            }
    }
}

// --- The lock screen ----------------------------------------------------------------------

/** Over everything while Void is locked. Back leaves Void rather than reaching what is under it. */
@Composable
fun LockScreen(state: AppState) {
    val context = LocalContext.current
    val activity = context as? ComponentActivity
    val dark = LocalDarkTheme.current
    val hasPin = state.pinState.hasPin

    BackHandler { activity?.moveTaskToBack(true) }

    val promptDevice: () -> Unit = {
        if (!deviceCanAuthenticate(context)) {
            state.unlockWithoutDeviceLock()
        } else if (activity != null) {
            state.expectSystemUi()
            DeviceLock.prompt(
                activity,
                onDone = { state.systemUiDone() },
                onSuccess = { state.unlockedWithDevice() },
                onUnavailable = { state.unlockWithoutDeviceLock() },
            )
        }
    }

    // As iOS asks for Face ID as soon as the lock screen shows — once Void is
    // properly on screen, or the prompt has nothing to sit over.
    LaunchedEffect(hasPin) {
        if (!hasPin) activity?.lifecycle?.withResumed { promptDevice() }
    }

    Surface(modifier = Modifier.fillMaxSize(), color = Color.Transparent) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(VoidColors.heroBackground(dark))
                .systemBarsPadding()
                .imePadding(),
            contentAlignment = Alignment.Center,
        ) {
            Column(
                modifier = Modifier.padding(32.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(22.dp),
            ) {
                VoidMark(size = 84.dp, dark = dark)
                Text(
                    "Void is locked",
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.SemiBold,
                    color = VoidColors.heroText(dark),
                )
                if (hasPin) {
                    PinEntry(state, dark)
                } else {
                    PrimaryButton(
                        text = "Unlock",
                        onClick = promptDevice,
                        modifier = Modifier.widthIn(max = 220.dp).testTag("unlockButton"),
                    )
                }
            }
        }
    }
}

@Composable
private fun PinEntry(state: AppState, dark: Boolean) {
    val scope = rememberCoroutineScope()
    val focus = remember { FocusRequester() }
    var pin by remember { mutableStateOf("") }
    var checking by remember { mutableStateOf(false) }
    var wrong by remember { mutableStateOf(false) }
    val text = VoidColors.heroText(dark)

    val submit: () -> Unit = submit@{
        if (pin.length < 4 || checking) return@submit
        checking = true
        wrong = false
        val entered = pin
        scope.launch {
            val unlocked = state.enterPin(entered)
            checking = false
            pin = ""
            wrong = !unlocked
        }
    }

    // Ready to type whenever Void is on screen: the lock usually comes down
    // while Void is in the background, when focus alone brings no keyboard.
    val keyboard = LocalSoftwareKeyboardController.current
    val windowFocused = LocalWindowInfo.current.isWindowFocused
    LaunchedEffect(windowFocused) {
        if (windowFocused) {
            runCatching { focus.requestFocus() }
            keyboard?.show()
        }
    }

    Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(14.dp)) {
        TextField(
            value = pin,
            onValueChange = { typed -> pin = typed.filter { it.isDigit() }.take(32) },
            placeholder = {
                Text("PIN", color = text.copy(alpha = 0.45f), textAlign = TextAlign.Center, modifier = Modifier.fillMaxWidth())
            },
            singleLine = true,
            // Read-only rather than disabled while the PIN is checked, so the
            // field keeps focus and the keyboard stays up for another try.
            readOnly = checking,
            visualTransformation = PasswordVisualTransformation(),
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword, imeAction = ImeAction.Done),
            keyboardActions = KeyboardActions(onDone = { submit() }),
            textStyle = MaterialTheme.typography.headlineSmall.copy(
                fontFamily = FontFamily.Monospace,
                textAlign = TextAlign.Center,
                color = text,
            ),
            shape = RoundedCornerShape(14.dp),
            colors = TextFieldDefaults.colors(
                focusedContainerColor = text.copy(alpha = 0.1f),
                unfocusedContainerColor = text.copy(alpha = 0.1f),
                focusedIndicatorColor = Color.Transparent,
                unfocusedIndicatorColor = Color.Transparent,
                cursorColor = text,
            ),
            modifier = Modifier
                .widthIn(max = 240.dp)
                .focusRequester(focus)
                // A hardware keyboard's Enter: both halves are kept here, and
                // the PIN checked on the release, so no stray release lands
                // on whatever was under the lock screen once it has gone.
                .onPreviewKeyEvent { event ->
                    if (event.key != Key.Enter && event.key != Key.NumPadEnter) return@onPreviewKeyEvent false
                    if (event.type == KeyEventType.KeyUp) submit()
                    true
                }
                .testTag("lockPinField"),
        )
        Text(
            if (wrong) "That's not your PIN." else " ",
            style = MaterialTheme.typography.bodySmall,
            color = VoidColors.warning,
        )
        PrimaryButton(
            text = if (checking) "Checking…" else "Unlock",
            onClick = submit,
            enabled = pin.length >= 4 && !checking,
            modifier = Modifier.widthIn(max = 220.dp).testTag("lockUnlockButton"),
        )
    }
}

// --- Settings: locking and the PIN ------------------------------------------------------------

@Composable
fun AppLockSettingsScreen(state: AppState, onBack: () -> Unit) {
    val nav = LocalNavigator.current
    val context = LocalContext.current
    val pins = state.pinState
    var confirmingRemove by remember { mutableStateOf(false) }

    FormScreen(title = "App lock", onBack = onBack) {
        FormSection(
            footer = if (deviceCanAuthenticate(context) || pins.hasPin) {
                "When you come back to Void after this long, it asks for " +
                    (if (pins.hasPin) "your PIN" else "your fingerprint, face or screen lock") +
                    " again. Shorter is safer if someone could pick up your phone while it's unlocked."
            } else {
                "This phone has no screen lock, so Void can't lock with one. Set a screen lock in " +
                    "Settings, or a PIN below."
            },
        ) {
            MenuPickerRow(
                title = "Lock again",
                options = RelockAfter.entries,
                selected = state.prefs.relockAfter,
                label = { it.label },
                onSelect = { state.prefs.updateRelockAfter(it) },
                modifier = Modifier.testTag("relockPicker"),
            )
        }

        FormSection(
            header = "PIN",
            footer = "With a PIN, Void asks for it — instead of your fingerprint, face or screen lock — " +
                "whenever it locks. It is separate from your phone's screen lock. Only a slow hash of it " +
                "is kept, inside Void's encrypted storage.",
        ) {
            if (pins.hasPin) {
                ButtonRow("Change PIN", onClick = { nav.push(Route.PinSetup(changingDuress = false)) })
                RowDivider()
                ButtonRow("Turn off PIN", onClick = { confirmingRemove = true }, destructive = true)
            } else {
                ButtonRow(
                    "Set a PIN",
                    onClick = { nav.push(Route.PinSetup(changingDuress = false)) },
                    modifier = Modifier.testTag("setPinButton"),
                )
            }
        }

        FormSection(
            header = "Duress PIN",
            footer = if (pins.hasPin) {
                "A second PIN that, typed at Void's lock screen, destroys everything on this phone " +
                    "instead of unlocking."
            } else {
                "Set a PIN first: the duress PIN is typed where the PIN is."
            },
        ) {
            if (pins.hasDuressPin) {
                FormRow(title = "Duress PIN is set", icon = Icons.Filled.GppGood, iconTint = VoidColors.verified)
                RowDivider()
                ButtonRow("Change duress PIN", onClick = { nav.push(Route.PinSetup(changingDuress = true)) })
                RowDivider()
                ButtonRow(
                    "Remove duress PIN",
                    onClick = { nav.push(Route.PinSetup(changingDuress = true)) },
                    destructive = true,
                )
            } else {
                ButtonRow(
                    "Set a duress PIN",
                    onClick = { nav.push(Route.PinSetup(changingDuress = true)) },
                    enabled = pins.hasPin,
                    modifier = Modifier.testTag("setDuressPinButton"),
                )
            }
        }
    }

    if (confirmingRemove) {
        ChoiceDialog(
            title = "Turn off the PIN?",
            message = "Void will ask for your fingerprint, face or screen lock instead. A duress PIN goes with it.",
            choices = listOf(DialogChoice("Turn off PIN and duress PIN", destructive = true) { state.clearPin() }),
            onDismiss = { confirmingRemove = false },
        )
    }
}

/**
 * Set or change the PIN, or set, change or remove the duress PIN. Setting
 * either needs the PIN: the core keeps the two as one record of hashes.
 */
@Composable
fun PinSetupScreen(state: AppState, changingDuress: Boolean, onClose: () -> Unit) {
    val scope = rememberCoroutineScope()
    val needsCurrent = state.pinState.hasPin
    val hasDuress = state.pinState.hasDuressPin
    var currentPin by remember { mutableStateOf("") }
    var newPin by remember { mutableStateOf("") }
    var repeatPin by remember { mutableStateOf("") }
    var duressPin by remember { mutableStateOf("") }
    var confirmPhrase by remember { mutableStateOf("") }
    var removeDuress by remember { mutableStateOf(false) }
    var working by remember { mutableStateOf(false) }
    var problem by remember { mutableStateOf<String?>(null) }

    val confirmation = remember { VoidCore.textDuressConfirmation() }
    val phraseMatches = confirmPhrase.trim().equals(confirmation, ignoreCase = true)
    val canSave = when {
        working -> false
        needsCurrent && currentPin.length < 4 -> false
        changingDuress -> removeDuress || (duressPin.length >= 4 && phraseMatches)
        else -> newPin.length >= 4 && newPin == repeatPin
    }
    val digits: (String) -> String = { typed -> typed.filter { it.isDigit() }.take(32) }

    val save: () -> Unit = {
        working = true
        problem = null
        scope.launch {
            try {
                // A duress PIN typed here as the "current PIN" must not wipe
                // anything: only the real PIN goes on.
                if (needsCurrent && state.checkPin(currentPin) != PinCheck.UNLOCK) {
                    problem = "That's not your PIN."
                    return@launch
                }
                val ok = if (changingDuress) {
                    state.setPin(currentPin, if (removeDuress) null else duressPin)
                } else {
                    state.setPin(newPin, null)
                }
                if (ok) onClose() else problem = "The duress PIN must be different from your PIN."
            } finally {
                working = false
            }
        }
    }

    FormScreen(
        title = if (changingDuress) "Duress PIN" else if (needsCurrent) "Change PIN" else "Set a PIN",
        onBack = onClose,
        backLabel = "Cancel",
    ) {
        if (needsCurrent) {
            FormSection(header = "Your PIN") {
                VoidTextField(
                    value = currentPin,
                    onValueChange = { currentPin = digits(it) },
                    placeholder = "Current PIN",
                    password = true,
                    keyboardType = KeyboardType.NumberPassword,
                    inCard = true,
                    modifier = Modifier.testTag("currentPinField"),
                )
            }
        }
        if (changingDuress) {
            FormSection(header = "Read this first") {
                Text(
                    VoidCore.textDuressDisclosure(),
                    style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier.padding(16.dp),
                )
            }
            if (hasDuress) {
                FormSection {
                    ToggleRow("Remove the duress PIN", checked = removeDuress, onCheckedChange = { removeDuress = it })
                }
            }
            if (!removeDuress) {
                FormSection(
                    header = "Duress PIN",
                    footer = "Different from your PIN, and memorable enough to type under pressure. " +
                        "Typed at Void's lock screen, it destroys the key that protects everything here " +
                        "in under a second, and Void opens empty. It can't be undone, by you or by us.",
                ) {
                    VoidTextField(
                        value = duressPin,
                        onValueChange = { duressPin = digits(it) },
                        placeholder = "Duress PIN",
                        password = true,
                        keyboardType = KeyboardType.NumberPassword,
                        inCard = true,
                        modifier = Modifier.testTag("duressPinField"),
                    )
                }
                // FR-UI-04: typing, not tapping — a tap is muscle memory, typing is a decision.
                FormSection(header = "Confirm") {
                    Text(
                        "Type: $confirmation",
                        style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(start = 16.dp, end = 16.dp, top = 14.dp),
                    )
                    VoidTextField(
                        value = confirmPhrase,
                        onValueChange = { confirmPhrase = it },
                        placeholder = "Confirmation phrase",
                        monospace = true,
                        inCard = true,
                        modifier = Modifier.testTag("duressPhraseField"),
                    )
                }
            }
        } else {
            FormSection(
                footer = "At least four digits; six or more is better." +
                    if (hasDuress) " Changing it removes your duress PIN; set it again after." else "",
            ) {
                VoidTextField(
                    value = newPin,
                    onValueChange = { newPin = digits(it) },
                    placeholder = "New PIN",
                    password = true,
                    keyboardType = KeyboardType.NumberPassword,
                    inCard = true,
                    modifier = Modifier.testTag("newPinField"),
                )
                RowDivider()
                VoidTextField(
                    value = repeatPin,
                    onValueChange = { repeatPin = digits(it) },
                    placeholder = "New PIN again",
                    password = true,
                    keyboardType = KeyboardType.NumberPassword,
                    inCard = true,
                    modifier = Modifier.testTag("repeatPinField"),
                )
            }
        }
        problem?.let { ProblemSection(it) }
        FormSection {
            WorkingButtonRow(
                title = if (changingDuress) (if (removeDuress) "Remove duress PIN" else "Set duress PIN") else "Save PIN",
                workingTitle = "Checking — a second",
                working = working,
                enabled = canSave,
                destructive = changingDuress && removeDuress,
                onClick = save,
                modifier = Modifier.testTag("savePinButton"),
            )
        }
    }
}

// --- The recovery file (FR-REC-01 … FR-REC-04) ---------------------------------------------------

/**
 * Make a recovery file and save it where the user chooses — a folder on the
 * phone, a USB stick, a cloud drive. With [closeLabel], the onboarding
 * version, closed with a word rather than an arrow.
 */
@Composable
fun RecoveryFileScreen(state: AppState, onClose: () -> Unit, closeLabel: String? = null) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var passphrase by remember { mutableStateOf("") }
    var repeated by remember { mutableStateOf("") }
    var includeMessages by remember { mutableStateOf(true) }
    var readWarning by remember { mutableStateOf(false) }
    var working by remember { mutableStateOf(false) }
    var sealed by remember { mutableStateOf<ByteArray?>(null) }
    var savedAs by remember { mutableStateOf<String?>(null) }
    var problem by remember { mutableStateOf<String?>(null) }

    val strongEnough = passphrase.length >= 12

    val saver = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        val bytes = sealed
        sealed = null
        if (uri == null || bytes == null) return@rememberLauncherForActivityResult
        scope.launch {
            val name = withContext(Dispatchers.IO) { writeTo(context, uri, bytes) }
            if (name == null) {
                problem = "The recovery file couldn't be written there."
            } else {
                problem = null
                savedAs = name
            }
        }
    }

    FormScreen(title = "Recovery file", onBack = onClose, backLabel = closeLabel) {
        FormSection {
            Text(
                "A recovery file holds your identity — your security code — your contacts and " +
                    "settings, and if you choose your messages, sealed with a passphrase. On a new " +
                    "phone, restore it when Void first opens; then reconnect with each contact by " +
                    "a new invitation. Your security code stays the same, so verifications still hold.",
                style = MaterialTheme.typography.bodyMedium,
                modifier = Modifier.padding(16.dp),
            )
        }
        FormSection(
            header = "Passphrase",
            footer = "At least 12 characters. Several unrelated words are easy to remember and hard to " +
                "guess. Nobody can recover a forgotten one — not you, not us.",
        ) {
            VoidTextField(
                value = passphrase,
                onValueChange = { passphrase = it },
                placeholder = "Passphrase",
                password = true,
                inCard = true,
                enabled = !working,
                modifier = Modifier.testTag("recoveryPassphraseField"),
            )
            RowDivider()
            VoidTextField(
                value = repeated,
                onValueChange = { repeated = it },
                placeholder = "Passphrase again",
                password = true,
                inCard = true,
                enabled = !working,
                modifier = Modifier.testTag("recoveryRepeatField"),
            )
            RowDivider()
            ToggleRow("Include messages", checked = includeMessages, onCheckedChange = { includeMessages = it })
        }
        FormSection(header = "Before you save it") {
            Text(
                VoidCore.textExportStorageWarning(),
                style = MaterialTheme.typography.bodyMedium,
                modifier = Modifier.padding(16.dp),
            )
            RowDivider()
            ToggleRow(
                "I understand where this file can be read",
                checked = readWarning,
                onCheckedChange = { readWarning = it },
                modifier = Modifier.testTag("recoveryWarningToggle"),
            )
        }
        problem?.let { ProblemSection(it) }
        savedAs?.let { name ->
            FormSection {
                FormRow(
                    title = "Saved as “$name”",
                    icon = Icons.Filled.GppGood,
                    iconTint = VoidColors.verified,
                    modifier = Modifier.testTag("recoveryFileSaved"),
                )
            }
        }
        FormSection {
            WorkingButtonRow(
                title = "Make recovery file",
                workingTitle = "Sealing — a few seconds",
                working = working,
                enabled = strongEnough && passphrase == repeated && readWarning && !working,
                modifier = Modifier.testTag("makeRecoveryFileButton"),
                onClick = {
                    working = true
                    problem = null
                    savedAs = null
                    scope.launch {
                        val bytes = state.makeRecoveryFile(passphrase, includeMessages)
                        working = false
                        if (bytes != null) {
                            passphrase = ""
                            repeated = ""
                            sealed = bytes
                            state.expectSystemUi()
                            saver.launch("Void recovery file.void")
                        }
                    }
                },
            )
        }
    }
}

/** Write [bytes] to [uri]; the name it was saved under, or null if it couldn't be. */
private fun writeTo(context: Context, uri: Uri, bytes: ByteArray): String? = runCatching {
    context.contentResolver.openOutputStream(uri, "wt")?.use { it.write(bytes) } ?: return null
    context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor ->
        if (cursor.moveToFirst()) cursor.getString(0) else null
    } ?: "Void recovery file.void"
}.getOrNull()

// --- Blocked people ----------------------------------------------------------------------------

@Composable
fun BlockedScreen(state: AppState, onBack: () -> Unit) {
    LaunchedEffect(Unit) { state.refreshBlocked() }
    FormScreen(title = "Blocked", onBack = onBack) {
        FormSection {
            if (state.blockedContacts.isEmpty()) {
                Text(
                    "Nobody. Block someone from their contact details, in the conversation.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(16.dp).testTag("blockedEmpty"),
                )
            }
            state.blockedContacts.forEachIndexed { index, blocked ->
                if (index > 0) RowDivider()
                FormRow(
                    title = blocked.name.ifBlank { "Unnamed contact" },
                    subtitle = "Blocked ${Format.shortDate(blocked.blockedAtSeconds)}",
                    trailing = {
                        OutlinedButton(onClick = { state.unblock(blocked.fingerprint) }) { Text("Unblock") }
                    },
                )
            }
        }
    }
}
