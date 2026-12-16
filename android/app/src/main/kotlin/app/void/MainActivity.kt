package app.void

import android.Manifest
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.MutableTransitionState
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBars
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Forum
import androidx.compose.material.icons.filled.Notifications
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import kotlinx.coroutines.flow.first

/**
 * The app entry point.
 *
 * FR-STOR-06's app-switcher protection: [WindowManager.LayoutParams.FLAG_SECURE]
 * is the Android platform mechanism for what iOS needs a manual snapshot
 * overlay for (see `VoidApp.swift`'s `privacyCover`) — it keeps every screen
 * out of the task switcher's thumbnail and out of screenshots in the first
 * place, at the OS level, for the whole activity. Everything Void shows is
 * drawn in this one window, routes and sheets included, so all of it is
 * covered.
 *
 * The engine is not this activity's: [VoidApplication] owns it, so a rotation
 * or any other recreation of this activity leaves it running.
 */
class MainActivity : ComponentActivity() {
    private val app get() = application as VoidApplication

    /** A link or a notification tap, waiting until there is a Void ready to take it. */
    private var pendingIntent by mutableStateOf<Intent?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        // Recreated with the same intent it was started with: already handled.
        if (savedInstanceState == null) pendingIntent = intent

        setContent {
            val ready = (app.phase as? LaunchPhase.Ready)?.state
            val dark = isDarkTheme(app.prefs.appearance)
            // The call screens are dark whatever the appearance; their status
            // bar's icons must be light.
            val callShown = ready != null &&
                ((ready.activeCall != null && !ready.isCallMinimized) || ready.pendingDisclosure != null)
            val lightIcons = dark || callShown
            // A call shows over the lock screen and wakes it, and only a call:
            // once it is over or tucked away, Void goes back behind the lock
            // screen, so no chat is ever shown on it (D-052).
            LaunchedEffect(callShown) {
                setShowWhenLocked(callShown)
                setTurnScreenOn(callShown)
            }
            LaunchedEffect(lightIcons) {
                enableEdgeToEdge(
                    statusBarStyle = if (lightIcons) {
                        SystemBarStyle.dark(android.graphics.Color.TRANSPARENT)
                    } else {
                        SystemBarStyle.light(android.graphics.Color.TRANSPARENT, android.graphics.Color.TRANSPARENT)
                    },
                    navigationBarStyle = if (lightIcons) {
                        SystemBarStyle.dark(DARK_SCRIM)
                    } else {
                        SystemBarStyle.light(LIGHT_SCRIM, DARK_SCRIM)
                    },
                )
            }
            VoidTheme(dark = dark) {
                Surface(modifier = Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
                    when (val phase = app.phase) {
                        LaunchPhase.Opening -> OpeningScreen()
                        is LaunchPhase.Failed -> FailedScreen(phase.message)
                        is LaunchPhase.Ready -> AppRoot(
                            state = phase.state,
                            intent = pendingIntent,
                            onIntentHandled = { pendingIntent = null },
                        )
                    }
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        pendingIntent = intent
    }

    override fun onStart() {
        super.onStart()
        (app.phase as? LaunchPhase.Ready)?.state?.becameActive()
    }

    override fun onResume() {
        super.onResume()
        // Back from a dialog that only paused Void: see AppState.systemUiDone.
        (app.phase as? LaunchPhase.Ready)?.state?.systemUiDone()
    }

    override fun onStop() {
        super.onStop()
        (app.phase as? LaunchPhase.Ready)?.state?.enteredBackground()
    }

    private companion object {
        // The scrims Android draws behind three-button navigation, as
        // enableEdgeToEdge's defaults do.
        val LIGHT_SCRIM = android.graphics.Color.argb(0xe6, 0xFF, 0xFF, 0xFF)
        val DARK_SCRIM = android.graphics.Color.argb(0x80, 0x1b, 0x1b, 0x1b)
    }
}

/** Hidden from TalkBack while something covers it: only what is on top can be read out. */
private fun Modifier.covered(covered: Boolean): Modifier = if (covered) clearAndSetSemantics {} else this

// --- before there is a Void ---------------------------------------------------------------------

@Composable
private fun OpeningScreen() {
    val dark = LocalDarkTheme.current
    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(VoidColors.heroBackground(dark)),
        contentAlignment = Alignment.Center,
    ) {
        Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(22.dp)) {
            VoidMark(size = 96.dp, dark = dark)
            CircularProgressIndicator(color = VoidColors.heroText(dark), strokeWidth = 2.dp, modifier = Modifier.size(28.dp))
            Text("Opening…", color = VoidColors.heroText(dark).copy(alpha = 0.7f))
        }
    }
}

@Composable
private fun FailedScreen(message: String) {
    Box(Modifier.fillMaxSize().padding(32.dp), contentAlignment = Alignment.Center) {
        Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Icon(Icons.Filled.Warning, contentDescription = null, tint = VoidColors.warning, modifier = Modifier.size(40.dp))
            Text("Void could not start", style = MaterialTheme.typography.titleMedium)
            Text(
                message,
                style = MaterialTheme.typography.bodyMedium,
                textAlign = TextAlign.Center,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

// --- the app ------------------------------------------------------------------------------------

@Composable
private fun AppRoot(state: AppState, intent: Intent?, onIntentHandled: () -> Unit) {
    val nav = remember(state) { Navigator() }
    val context = LocalContext.current
    val activity = context as? ComponentActivity

    // A Void opened while this activity is on screen — after a restore, or the
    // duress PIN — starts in the foreground.
    LaunchedEffect(state) {
        if (activity?.lifecycle?.currentState?.isAtLeast(Lifecycle.State.STARTED) == true) state.becameActive()
    }

    // Links and notification taps, once what they point at has been read.
    LaunchedEffect(state, intent) {
        val pending = intent ?: return@LaunchedEffect
        snapshotFlow { state.loaded }.first { it }
        handleIntent(state, nav, pending)
        onIntentHandled()
    }

    CompositionLocalProvider(LocalNavigator provides nav) {
        Box(Modifier.fillMaxSize()) {
            Box(Modifier.fillMaxSize().covered(state.isLocked)) {
                when {
                    // Until the stored state is read, nobody knows whether this
                    // is a first launch: no onboarding flash for a returning user.
                    !state.loaded -> OpeningScreen()
                    !state.protectionAcknowledged -> OnboardingFlow(state)
                    else -> MainContent(state, nav)
                }
            }
            if (state.isLocked) LockScreen(state)
        }
        // Onboarding's recovery file can fail too; never over the lock screen.
        if (!state.isLocked) {
            state.lastError?.let { message ->
                AlertDialog(
                    onDismissRequest = { state.lastError = null },
                    confirmButton = { TextButton(onClick = { state.lastError = null }) { Text("OK") } },
                    title = { Text("Something went wrong") },
                    text = { Text(message) },
                    modifier = Modifier.testTag("errorAlert"),
                )
            }
        }
    }
}

private fun handleIntent(state: AppState, nav: Navigator, intent: Intent) {
    // A `void://` link tapped in a browser, a message, anywhere else.
    val link = intent.dataString?.takeIf { intent.data?.scheme.equals("void", ignoreCase = true) }
    if (link != null) {
        nav.clear()
        state.openInvite(link)
        state.showingNewContact = true
        return
    }
    // Answer, from the incoming-call notification: the disclosure, then the call.
    if (intent.action == Notifier.ACTION_ANSWER) {
        state.requestAnswer()
        return
    }
    if (intent.action == Notifier.ACTION_SHOW_CALL) return
    intent.getStringExtra(Notifier.EXTRA_CONVERSATION)?.let { key ->
        nav.clear()
        state.openFromNotification(key)
    }
}

/**
 * Everything after onboarding, in layers: the tabs; the open chat over them;
 * screens opened from either; adding a contact; then anything about a call;
 * then the line at the top. The lock screen is over all of it, in [AppRoot].
 */
@Composable
private fun MainContent(state: AppState, nav: Navigator) {
    val context = LocalContext.current
    val call = state.activeCall
    val barShown = call != null && state.isCallMinimized
    val callShown = (call != null && !state.isCallMinimized) || state.pendingDisclosure != null

    // A chat opened from anywhere starts with nothing over it.
    LaunchedEffect(state.openChat) {
        if (state.openChat != null) nav.clear()
    }

    // Asked for once, after onboarding, when Void is unlocked — not over the lock.
    val notificationPermission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {
        state.prefs.askedForNotifications = true
    }
    LaunchedEffect(state.isLocked) {
        if (!state.isLocked && Build.VERSION.SDK_INT >= 33 && !state.prefs.askedForNotifications &&
            !Notifier.isAllowed(context)
        ) {
            state.prefs.askedForNotifications = true
            state.expectSystemUi()
            notificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    BackHandler(
        enabled = state.showingNewContact || nav.stack.isNotEmpty() || state.openChat != null ||
            state.selectedTab != MainTab.CHATS,
    ) {
        when {
            state.showingNewContact -> state.newContactScreenClosed()
            nav.stack.isNotEmpty() -> nav.pop()
            state.openChat != null -> state.closeConversation()
            else -> state.selectedTab = MainTab.CHATS
        }
    }

    Box(Modifier.fillMaxSize()) {
        Column(Modifier.fillMaxSize().covered(callShown)) {
            if (call != null && state.isCallMinimized) MinimizedCallBar(state, call)
            Box(
                Modifier
                    .weight(1f)
                    .then(if (barShown) Modifier.consumeWindowInsets(WindowInsets.statusBars) else Modifier),
            ) {
                val chat = state.openChat
                val routes = nav.stack
                val overTabs = chat != null || routes.isNotEmpty() || state.showingNewContact
                Box(Modifier.fillMaxSize().covered(overTabs)) { MainTabs(state) }
                if (chat != null) {
                    Box(Modifier.fillMaxSize().covered(routes.isNotEmpty() || state.showingNewContact)) {
                        ConversationScreen(state, chat)
                    }
                }
                routes.forEachIndexed { index, route ->
                    key(route) {
                        val coveredRoute = index < routes.lastIndex || state.showingNewContact
                        EnteringScreen(Modifier.covered(coveredRoute)) { RouteScreen(state, nav, route) }
                    }
                }
                if (state.showingNewContact) {
                    EnteringScreen { NewContactScreen(state) }
                }
                MinimizedCallVideo(state)
            }
        }

        if (callShown) CallContainer(state)

        NoticeBanner(text = state.notice)
    }
}

/** A screen sliding in over the one under it. */
@Composable
private fun EnteringScreen(modifier: Modifier = Modifier, content: @Composable () -> Unit) {
    val shown = remember { MutableTransitionState(false).apply { targetState = true } }
    AnimatedVisibility(
        visibleState = shown,
        enter = slideInHorizontally { it / 4 } + fadeIn(),
        modifier = modifier.fillMaxSize(),
    ) {
        content()
    }
}

@Composable
private fun RouteScreen(state: AppState, nav: Navigator, route: Route) {
    val close = { nav.close(route) }
    when (route) {
        is Route.ContactDetails -> ContactDetailsScreen(state, route)
        is Route.Verification -> VerificationScreen(state, route)
        is Route.GroupDetails -> GroupDetailsScreen(state, route)
        is Route.AddMembers -> AddMembersScreen(state, route)
        Route.NewGroup -> NewGroupScreen(state, route)
        is Route.ViewImage -> ImageViewerScreen(state, route)
        is Route.PlayVideo -> VideoPlayerScreen(state, route)
        is Route.ViewFile -> FileViewerScreen(state, route)
        is Route.SendFile -> SendFileScreen(state, route)
        Route.KeyStorage -> KeyStorageScreen(state, onBack = close)
        Route.AppLock -> AppLockSettingsScreen(state, onBack = close)
        is Route.PinSetup -> PinSetupScreen(state, route.changingDuress, onClose = close)
        Route.Retention -> RetentionScreen(state, onBack = close)
        Route.RecoveryFile -> RecoveryFileScreen(state, onClose = close)
        Route.Blocked -> BlockedScreen(state, onBack = close)
        Route.NotificationSettings -> NotificationSettingsScreen(state, onBack = close)
        Route.Protections -> ProtectionsScreen(onBack = close)
    }
}

/** The two tabs, Chats and Security, and the bar that switches between them. */
@Composable
private fun MainTabs(state: AppState) {
    Column(Modifier.fillMaxSize()) {
        Box(Modifier.weight(1f)) {
            when (state.selectedTab) {
                MainTab.CHATS -> ConversationListScreen(state)
                MainTab.SECURITY -> SecurityHomeScreen(state)
            }
        }
        val unread = state.conversations.sumOf { it.unread }
        NavigationBar(containerColor = MaterialTheme.colorScheme.surfaceContainer) {
            val colors = NavigationBarItemDefaults.colors(
                selectedIconColor = accent,
                selectedTextColor = accent,
                indicatorColor = accent.copy(alpha = 0.14f),
            )
            NavigationBarItem(
                selected = state.selectedTab == MainTab.CHATS,
                onClick = { state.selectedTab = MainTab.CHATS },
                icon = {
                    BadgedBox(badge = { if (unread > 0) Badge { Text(if (unread > 99) "99+" else "$unread") } }) {
                        Icon(Icons.Filled.Forum, contentDescription = null)
                    }
                },
                label = { Text("Chats") },
                colors = colors,
                modifier = Modifier.testTag("chatsTab"),
            )
            NavigationBarItem(
                selected = state.selectedTab == MainTab.SECURITY,
                onClick = { state.selectedTab = MainTab.SECURITY },
                icon = { Icon(Icons.Filled.Shield, contentDescription = null) },
                label = { Text("Security") },
                colors = colors,
                modifier = Modifier.testTag("securityTab"),
            )
        }
    }
}

/**
 * A short line at the top of the screen that goes away on its own. Touches go
 * through it to whatever is underneath: it must never stand between a thumb
 * and a button.
 */
@Composable
private fun NoticeBanner(text: String?) {
    var shown by remember { mutableStateOf(text ?: "") }
    if (text != null) shown = text
    AnimatedVisibility(
        visible = text != null,
        enter = slideInVertically { -it } + fadeIn(),
        exit = slideOutVertically { -it } + fadeOut(),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Box(Modifier.fillMaxWidth().statusBarsPadding().padding(top = 8.dp, start = 16.dp, end = 16.dp), contentAlignment = Alignment.TopCenter) {
            Row(
                modifier = Modifier
                    .shadow(10.dp, RoundedCornerShape(50))
                    .background(MaterialTheme.colorScheme.surfaceContainerHighest, RoundedCornerShape(50))
                    .padding(horizontal = 16.dp, vertical = 11.dp)
                    .testTag("noticeBanner"),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Icon(Icons.Filled.Notifications, contentDescription = null, tint = accent, modifier = Modifier.size(16.dp))
                Text(shown, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
            }
        }
    }
}
