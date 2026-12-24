package com.frederikberg.inkluse.ui

import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import com.frederikberg.inkluse.kit.auth.SignInStatus
import com.frederikberg.inkluse.kit.engine.ArchiveFull
import com.frederikberg.inkluse.kit.engine.ArchiveRoom
import com.frederikberg.inkluse.kit.engine.ArchiveState
import com.frederikberg.inkluse.kit.engine.ArchiveSummary
import com.frederikberg.inkluse.kit.engine.Breaker
import com.frederikberg.inkluse.kit.engine.ClockLevel
import com.frederikberg.inkluse.kit.engine.DeviceInfo
import com.frederikberg.inkluse.kit.engine.FakeScript
import com.frederikberg.inkluse.kit.engine.LocalStatus
import com.frederikberg.inkluse.kit.engine.NotifyTimes
import com.frederikberg.inkluse.kit.engine.OtherDeviceAction
import com.frederikberg.inkluse.kit.engine.RunMode
import com.frederikberg.inkluse.kit.engine.RunOutcome
import com.frederikberg.inkluse.kit.engine.RunPhase
import com.frederikberg.inkluse.kit.engine.RunReason
import com.frederikberg.inkluse.kit.engine.RunResult
import com.frederikberg.inkluse.kit.engine.Waiting
import com.frederikberg.inkluse.kit.keys.KeysView
import com.frederikberg.inkluse.kit.keys.OwnerAct
import com.frederikberg.inkluse.kit.run.RunState
import com.frederikberg.inkluse.kit.setup.DeviceAnswer
import com.frederikberg.inkluse.kit.setup.Review
import com.frederikberg.inkluse.kit.setup.SetupStep
import com.frederikberg.inkluse.kit.setup.SetupView
import com.frederikberg.inkluse.kit.status.LiveLine
import com.frederikberg.inkluse.kit.status.PhoneFacts
import com.frederikberg.inkluse.kit.status.PhoneStates
import com.frederikberg.inkluse.kit.status.StatusAction
import com.frederikberg.inkluse.kit.status.StatusLines
import com.frederikberg.inkluse.kit.status.Words
import com.github.takahirom.roborazzi.captureRoboImage
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import java.time.ZoneOffset

@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [35], qualifiers = "w411dp-h891dp-xxhdpi")
class ScreensTest {
    @get:Rule
    val compose = createAndroidComposeRule<ComponentActivity>()

    private val now = 1_766_400_000_000L
    private val words = Words(ZoneOffset.UTC) { now }
    private val day = 86_400_000L

    private fun keepScreenOn(): Boolean =
        compose.activity.window.attributes.flags and WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON != 0

    private val idleStatus =
        LocalStatus(
            now - 3_600_000,
            now - 7_200_000,
            RunResult.OK,
            null,
            Waiting(0, 312_000_000, 0),
            null,
            NotifyTimes(null, null, null),
        )

    private val running =
        RunState.Running(
            RunMode.Import(false, 1000, false),
            RunPhase.MEDIA,
            12,
            20,
            600_000_000,
            1_000_000_000,
        )

    @Test
    fun `the import screen keeps the display on exactly while it shows a running import`() {
        var run: RunState by mutableStateOf(RunState.Idle)
        var shown by mutableStateOf(true)
        compose.setContent {
            if (shown) ImportScreen(run, StatusLines.of(idleStatus, null, words), false, ImportCallbacks({}, {}, {}))
        }
        compose.waitForIdle()
        assertFalse(keepScreenOn())

        run = RunState.Running(RunMode.Check, RunPhase.SCAN, 0, 0, 0, 0)
        compose.waitForIdle()
        assertFalse("a check is no import", keepScreenOn())

        run = running
        compose.waitForIdle()
        assertTrue(keepScreenOn())
        compose.onRoot().captureRoboImage("$SCREENSHOTS/import-running.png")

        shown = false
        compose.waitForIdle()
        assertFalse("leaving the screen clears it", keepScreenOn())

        shown = true
        compose.waitForIdle()
        assertTrue(keepScreenOn())

        run = RunState.Finished(running.mode, RunOutcome(RunResult.OK, null, null, null), now)
        compose.waitForIdle()
        assertFalse("a finished import clears it", keepScreenOn())
    }

    @Test
    fun `a tripped breaker offers its two ways out`() {
        val tripped =
            idleStatus.copy(
                lastResult = RunResult.FAILED,
                reason = RunReason.BREAKER,
                breaker = Breaker(41_200, 5_812),
                diagnostic = "inkluse-diagnostic-1",
                notify = NotifyTimes(null, null, RunReason.BREAKER),
            )
        val pressed = mutableListOf<StatusAction>()
        compose.setContent {
            ImportScreen(
                RunState.Idle,
                StatusLines.of(tripped, null, words),
                false,
                ImportCallbacks({ pressed += it }, {}, {}),
            )
        }
        compose.onNodeWithTag(ImportTags.action(StatusAction.IMPORT_ANYWAY)).performClick()
        compose.onNodeWithTag(ImportTags.action(StatusAction.SHARE_DIAGNOSTIC)).assertExists()
        compose.onNodeWithText(PhoneStates.table.diagnosticDestination).assertExists()
        assertEquals(listOf(StatusAction.IMPORT_ANYWAY), pressed)
        compose.onRoot().captureRoboImage("$SCREENSHOTS/import-breaker.png")
    }

    @Test
    fun `a status days old offers a run, and what the app knows of itself follows without hiding it`() {
        val old = idleStatus.copy(phoneClockMs = now - 4 * day, phoneClockLevel = ClockLevel.ALARM)
        val pressed = mutableListOf<StatusAction>()
        compose.setContent {
            ImportScreen(
                RunState.Idle,
                StatusLines.of(old, null, words, PhoneFacts(notificationsOff = true, mayBePaused = true)),
                false,
                ImportCallbacks({ pressed += it }, {}, {}),
            )
        }
        compose.onNodeWithText("Archive now").performScrollTo().performClick()
        compose.onNodeWithText("Keep Inkluse running").performScrollTo().performClick()
        compose.onNodeWithText("Turn on notifications").performScrollTo().performClick()
        assertEquals(
            listOf(StatusAction.ARCHIVE_NOW, StatusAction.KEEP_RUNNING, StatusAction.TURN_ON_NOTIFICATIONS),
            pressed,
        )
        compose.onNodeWithTag(ImportTags.note("may_be_paused")).assertExists()
        compose.onRoot().captureRoboImage("$SCREENSHOTS/import-not-running.png")
    }

    @Test
    fun `a full archive says the server's numbers and offers to continue`() {
        val full =
            idleStatus.copy(
                lastResult = RunResult.FAILED,
                reason = RunReason.ARCHIVE_FULL,
                archiveFull = ArchiveFull("quota_exceeded", ArchiveRoom(50_000_000_000, 50_000_000_000)),
                notify = NotifyTimes(null, null, RunReason.ARCHIVE_FULL),
            )
        compose.setContent {
            ImportScreen(RunState.Idle, StatusLines.of(full, null, words), false, ImportCallbacks({}, {}, {}))
        }
        compose
            .onNodeWithText(
                "The archive is full at the Inkluse server (50.0 GB of 50.0 GB)",
                substring = true,
            ).assertExists()
        compose.onNodeWithTag(ImportTags.action(StatusAction.CONTINUE_IMPORT)).assertExists()
        compose.onRoot().captureRoboImage("$SCREENSHOTS/import-archive-full.png")
    }

    @Test
    fun `no archive yet takes an invite code for the new one`() {
        val typed = mutableListOf<String>()
        compose.setContent {
            ArchiveScreen(
                SetupView(SetupStep.ARCHIVE, archives = emptyList()),
                words,
                callbacks(onInvite = {
                    typed +=
                        it
                }),
            )
        }
        compose.onNodeWithTag(ArchiveTags.INVITE).performTextInput("invite-1")
        assertEquals("invite-1", typed.last())
        compose.onNodeWithTag(ArchiveTags.CREATE).assertExists()
        compose.onRoot().captureRoboImage("$SCREENSHOTS/archive-none-invite.png")
    }

    @Test
    fun `the licence and source screen names both and lists the notices`() {
        var opened = 0
        compose.setContent {
            AboutScreen(
                "0.2.0",
                listOf("rusqlite 0.44.0: MIT", "MIT License text"),
                onOpenSource = { opened++ },
                onBack = {},
            )
        }
        compose.onNodeWithText("AGPL-3.0-only", substring = true).assertExists()
        compose.onNodeWithText("https://github.com/frederikberg/inkluse", substring = true).assertExists()
        compose.onNodeWithText("rusqlite 0.44.0: MIT").assertExists()
        compose.onNodeWithTag(AboutTags.SOURCE).performClick()
        assertEquals(1, opened)
        compose.onRoot().captureRoboImage("$SCREENSHOTS/about.png")
    }

    @Test
    fun `the notices file splits into its paragraphs`() {
        assertEquals(listOf("a 1: MIT\nhttps://a", "b"), noticeParagraphs("a 1: MIT\nhttps://a\n\n\n  b\n"))
    }

    @Test
    fun `the server screen`() {
        compose.setContent {
            ServerScreen(
                ServerState("inkluse.example.org", SignInStatus.Idle, ended = false, fixtureMode = false),
                {},
                {},
                {},
            )
        }
        compose.onRoot().captureRoboImage("$SCREENSHOTS/server.png")
    }

    @Test
    fun `the archive screen leads with the archive this sign-in has`() {
        val view = SetupView(SetupStep.ARCHIVE, archives = listOf(ArchiveSummary("a", "admin", now - 30 * day)))
        compose.setContent { ArchiveScreen(view, words, callbacks()) }
        compose.onNodeWithTag(ArchiveTags.PASTE_EXISTING).assertExists()
        compose.onNodeWithTag(ArchiveTags.CREATE).assertDoesNotExist()
        compose.onRoot().captureRoboImage("$SCREENSHOTS/archive-existing.png")
    }

    @Test
    fun `the review asks about the other device and waits for an answer`() {
        val other =
            DeviceInfo(
                "0f".repeat(16),
                "Inkluse for iPhone 0.1.0",
                now - 30 * day,
                true,
                false,
                now - 3 * day,
                now - 3 * day,
                212,
            )
        var answer: DeviceAnswer? by mutableStateOf(null)
        compose.setContent {
            ArchiveScreen(
                SetupView(
                    SetupStep.REVIEW,
                    review =
                        Review(
                            ArchiveState(true, 7, 2, listOf(other, other.copy(id = "me"))),
                            listOf(
                                other to answer,
                            ),
                        ),
                ),
                words,
                callbacks(onAnswer = { _, a -> answer = a }),
            )
        }
        compose.onNodeWithTag(ArchiveTags.ENROL).assertExists()
        compose.onNodeWithTag(ArchiveTags.answer(other.id, DeviceAnswer.NOT_IN_USE)).performClick()
        assertEquals(DeviceAnswer.NOT_IN_USE, answer)
        compose.onRoot().captureRoboImage("$SCREENSHOTS/archive-review.png")
    }

    @Test
    fun `the signal screen with its first look`() {
        val look =
            FakeScript.SAMPLE_FIRST_LOOK.copy(
                lastMessageAtMs = now - day,
                archiveRoom = ArchiveRoom(30_000_000_000, 50_000_000_000),
            )
        var skip by mutableStateOf(false)
        compose.setContent {
            SignalScreen(
                SetupView(SetupStep.SIGNAL, folderChosen = true, recoveryKeyStored = true, skipDisappearing = skip),
                LiveLine.FirstLook(StatusLines.firstLook(look, words), look.disappearingChats),
                SignalCallbacks({}, {}, {}, {}, {}, onSkipDisappearing = { skip = it }),
                settingsOpenNext = true,
            )
        }
        compose.onNodeWithTag(SignalTags.START_IMPORT).assertExists()
        compose.onNodeWithTag(SignalTags.SETTINGS_NEXT).assertExists()
        compose.onNodeWithText("less than the 31.2 GB the attachments take", substring = true).assertExists()
        compose.onNodeWithTag(SignalTags.SKIP_DISAPPEARING).performScrollTo().performClick()
        assertTrue(skip)
        compose.onNodeWithText("They stay out of the archive.").assertExists()
        compose.onRoot().captureRoboImage("$SCREENSHOTS/signal-first-look.png")
    }

    @Test
    fun `the keys screen`() {
        compose.setContent { KeysScreen(KeysState(KeysView(), null, false, "me"), words, keysCallbacks()) }
        compose.onRoot().captureRoboImage("$SCREENSHOTS/keys.png")
    }

    @Test
    fun `a recovery key that did not open the backup can be replaced on the Signal step`() {
        var pastes = 0
        var live: LiveLine by mutableStateOf(LiveLine.Failed("Signal's recovery key does not open this backup.", null))
        compose.setContent {
            SignalScreen(
                SetupView(SetupStep.SIGNAL, folderChosen = true, recoveryKeyStored = true),
                live,
                SignalCallbacks({}, { pastes++ }, {}, {}, {}),
            )
        }
        compose.onNodeWithTag(SignalTags.PASTE_RECOVERY_KEY).performClick()
        assertEquals(1, pastes)
        compose.onRoot().captureRoboImage("$SCREENSHOTS/signal-wrong-key.png")

        live = LiveLine.Waiting(LiveLine.FIRST_BACKUP)
        compose.onNodeWithTag(SignalTags.PASTE_RECOVERY_KEY).assertExists()

        live = LiveLine.FirstLook(listOf("412,318 messages in 214 chats."))
        compose.onNodeWithTag(SignalTags.PASTE_RECOVERY_KEY).assertDoesNotExist()
    }

    @Test
    fun `not in use any more asks before it signs`() {
        val other = DeviceInfo("0f".repeat(16), "Inkluse for iPhone 0.1.0", now - 30 * day, true, false, now, now, 2)
        val retired = mutableListOf<Pair<String, OtherDeviceAction>>()
        compose.setContent {
            KeysScreen(
                KeysState(KeysView(devices = ArchiveState(true, 7, 2, listOf(other))), null, false, "me"),
                words,
                KeysCallbacks({}, {}, {}, {}, { d, a -> retired += d to a }, {}, {}, {}),
            )
        }
        compose.onNodeWithTag(KeysTags.retire(other.id, OtherDeviceAction.STOP_WATCHING)).performClick()
        assertTrue("one tap signs nothing", retired.isEmpty())
        compose.onNodeWithTag(KeysTags.CONFIRM_NOT_IN_USE).performClick()
        assertEquals(listOf(other.id to OtherDeviceAction.STOP_WATCHING), retired)

        compose.onNodeWithTag(KeysTags.retire(other.id, OtherDeviceAction.REVOKE)).performClick()
        assertEquals(1, retired.size)
        compose.onNodeWithTag(KeysTags.CONFIRM_REVOKE).performClick()
        assertEquals(other.id to OtherDeviceAction.REVOKE, retired.last())
    }

    @Test
    fun `a new read key asks before anything is read or made`() {
        val acts = mutableListOf<OwnerAct>()
        compose.setContent {
            KeysScreen(
                KeysState(KeysView(), null, false, "me"),
                words,
                KeysCallbacks({}, {}, {}, { acts += it }, { _, _ -> }, {}, {}, {}),
            )
        }
        compose.onNodeWithTag(KeysTags.act(OwnerAct.NEW_READ_KEY)).performClick()
        assertTrue("one tap makes nothing", acts.isEmpty())
        compose.onNodeWithText("Cancel").performClick()
        assertTrue(acts.isEmpty())

        compose.onNodeWithTag(KeysTags.act(OwnerAct.NEW_READ_KEY)).performClick()
        compose.onNodeWithTag(KeysTags.CONFIRM_NEW_READ_KEY).performClick()
        assertEquals(listOf(OwnerAct.NEW_READ_KEY), acts)
    }

    @Test
    fun `a tap on the words of a switch moves the switch`() {
        var on by mutableStateOf(false)
        compose.setContent { SwitchRow("Send media on mobile data", on, "switch") { on = it } }
        compose.onNodeWithText("Send media on mobile data").performClick()
        assertTrue(on)
    }

    @Test
    fun `a new read key is not offered while a run is active`() {
        val acts = mutableListOf<OwnerAct>()
        compose.setContent {
            KeysScreen(
                KeysState(KeysView(), null, false, "me", newKeyWaits = true),
                words,
                KeysCallbacks({}, {}, {}, { acts += it }, { _, _ -> }, {}, {}, {}),
            )
        }
        compose.onNodeWithTag(KeysTags.act(OwnerAct.NEW_READ_KEY)).assertIsNotEnabled()
        compose.onNodeWithTag(KeysTags.NEW_KEY_WAITS).assertExists()
    }

    @Test
    fun `keys that cannot be read offer trying again and setting up again, which asks first`() {
        var tries = 0
        var setUps = 0
        compose.setContent { TroubleScreen(onTryAgain = { tries++ }, onSetUpAgain = { setUps++ }) }
        compose.onRoot().captureRoboImage("$SCREENSHOTS/trouble.png")
        compose.onNodeWithTag(SetUpAgainTags.TRY_AGAIN).performClick()
        assertEquals(1, tries)

        compose.onNodeWithTag(SetUpAgainTags.SET_UP_AGAIN).performClick()
        assertEquals("one tap erases nothing", 0, setUps)
        compose.onNodeWithTag(SetUpAgainTags.CANCEL).performClick()
        assertEquals(0, setUps)

        compose.onNodeWithTag(SetUpAgainTags.SET_UP_AGAIN).performClick()
        compose.onNodeWithTag(SetUpAgainTags.CONFIRM).performClick()
        assertEquals(1, setUps)
    }

    private fun callbacks(
        onAnswer: (String, DeviceAnswer) -> Unit = { _, _ -> },
        onInvite: (String) -> Unit = {},
    ) = ArchiveCallbacks({}, {}, {}, {}, {}, {}, onAnswer, {}, {}, onInvite)

    private fun keysCallbacks() = KeysCallbacks({}, {}, {}, {}, { _, _ -> }, {}, {}, {})
}

/** The screens as they were last approved; verified by every run of the tests, recorded anew on purpose. */
private const val SCREENSHOTS = "src/test/screenshots"
