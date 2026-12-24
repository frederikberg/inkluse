package com.frederikberg.inkluse

import android.Manifest
import android.content.Intent
import android.os.Build
import android.view.WindowManager
import androidx.compose.ui.test.ComposeTimeoutException
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createEmptyComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.frederikberg.inkluse.debug.DebugInstaller
import com.frederikberg.inkluse.debug.FixtureDocumentsProvider
import com.frederikberg.inkluse.kit.engine.FakeEngine
import com.frederikberg.inkluse.kit.engine.FakeScript
import com.frederikberg.inkluse.kit.engine.RunMode
import com.frederikberg.inkluse.kit.engine.RunResult
import com.frederikberg.inkluse.kit.run.RunState
import com.frederikberg.inkluse.kit.setup.Screen
import com.frederikberg.inkluse.kit.setup.SetupStep
import com.frederikberg.inkluse.ui.ImportTags
import com.frederikberg.inkluse.ui.SignalTags
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

/**
 * Setup to a finished import in fixture mode, through the same calls the buttons make and the
 * invented Signal folder's documents provider. The screen stays on while the import screen shows the
 * running import, and only then.
 */
@RunWith(AndroidJUnit4::class)
class FixtureWalkTest {
    @get:Rule
    val compose = createEmptyComposeRule()

    private val app = ApplicationProvider.getApplicationContext<InkluseApp>()

    @Test
    fun setupToAFinishedImportKeepsTheScreenOnOnlyWhileTheImportRuns() {
        File(app.noBackupFilesDir, "fixture").deleteRecursively()
        // A person allows notifications when the Signal step asks; granted here, no system dialog covers the walk.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            InstrumentationRegistry.getInstrumentation().uiAutomation.grantRuntimePermission(
                app.packageName,
                Manifest.permission.POST_NOTIFICATIONS,
            )
        }
        // A person exempts the app from Android's pause of unused apps when setup asks; done here, so
        // Start import does not open the system's page over the walk.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            InstrumentationRegistry
                .getInstrumentation()
                .uiAutomation
                .executeShellCommand("appops set ${app.packageName} AUTO_REVOKE_PERMISSIONS_IF_UNUSED ignore")
                .close()
        }
        FixtureDocumentsProvider.write(app, FixtureDocumentsProvider.Shape.WRITING)
        val intent =
            Intent(
                app,
                MainActivity::class.java,
            ).putExtra(FixtureMode.EXTRA, true).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        val scenario = ActivityScenario.launch<MainActivity>(intent)
        val graph = app.currentGraph()
        assertTrue(graph.fixtureMode)
        (graph.engine as FakeEngine).reset(FakeScript(importSteps = 20, stepMs = 1_000))

        fun keepScreenOn(): Boolean {
            var on = false
            scenario.onActivity {
                on =
                    it.window.attributes.flags and WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON != 0
            }
            return on
        }

        runBlocking { graph.signIn.begin("inkluse.example.org") }
        // The screen follows the setup state once it has recomposed: wait for what is drawn, not for the state.
        awaitWalk("the archive screen with this sign-in's archives", 10_000, graph) {
            graph.setup.view.value.archives != null && graph.visibleScreen.value == Screen.ARCHIVE
        }

        runBlocking {
            graph.setup.createArchive()
            graph.setup.pasteBack(graph.setup.view.value.newArchiveKey!!, ownCopy = false)
            graph.setup.enrol()
        }
        assertEquals(SetupStep.SIGNAL, graph.setup.view.value.step)

        graph.setup.folderChosen(FixtureDocumentsProvider.treeUri(app).toString())
        runBlocking { graph.setup.recoveryKey(DebugInstaller.RECOVERY_KEY) }
        awaitWalk("the live line under Signal's steps", 10_000, graph) { tagged(SignalTags.LIVE) }
        compose.onNodeWithTag(SignalTags.START_IMPORT).assertDoesNotExist()

        // Signal finishes its backup; the screen's next check finds the first look.
        FixtureDocumentsProvider.write(app, FixtureDocumentsProvider.Shape.COMPLETE)
        awaitWalk("Start import after the first look", 40_000, graph) { tagged(SignalTags.START_IMPORT) }
        assertFalse(keepScreenOn())

        // The one button that matters is on screen without scrolling, as a person sees it.
        compose.onNodeWithTag(SignalTags.START_IMPORT).assertIsDisplayed().performClick()
        awaitWalk("a running import on the import screen", 30_000, graph) {
            (graph.runs.state.value as? RunState.Running)?.mode is RunMode.Import &&
                graph.visibleScreen.value == Screen.IMPORT
        }
        compose.waitForIdle()
        assertTrue("the screen stays on during the import", keepScreenOn())

        awaitWalk("the finished import", 60_000, graph) { graph.runs.state.value is RunState.Finished }
        compose.waitForIdle()
        assertEquals(RunResult.OK, (graph.runs.state.value as RunState.Finished).outcome.result)
        assertFalse("the screen may turn off once the import is done", keepScreenOn())
        compose.onNodeWithTag(ImportTags.LAST_RUN).assertExists()
        scenario.close()
    }

    /** Whether at least one node carries [tag]; several may (the first look is one line per node). */
    private fun tagged(tag: String): Boolean = compose.onAllNodesWithTag(tag).fetchSemanticsNodes().isNotEmpty()

    /** Waits for [condition]; on timeout the failure says where the walk stood, so one run decides. */
    private fun awaitWalk(
        what: String,
        timeoutMs: Long,
        graph: AppGraph,
        condition: () -> Boolean,
    ) {
        try {
            compose.waitUntil(timeoutMs, condition)
        } catch (e: ComposeTimeoutException) {
            val view = graph.setup.view.value
            val run = graph.runs.state.value
            val outcome = (run as? RunState.Finished)?.outcome
            throw AssertionError(
                "waited ${timeoutMs}ms for $what; screen=${graph.visibleScreen.value} step=${view.step} " +
                    "busy=${view.busy} error=${view.error} folderChosen=${view.folderChosen} " +
                    "recoveryKeyStored=${view.recoveryKeyStored} run=${run.javaClass.simpleName} " +
                    "result=${outcome?.result} reason=${outcome?.reason} " +
                    "report=${outcome?.report?.javaClass?.simpleName} " +
                    "live=${compose.onAllNodesWithTag(SignalTags.LIVE).fetchSemanticsNodes().size}",
                e,
            )
        }
    }
}
