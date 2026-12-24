package com.frederikberg.inkluse

import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.provider.Settings
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.browser.customtabs.CustomTabsIntent
import androidx.fragment.app.FragmentActivity
import com.frederikberg.inkluse.kit.setup.SetupStep
import com.frederikberg.inkluse.platform.AppPause
import com.frederikberg.inkluse.platform.AuthResult
import com.frederikberg.inkluse.platform.DeviceAuth
import com.frederikberg.inkluse.platform.SecretClipboard
import com.frederikberg.inkluse.ui.AppRoot
import com.frederikberg.inkluse.ui.InkluseTheme
import com.frederikberg.inkluse.ui.Platform
import java.lang.ref.WeakReference

/** The one activity: a fragment activity because the system's unlock prompt needs one. */
class MainActivity : FragmentActivity() {
    private lateinit var graph: AppGraph

    private val pickFolder =
        registerForActivityResult(ActivityResultContracts.OpenDocumentTree()) { tree: Uri? ->
            tree ?: return@registerForActivityResult
            // Kept across restarts: the nightly run reads the folder without the person.
            contentResolver.takePersistableUriPermission(tree, Intent.FLAG_GRANT_READ_URI_PERMISSION)
            graph.setup.folderChosen(tree.toString())
            // Chosen again after setup (a withdrawn permission): the next import reads it now.
            if (graph.setup.record.step == SetupStep.DONE) graph.startImport()
        }

    // The system's pages for the exemption from pausing and for notifications; coming back reads both again.
    private val systemPage =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { graph.cameToFront() }

    private val platform =
        object : Platform {
            override fun openBrowser(url: String) {
                runOnUiThread {
                    try {
                        CustomTabsIntent.Builder().build().launchUrl(this@MainActivity, Uri.parse(url))
                    } catch (_: ActivityNotFoundException) {
                        graph.signIn.browserUnavailable()
                    }
                }
            }

            override fun pickFolder() = pickFolder.launch(null)

            override fun authenticate(
                title: String,
                done: (AuthResult) -> Unit,
            ) = DeviceAuth.ask(this@MainActivity, title, done)

            override fun share(text: String) {
                val send = Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, text)
                startActivity(Intent.createChooser(send, "Share diagnostic"))
            }

            override fun keepRunning() =
                try {
                    systemPage.launch(AppPause.exemption(this@MainActivity))
                } catch (_: ActivityNotFoundException) {
                    systemPage.launch(appDetails())
                }

            override fun notificationSettings() {
                val page =
                    Intent(
                        Settings.ACTION_APP_NOTIFICATION_SETTINGS,
                    ).putExtra(Settings.EXTRA_APP_PACKAGE, packageName)
                try {
                    systemPage.launch(page)
                } catch (_: ActivityNotFoundException) {
                    systemPage.launch(appDetails())
                }
            }
        }

    private fun appDetails() =
        Intent(
            Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
            Uri.fromParts("package", packageName, null),
        )

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        graph = (application as InkluseApp).graphFor(FixtureMode.requested(intent))
        if (savedInstanceState == null) graph.openedByScreen()
        val clipboard = SecretClipboard(this)
        setContent {
            InkluseTheme { AppRoot(graph, platform, clipboard) }
        }
    }

    override fun onStart() {
        super.onStart()
        graph.visibleActivity = WeakReference(this)
        graph.cameToFront()
    }

    override fun onStop() {
        if (graph.visibleActivity?.get() === this) graph.visibleActivity = null
        super.onStop()
    }
}
