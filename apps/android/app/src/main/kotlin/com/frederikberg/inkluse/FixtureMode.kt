package com.frederikberg.inkluse

import android.content.Intent
import com.frederikberg.inkluse.kit.engine.FakeScript

/**
 * Launch flag that starts the app on the fake engine with an invented sign-in:
 * `adb shell am start -n com.frederikberg.inkluse/.MainActivity --ez fixture_mode true`. Honoured in
 * debug builds only, so no other app can swap a release build's engine for a fake one.
 */
object FixtureMode {
    const val EXTRA = "fixture_mode"

    fun requested(
        intent: Intent?,
        debuggable: Boolean = BuildConfig.DEBUG,
    ): Boolean = debuggable && intent?.getBooleanExtra(EXTRA, false) == true

    /** What the fake plays at start: no archive yet, and the folder read through its document tree. */
    fun script() = FakeScript()
}
