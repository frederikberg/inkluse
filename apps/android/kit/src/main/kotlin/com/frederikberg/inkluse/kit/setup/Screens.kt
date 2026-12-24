package com.frederikberg.inkluse.kit.setup

/** The five screens, the same on both phones. */
enum class Screen {
    SERVER,
    ARCHIVE,
    SIGNAL,
    IMPORT,
    KEYS,
}

object Screens {
    /** The screen to show: the server screen while signed out, else the setup step's, Keys when opened after setup. */
    fun current(
        signedIn: Boolean,
        step: SetupStep,
        keysOpen: Boolean,
    ): Screen =
        when {
            !signedIn -> Screen.SERVER
            step == SetupStep.DONE -> if (keysOpen) Screen.KEYS else Screen.IMPORT
            step == SetupStep.SIGNAL -> Screen.SIGNAL
            step == SetupStep.SIGN_IN -> Screen.SERVER
            else -> Screen.ARCHIVE
        }
}
