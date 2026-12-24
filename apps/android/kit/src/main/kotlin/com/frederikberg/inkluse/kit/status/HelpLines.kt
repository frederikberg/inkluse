package com.frederikberg.inkluse.kit.status

/** The lines of the *Things to know* list, one fact each. */
object HelpLines {
    val lines: List<String> =
        listOf(
            "Android pauses an app that is not opened for a few months, and Inkluse would stop archiving: " +
                "in Settings → Apps → Inkluse, turn off Pause app activity if unused.",
            "Signal's backup is a second copy of all media on the phone, in the folder you chose for it. " +
                "Inkluse only reads it.",
            "Share diagnostic: ${PhoneStates.table.diagnosticDestination}",
            "Changed Signal's recovery key? Paste the new one under Keys.",
            "A new phone: install Inkluse, sign in, paste the archive key, say whether the old phone is still " +
                "in use, choose Signal's backup folder again, paste Signal's recovery key.",
            "Redacting and purging are commands you run yourself in a terminal; the archive key never goes to " +
                "anyone else.",
            "The archive key lives in the password manager you saved it in; move it before that account ends.",
        )
}
