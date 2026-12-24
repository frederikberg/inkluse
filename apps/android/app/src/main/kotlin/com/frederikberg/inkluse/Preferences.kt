package com.frederikberg.inkluse

import android.content.Context
import androidx.core.content.edit
import com.frederikberg.inkluse.kit.status.Given
import com.frederikberg.inkluse.kit.status.NoticeKind
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/** The person's settings: not secrets, kept in plain preferences. */
class Preferences(
    context: Context,
    name: String,
) {
    private val store = context.getSharedPreferences("preferences-$name", Context.MODE_PRIVATE)

    private val _mobileDataFlow = MutableStateFlow(store.getBoolean(MOBILE_DATA, false))

    /** Media goes up on mobile data too; off by default, so media waits for Wi-Fi. */
    val mobileDataFlow: StateFlow<Boolean> = _mobileDataFlow.asStateFlow()

    var mobileData: Boolean
        get() = _mobileDataFlow.value
        set(value) {
            store.edit { putBoolean(MOBILE_DATA, value) }
            _mobileDataFlow.value = value
        }

    /** The release tag the owner was last told of, so each newer version is announced once. */
    var announcedRelease: String?
        get() = store.getString(ANNOUNCED_RELEASE, null)
        set(value) = store.edit { putString(ANNOUNCED_RELEASE, value) }

    /** The notification permission was asked for once; the person is not asked again at every launch. */
    var notificationsAsked: Boolean
        get() = store.getBoolean(NOTIFICATIONS_ASKED, false)
        set(value) = store.edit { putBoolean(NOTIFICATIONS_ASKED, value) }

    /** When the system last took a notification of [kind], and of which state. */
    fun given(kind: NoticeKind): Given? {
        val text = store.getString(GIVEN + kind.name, null) ?: return null
        val state = text.substringBefore('|')
        val at = text.substringAfter('|').toLongOrNull() ?: return null
        return Given(state, at)
    }

    fun setGiven(
        kind: NoticeKind,
        given: Given,
    ) = store.edit { putString(GIVEN + kind.name, "${given.state}|${given.atMs}") }

    private companion object {
        const val MOBILE_DATA = "mobile_data"
        const val NOTIFICATIONS_ASKED = "notifications_asked"
        const val GIVEN = "given_"
        const val ANNOUNCED_RELEASE = "announced_release"
    }
}
