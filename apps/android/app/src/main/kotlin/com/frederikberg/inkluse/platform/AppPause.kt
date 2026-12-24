package com.frederikberg.inkluse.platform

import android.content.Context
import android.content.Intent
import androidx.core.content.IntentCompat
import androidx.core.content.PackageManagerCompat
import androidx.core.content.UnusedAppRestrictionsConstants
import java.util.concurrent.TimeUnit

/**
 * Android's hibernation of apps that are not opened for a few months: it stops their jobs and their
 * notifications and takes their permissions, and a background job does not count as use. Exempt,
 * the nightly import goes on without the app ever being opened.
 */
object AppPause {
    /**
     * Whether Android may pause this app: it has the feature and this app is not exempt. Blocks;
     * call off the main thread. A status the system cannot tell is taken as no pause, so it is not
     * said without cause.
     */
    fun mayBePaused(context: Context): Boolean {
        val status =
            try {
                PackageManagerCompat.getUnusedAppRestrictionsStatus(context).get(TIMEOUT_S, TimeUnit.SECONDS)
            } catch (_: Exception) {
                return false
            }
        return when (status) {
            UnusedAppRestrictionsConstants.API_30_BACKPORT,
            UnusedAppRestrictionsConstants.API_30,
            UnusedAppRestrictionsConstants.API_31,
            -> true
            else -> false
        }
    }

    /** The system's page where the person exempts this app; start it for a result. */
    fun exemption(
        context: Context,
    ): Intent = IntentCompat.createManageUnusedAppRestrictionsIntent(context, context.packageName)

    private const val TIMEOUT_S = 5L
}
