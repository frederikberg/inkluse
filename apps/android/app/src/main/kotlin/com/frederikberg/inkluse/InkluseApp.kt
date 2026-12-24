package com.frederikberg.inkluse

import android.app.Application
import com.frederikberg.inkluse.work.Scheduling

class InkluseApp : Application() {
    private var current: AppGraph? = null

    override fun onCreate() {
        super.onCreate()
        Scheduling.createChannels(this)
    }

    /**
     * The graph for the requested mode, kept until a request for the other mode replaces it. The launch
     * flag is only known once an activity has an intent, so the graph is built on demand.
     */
    @Synchronized
    fun graphFor(fixtureMode: Boolean): AppGraph {
        current?.takeIf { it.fixtureMode == fixtureMode }?.let { return it }
        return AppGraph(this, fixtureMode).also {
            current = it
            DebugHooks.graphCreated(this, it)
        }
    }

    /** The graph in use, or a live one when none exists yet (a job or a callback started the process). */
    @Synchronized
    fun currentGraph(): AppGraph = current ?: graphFor(fixtureMode = false)
}
