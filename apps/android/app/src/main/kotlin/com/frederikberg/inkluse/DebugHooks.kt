package com.frederikberg.inkluse

import android.app.Application
import com.frederikberg.inkluse.kit.engine.Engine
import com.frederikberg.inkluse.kit.engine.Source
import timber.log.Timber

/**
 * Entry point into the debug source set. Release builds contain no debug code, so the installer is
 * looked up by name and a missing class is the normal outcome there: every hook then leaves things
 * as they are.
 */
internal object DebugHooks {
    private const val INSTALLER = "com.frederikberg.inkluse.debug.DebugInstaller"

    private val installer: Class<*>? =
        try {
            Class.forName(INSTALLER)
        } catch (_: ClassNotFoundException) {
            null
        }

    fun graphCreated(
        app: Application,
        graph: AppGraph,
    ) {
        call("install", arrayOf(Application::class.java, AppGraph::class.java), app, graph)
    }

    /** The engine a debug build runs on: the library's, with the end-to-end test's seams. */
    fun engine(engine: Engine): Engine =
        call("engine", arrayOf(Engine::class.java), engine) as? Engine ?: engine

    /** Signal's folder as a debug build reads it: the same source, which the end-to-end test can hold. */
    fun source(source: Source): Source =
        call("source", arrayOf(Source::class.java), source) as? Source ?: source

    private fun call(
        name: String,
        types: Array<Class<*>>,
        vararg args: Any,
    ): Any? {
        val target = installer ?: return null
        return try {
            target.getMethod(name, *types).invoke(null, *args)
        } catch (e: ReflectiveOperationException) {
            Timber.w(e, "debug hook %s failed", name)
            null
        }
    }
}
