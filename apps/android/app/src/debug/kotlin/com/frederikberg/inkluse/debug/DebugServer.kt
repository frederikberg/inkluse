package com.frederikberg.inkluse.debug

import android.util.Log
import fi.iki.elonen.NanoHTTPD
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

/**
 * Loopback HTTP server for driving a debug build from `adb forward`:
 * - `GET /health` answers while the process is alive
 * - `GET /state` is what the app shows and holds, secrets left out
 * - `GET /logs?level=WARN` is the in-memory log, filtered to that level and above
 * - `POST /action/<name>` does what the button of that name does, through the same calls
 * - `POST /fixture/<name>` changes what the fake engine plays or the invented Signal folder's shape
 *
 * Handlers run on the server's own worker thread; [actions] hops to the main thread where it must.
 */
class DebugServer(
    private val appState: () -> JsonObject,
    private val actions: (route: String, params: Map<String, String>) -> JsonObject,
    private val logs: RingBufferLogTree,
    port: Int,
) : NanoHTTPD("127.0.0.1", port) {
    override fun serve(session: IHTTPSession): Response {
        val params = session.parameters.mapValues { it.value.firstOrNull().orEmpty() }
        return try {
            when (session.method) {
                Method.GET ->
                    when (session.uri) {
                        "/health" -> json(Response.Status.OK, buildJsonObject { put("status", "ok") })
                        "/state" -> json(Response.Status.OK, appState())
                        "/logs" -> logs(params["level"])
                        else -> json(Response.Status.NOT_FOUND, error("no route ${session.uri}"))
                    }
                Method.POST -> json(Response.Status.OK, actions(session.uri, params))
                else -> json(Response.Status.METHOD_NOT_ALLOWED, error("GET or POST"))
            }
        } catch (e: IllegalArgumentException) {
            json(Response.Status.BAD_REQUEST, error(e.message ?: "bad request"))
        }
    }

    private fun logs(level: String?): Response {
        val priority = if (level == null) Log.VERBOSE else PRIORITIES[level.uppercase()]
        if (priority == null) return json(Response.Status.BAD_REQUEST, error("unknown level $level"))
        val entries =
            logs.entries(priority).map {
                buildJsonObject {
                    put("level", PRIORITIES.entries.first { (_, p) -> p == it.priority }.key)
                    put("tag", it.tag)
                    put("message", it.message)
                }
            }
        return json(Response.Status.OK, JsonArray(entries))
    }

    private fun error(message: String) = buildJsonObject { put("error", message) }

    private fun json(
        status: Response.IStatus,
        body: JsonElement,
    ): Response = newFixedLengthResponse(status, "application/json", body.toString())

    private companion object {
        val PRIORITIES =
            linkedMapOf(
                "VERBOSE" to Log.VERBOSE,
                "DEBUG" to Log.DEBUG,
                "INFO" to Log.INFO,
                "WARN" to Log.WARN,
                "ERROR" to Log.ERROR,
            )
    }
}
