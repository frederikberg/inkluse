package com.frederikberg.inkluse.kit.status

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/** When a state's notification is due; see spec/phone-states.md. */
enum class NotifyRule {
    NEEDS_YOU,
    ALARM,
    APP,
    NONE,
}

/** One state of spec/phone-states.json as this app renders it: its sentence for Android. */
data class PhoneState(
    val key: String,
    val from: String,
    val sentence: String?,
    val buttons: List<StatusAction>,
    val onOpen: Boolean,
    val notify: NotifyRule,
    val title: String?,
    val body: String?,
)

/**
 * The table both phone apps render, `spec/phone-states.json`, packaged into the kit as it stands:
 * every sentence, button label and notification comes from it and from nowhere else.
 */
class PhoneStates(
    val states: Map<String, PhoneState>,
    private val labels: Map<StatusAction, String>,
    /** Said under every *Share diagnostic*: where a shared diagnostic goes. */
    val diagnosticDestination: String,
    /** The first look's lines about the archive's room at the vault, by key (`room`, `room_short`). */
    val firstLook: Map<String, String>,
) {
    operator fun get(key: String): PhoneState = states[key] ?: error("spec/phone-states.json has no state $key")

    fun label(action: StatusAction): String = labels[action] ?: error("spec/phone-states.json has no label for $action")

    companion object {
        const val FORMAT = "inkluse-phone-states-1"

        /** The table packaged with the kit. */
        val table: PhoneStates by lazy {
            val text =
                PhoneStates::class.java
                    .getResourceAsStream(
                        "/phone-states.json",
                    )?.use { it.readBytes().decodeToString() }
                    ?: error("phone-states.json is not packaged with the kit")
            parse(text)
        }

        fun parse(text: String): PhoneStates {
            val root = Json.parseToJsonElement(text).jsonObject
            check(root["format"]?.jsonPrimitive?.content == FORMAT) { "phone-states.json is not $FORMAT" }
            val labels =
                root.getValue("buttons").jsonObject.entries.associate { (key, label) ->
                    action(key) to label.jsonPrimitive.content
                }
            val states =
                root.getValue("states").jsonObject.mapValues { (key, value) ->
                    val state = value.jsonObject
                    val notification = state["notification"]?.takeUnless { it is JsonNull }?.jsonObject
                    PhoneState(
                        key = key,
                        from = state.getValue("from").jsonPrimitive.content,
                        sentence =
                            when (val sentence = state.getValue("sentence")) {
                                is JsonNull -> null
                                is JsonPrimitive -> sentence.content
                                is JsonObject -> sentence.getValue("android").jsonPrimitive.content
                                else -> error("state $key: a sentence is text, null or one per platform")
                            },
                        buttons = state.getValue("buttons").jsonArray.map { action(it.jsonPrimitive.content) },
                        onOpen = state.getValue("on_open").jsonPrimitive.boolean,
                        notify =
                            NotifyRule.valueOf(
                                state
                                    .getValue("notify")
                                    .jsonPrimitive.content
                                    .uppercase(),
                            ),
                        title = notification?.getValue("title")?.jsonPrimitive?.content,
                        body = notification?.getValue("body")?.jsonPrimitive?.content,
                    )
                }
            return PhoneStates(
                states,
                labels,
                root
                    .getValue("diagnostic")
                    .jsonObject
                    .getValue("destination")
                    .jsonPrimitive.content,
                root.getValue("first_look").jsonObject.mapValues { it.value.jsonPrimitive.content },
            )
        }

        /** The button of a table key: `archive_now` is [StatusAction.ARCHIVE_NOW]. */
        fun action(key: String): StatusAction = StatusAction.valueOf(key.uppercase())
    }
}
