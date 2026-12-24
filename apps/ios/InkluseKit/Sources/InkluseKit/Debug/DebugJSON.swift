#if DEBUG

    import Foundation

    /// A JSON value for debug bridge answers built by hand.
    public enum DebugJSON: Encodable, Sendable, Equatable {
        case string(String)
        case number(Double)
        case bool(Bool)
        case null
        case array([DebugJSON])
        case object([String: DebugJSON])

        public func encode(to encoder: any Encoder) throws {
            var container = encoder.singleValueContainer()
            switch self {
            case .string(let value): try container.encode(value)
            case .number(let value): try container.encode(value)
            case .bool(let value): try container.encode(value)
            case .null: try container.encodeNil()
            case .array(let value): try container.encode(value)
            case .object(let value): try container.encode(value)
            }
        }

        public static func date(_ date: Date?) -> DebugJSON {
            date.map { .string(ISO8601DateFormatter().string(from: $0)) } ?? .null
        }

        public static func text(_ value: String?) -> DebugJSON { value.map { .string($0) } ?? .null }
    }

    extension DebugJSON: ExpressibleByStringLiteral, ExpressibleByBooleanLiteral, ExpressibleByIntegerLiteral,
        ExpressibleByDictionaryLiteral, ExpressibleByArrayLiteral
    {
        public init(stringLiteral value: String) { self = .string(value) }
        public init(booleanLiteral value: Bool) { self = .bool(value) }
        public init(integerLiteral value: Int) { self = .number(Double(value)) }
        public init(dictionaryLiteral elements: (String, DebugJSON)...) {
            self = .object(Dictionary(elements, uniquingKeysWith: { $1 }))
        }
        public init(arrayLiteral elements: DebugJSON...) { self = .array(elements) }
    }

    extension DebugRouter.Response {
        public static func json(_ value: DebugJSON, status: Int = 200) -> Self { .encoding(value, status: status) }
    }

    extension LocalStatus {
        /// The status as the bridge reports it.
        public var debugJSON: DebugJSON {
            [
                "phoneClock": .date(phoneClock), "sourceClock": .date(sourceClock),
                "lastResult": .text(lastResult?.rawValue), "reason": .text(reason?.rawValue),
                "waitingMessages": .number(Double(waiting.messages)),
                "waitingMediaBytes": .number(Double(waiting.mediaBytes)),
                "framesLeftOut": .number(Double(framesLeftOut)),
                "diagnostic": .bool(diagnostic != nil),
                "phoneClockLevel": .text(phoneClockLevel?.rawValue),
                "sourceClockLevel": .text(sourceClockLevel?.rawValue),
                "breaker": breaker.map { ["known": .number(Double($0.known)), "changed": .number(Double($0.changed))] }
                    ?? .null,
                "notify": [
                    "sourceStaleAt": .date(notify.sourceStaleAt), "sourceStale": .string(notify.sourceStale.rawValue),
                    "notRunningAt": .date(notify.notRunningAt),
                    "needsYou": .text(notify.needsYou?.rawValue), "needsYouAt": .date(notify.needsYouAt),
                    "repeatEverySeconds": .number(notify.repeatEvery),
                    "setupReminderAfterSeconds": .number(notify.setupReminderAfter),
                ],
                "archiveFull": archiveFull.map { full in
                    [
                        "code": .string(full.code),
                        "room": full.room.map {
                            ["usedBytes": .number(Double($0.usedBytes)), "quotaBytes": .number(Double($0.quotaBytes))]
                        } ?? .null,
                    ]
                } ?? .null,
            ]
        }
    }

#endif
