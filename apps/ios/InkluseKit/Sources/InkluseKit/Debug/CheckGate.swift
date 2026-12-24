#if DEBUG

    import Foundation

    /// Holds the fake engine's checks back until they are released one by one, and holds each import
    /// part-way until it is released or cancelled, so a fixture walk sees every state the Signal
    /// screen's live line passes through and finds a run active for as long as it needs one,
    /// instead of racing a clock. Unarmed, it lets everything straight through.
    public final class CheckGate: @unchecked Sendable {
        private let condition = NSCondition()
        private var armed = false
        private var permits = 0
        private var importPermits = 0
        private var waitingChecks = 0

        public init() {}

        public var isArmed: Bool { condition.withLock { armed } }

        /// A check is waiting to be let through: whoever runs checks asked for one.
        public var checkIsWaiting: Bool { condition.withLock { waitingChecks > 0 } }

        public func arm() { condition.withLock { armed = true } }

        /// Called by a check before it reads anything: returns at once when unarmed, otherwise
        /// waits for a permit and spends it.
        public func admit() {
            condition.lock()
            defer { condition.unlock() }
            guard armed else { return }
            waitingChecks += 1
            while permits == 0 { condition.wait() }
            waitingChecks -= 1
            permits -= 1
        }

        /// Called by an import part-way through: waits until the walk releases it or the run is
        /// cancelled (`wake` after the cancel flag is set).
        public func holdImport(cancelled: () -> Bool) {
            condition.lock()
            defer { condition.unlock() }
            guard armed else { return }
            while importPermits == 0 && !cancelled() { condition.wait() }
            if importPermits > 0 { importPermits -= 1 }
        }

        /// Lets one held (or the next) import go on to its end.
        public func releaseImport() {
            condition.withLock {
                importPermits += 1
                condition.broadcast()
            }
        }

        /// Makes a held import look at its cancel flag again.
        public func wake() { condition.withLock { condition.broadcast() } }

        /// Lets one waiting (or the next) check through.
        public func release() {
            condition.withLock {
                permits += 1
                condition.signal()
            }
        }
    }

#endif
