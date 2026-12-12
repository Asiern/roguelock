import Foundation

/// One-shot bridge from a delegate callback to `async` code, with a timeout.
/// At most one waiter at a time; resume/fail without a waiter are ignored.
@MainActor
final class Waiter<Value> {
    private var continuation: CheckedContinuation<Value, Error>?
    private var generation = 0

    var isWaiting: Bool { continuation != nil }

    func wait(timeout: Duration, onTimeout: Error) async throws -> Value {
        fail(CancellationError()) // never leak a previous waiter
        generation += 1
        let mine = generation
        return try await withCheckedThrowingContinuation { c in
            continuation = c
            Task { @MainActor [weak self] in
                try? await Task.sleep(for: timeout)
                guard let self, self.generation == mine else { return }
                self.fail(onTimeout)
            }
        }
    }

    func resume(_ value: Value) {
        guard let c = continuation else { return }
        continuation = nil
        generation += 1
        c.resume(returning: value)
    }

    func fail(_ error: Error) {
        guard let c = continuation else { return }
        continuation = nil
        generation += 1
        c.resume(throwing: error)
    }
}
