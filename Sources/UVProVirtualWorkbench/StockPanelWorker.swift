import Darwin
import Dispatch
import Foundation

@MainActor
final class StockPanelWorker {
    enum InputResult { case sent, busy, closed }

    private let process = Process()
    private let terminationGrace: Duration
    private var input: FileHandle?
    private var output: DispatchSourceRead?
    private var diagnostics: DispatchSourceRead?
    private var lines = StockPanelLines()
    private var stderrTail = Data()
    private var ending = false
    private var exitStatus: Int32?
    private var escalation: Task<Void, Never>?
    private var exitDrain: Task<Void, Never>?
    private var onEvent: ((StockPanelEvent) -> Void)?
    private var onExit: ((String?) -> Void)?

    init(command: StockPanelCommand, onEvent: @escaping (StockPanelEvent) -> Void,
         onExit: @escaping (String?) -> Void) throws {
        terminationGrace = command.terminationGrace
        self.onEvent = onEvent
        self.onExit = onExit
        let stdin = Pipe(), stdout = Pipe(), stderr = Pipe()
        let writer = stdin.fileHandleForWriting
        let reader = stdout.fileHandleForReading
        let errorReader = stderr.fileHandleForReading
        for handle in [writer, reader, errorReader] {
            let fd = handle.fileDescriptor
            let flags = fcntl(fd, F_GETFL)
            guard flags >= 0, fcntl(fd, F_SETFL, flags | O_NONBLOCK) != -1 else {
                throw StockPanelError.pipe("configure")
            }
        }
        // A worker exit can race a key press. Don't let that SIGPIPE kill the app.
        guard fcntl(writer.fileDescriptor, F_SETNOSIGPIPE, 1) != -1 else {
            throw StockPanelError.pipe("protect")
        }
        process.executableURL = command.executable
        process.arguments = command.arguments
        process.currentDirectoryURL = command.directory
        process.environment = command.environment
        process.standardInput = stdin
        process.standardOutput = stdout
        process.standardError = stderr
        process.terminationHandler = { [weak self] child in
            let status = child.terminationStatus
            DispatchQueue.main.async { self?.didExit(status: status) }
        }
        try process.run()

        // Only the worker owns these ends now. Leaving one open prevents EOF.
        for handle in [stdin.fileHandleForReading, stdout.fileHandleForWriting, stderr.fileHandleForWriting] {
            try? handle.close()
        }
        input = writer
        output = watch(reader, isError: false)
        diagnostics = watch(errorReader, isError: true)
    }

    func send(_ key: String) -> InputResult {
        guard StockPanelState.isKey(key), !ending else { return .closed }
        return writeLine(key)
    }

    func advanceClock() -> InputResult {
        ending ? .closed : writeLine("advance")
    }

    func connectVirtualPeer() -> InputResult {
        ending ? .closed : writeLine("connect-peer")
    }

    func inspectFirmwareGatt() -> InputResult {
        ending ? .closed : writeLine("inspect-gatt")
    }

    func stop() {
        guard !ending else { return }
        ending = true
        guard exitStatus == nil else { return }
        _ = writeLine("quit")
        closeInput()
        // Keep ownership until the child exits, even if the window is gone.
        escalation = Task { @MainActor [self] in
            do {
                try await Task.sleep(for: .seconds(1))
                guard process.isRunning else { return }
                process.terminate()
                try await Task.sleep(for: terminationGrace)
                Self.killIfRunning(process)
            } catch { return }
        }
    }

    private func writeLine(_ line: String) -> InputResult {
        guard let input else { return .closed }
        let bytes = Array((line + "\n").utf8)
        let count = bytes.withUnsafeBytes { buffer in
            Darwin.write(input.fileDescriptor, buffer.baseAddress, buffer.count)
        }
        if count == bytes.count { return .sent }
        if count < 0 && (errno == EAGAIN || errno == EINTR) { return .busy }
        return .closed
    }

    private func watch(_ handle: FileHandle, isError: Bool) -> DispatchSourceRead {
        let source = DispatchSource.makeReadSource(fileDescriptor: handle.fileDescriptor, queue: .main)
        let fd = handle.fileDescriptor
        source.setEventHandler { [weak self] in
            MainActor.assumeIsolated { self?.drain(fd, isError: isError) }
        }
        source.setCancelHandler { try? handle.close() }
        source.activate()
        return source
    }

    private func drain(_ fd: Int32, isError: Bool) {
        var buffer = [UInt8](repeating: 0, count: 16 * 1024)
        for _ in 0..<8 {
            let count = buffer.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress, $0.count) }
            if count > 0 {
                let data = Data(buffer.prefix(count))
                if isError {
                    stderrTail.append(data)
                    if stderrTail.count > 4096 { stderrTail.removeFirst(stderrTail.count - 4096) }
                } else if !ending {
                    receive(data)
                }
            } else if count == 0 {
                endStream(isError: isError)
                return
            } else {
                if errno == EINTR { continue }
                if errno != EAGAIN {
                    if !ending && !isError { fail(StockPanelError.pipe("read").localizedDescription) }
                    endStream(isError: isError)
                }
                return
            }
        }
    }

    private func receive(_ data: Data) {
        do {
            for line in try lines.append(data) {
                let event = try StockPanelEvent(line: line)
                onEvent?(event)
                if case .error = event {
                    stop()
                    return
                }
                if ending { return }
            }
        } catch {
            fail(StockPanelError.protocolError.localizedDescription)
        }
    }

    private func fail(_ message: String) {
        guard !ending else { return }
        onEvent?(.error(message))
        stop()
    }

    private func endStream(isError: Bool) {
        if isError {
            diagnostics?.cancel()
            diagnostics = nil
        } else {
            output?.cancel()
            output = nil
            if !ending && !lines.isEmpty { fail(StockPanelError.protocolError.localizedDescription) }
            if exitStatus == nil && !ending {
                // An ended stdout with a still-running child is not a usable connection.
                exitDrain = Task { @MainActor [weak self] in
                    do { try await Task.sleep(for: .milliseconds(300)) } catch { return }
                    if let self, self.exitStatus == nil { self.fail("The stock panel worker closed its output.") }
                }
            }
        }
        finishIfDrained()
    }

    private func didExit(status: Int32) {
        exitStatus = status
        closeInput()
        escalation?.cancel()
        escalation = nil
        exitDrain?.cancel()
        finishIfDrained()
        if onExit != nil {
            exitDrain = Task { @MainActor [self] in
                do { try await Task.sleep(for: .milliseconds(500)) } catch { return }
                // A descendant inheriting a pipe must not hold this window open.
                output?.cancel()
                diagnostics?.cancel()
                output = nil
                diagnostics = nil
                finishIfDrained()
            }
        }
    }

    private func closeInput() {
        try? input?.close()
        input = nil
    }

    private func finishIfDrained() {
        guard let status = exitStatus, output == nil, diagnostics == nil, let completion = onExit else { return }
        let detail = String(decoding: stderrTail, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        let message = ending ? nil : (detail.isEmpty ?
            "The stock panel worker exited (\(status))." : "The stock panel worker exited (\(status)).\n\(detail)")
        onEvent = nil
        onExit = nil
        exitDrain?.cancel()
        exitDrain = nil
        completion(message)
    }

    private nonisolated static func killIfRunning(_ process: Process) {
        let pid = process.processIdentifier
        if pid > 0 && process.isRunning { _ = Darwin.kill(pid, SIGKILL) }
    }

    deinit {
        // Emergency fallback when an owner is dropped without closing its window.
        Self.killIfRunning(process)
        output?.cancel()
        diagnostics?.cancel()
        try? input?.close()
    }
}
