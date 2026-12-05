import AppKit
import Darwin
import Foundation
import Network
import SwiftUI
import SystemConfiguration

final class AppDelegate: NSObject, NSApplicationDelegate {
    var onQuitCleanup: (() -> Void)?

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        true
    }

    func applicationWillTerminate(_ notification: Notification) {
        onQuitCleanup?()
    }
}

// MARK: - Strict Pre-GUI CLI Parsing & Entrypoint

enum CLIMode {
    case gui
    case selfTest
    case testFastWatchdog
    case testGateCutoff
    case testLifecycle
    case liveCheck
    case internalSandboxClient(host: String, port: Int, mode: String)
}

struct CLIParseError: Error {
    let message: String
}

@main
struct ClaudeGuardMain {
    static func main() {
        signal(SIGPIPE, SIG_IGN)
        let parsed = parseCLIArguments(Array(CommandLine.arguments.dropFirst()))
        switch parsed {
        case .failure(let err):
            fputs("[CLI ERROR] \(err.message)\n", stderr)
            exit(2)
        case .success(let mode):
            switch mode {
            case .selfTest:
                let code = runSelfTests()
                exit(code)
            case .testFastWatchdog:
                let code = runFastWatchdogTest()
                exit(code)
            case .testGateCutoff:
                let code = runGateCutoffTest()
                exit(code)
            case .testLifecycle:
                let code = runLifecycleTest()
                exit(code)
            case .liveCheck:
                let code = runLiveReadOnlyAudit()
                exit(code)
            case .internalSandboxClient(let host, let port, let submode):
                let code = runInternalSandboxClient(host: host, port: port, mode: submode)
                exit(code)
            case .gui:
                launchGUI()
            }
        }
    }

    static func parseCLIArguments(_ rawArgs: [String]) -> Result<CLIMode, CLIParseError> {
        func fail(_ msg: String) -> Result<CLIMode, CLIParseError> { .failure(CLIParseError(message: msg)) }
        // Ignore Finder's sole -psn_* LaunchServices flag
        let args = rawArgs.filter { !($0.hasPrefix("-psn_") && rawArgs.count == 1) }
        if args.isEmpty {
            return .success(.gui)
        }

        if args[0] == "--internal-sandbox-client" {
            guard args.count >= 3 else {
                return fail("--internal-sandbox-client requires <host> <port> [--mode <hold|exit-immediate|sleep-only>]")
            }
            let host = args[1]
            guard host == "127.0.0.1", let port = Int(args[2]),
                  (1024...65535).contains(port), port != Int(LocalGateProxy.defaultPort) else {
                return fail("--internal-sandbox-client forbids non-loopback host or port 17897")
            }
            var mode = "hold"
            var idx = 3
            while idx < args.count {
                if args[idx] == "--mode", idx + 1 < args.count {
                    mode = args[idx + 1]
                    guard ["hold", "exit-immediate", "sleep-only"].contains(mode) else {
                        return fail("invalid --mode value: \(mode)")
                    }
                    idx += 2
                } else {
                    return fail("unknown argument for --internal-sandbox-client: \(args[idx])")
                }
            }
            return .success(.internalSandboxClient(host: host, port: port, mode: mode))
        }

        // All public CLI test/audit flags are strictly mutually exclusive and take zero extra args
        guard args.count == 1 else {
            return fail("unexpected or conflicting arguments: \(args.joined(separator: " "))")
        }

        switch args[0] {
        case "--self-test":
            return .success(.selfTest)
        case "--test-fast-watchdog":
            return .success(.testFastWatchdog)
        case "--test-gate-cutoff":
            return .success(.testGateCutoff)
        case "--test-lifecycle":
            return .success(.testLifecycle)
        case "--live-check":
            return .success(.liveCheck)
        default:
            return fail("unknown or forbidden argument: \(args[0])")
        }
    }

    private static func launchGUI() {
        let app = NSApplication.shared
        app.setActivationPolicy(.regular)

        let delegate = AppDelegate()
        app.delegate = delegate

        MainActor.assumeIsolated {
            let vm = GuardViewModel()
            delegate.onQuitCleanup = {
                MainActor.assumeIsolated {
                    vm.cleanupBeforeQuit()
                }
            }

            let window = NSWindow(
                contentRect: NSRect(x: 0, y: 0, width: 912, height: 638),
                styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView],
                backing: .buffered,
                defer: false
            )
            window.minSize = NSSize(width: 840, height: 604)
            window.title = "Claude 安全启动"
            window.titleVisibility = .hidden
            window.titlebarAppearsTransparent = true
            window.isMovableByWindowBackground = true
            window.backgroundColor = .clear
            window.appearance = NSAppearance(named: vm.config.themeMode == .dark ? .darkAqua : .aqua)
            window.contentView = NSHostingView(rootView: ContentView(vm: vm))
            window.center()
            window.makeKeyAndOrderFront(nil)
            app.activate(ignoringOtherApps: true)
        }

        app.run()
    }

    // MARK: - Narrow Loopback Sandbox Test Client (Zero Interpreters, Zero External Traffic)

    private static func runInternalSandboxClient(host: String, port: Int, mode: String) -> Int32 {
        guard host == "127.0.0.1", port != Int(LocalGateProxy.defaultPort), let p = UInt16(exactly: port) else {
            return 2
        }
        if mode == "exit-immediate" {
            return 0
        }
        if mode == "sleep-only" {
            fputs("SLEEP_READY\n", stdout)
            fflush(stdout)
            while true {
                usleep(100_000)
            }
        }

        // Connect to 127.0.0.1:<port> via POSIX TCP
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return 3 }
        defer { _ = close(fd) }
        var one: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = p.bigEndian
        _ = host.withCString { inet_pton(AF_INET, $0, &addr.sin_addr) }

        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard rc == 0 else {
            fputs("CONNECT_FAILED:\(errno)\n", stdout)
            fflush(stdout)
            return 4
        }

        fputs("CONNECTED\n", stdout)
        fflush(stdout)

        // Monitor socket readability (for immediate EOF/RST detection) + stdin commands via poll()
        let stdinFD = STDIN_FILENO
        var inBuf = Data()
        var sockBuf = Data()
        var tmp = [UInt8](repeating: 0, count: 4096)

        while true {
            var pfds = [
                pollfd(fd: fd, events: Int16(POLLIN), revents: 0),
                pollfd(fd: stdinFD, events: Int16(POLLIN), revents: 0)
            ]
            let pr = poll(&pfds, 2, 100)
            if pr < 0 {
                if errno == EINTR { continue }
                break
            }
            if pr == 0 { continue }

            if (pfds[0].revents & Int16(POLLIN | POLLHUP | POLLERR)) != 0 {
                let n = recv(fd, &tmp, tmp.count, 0)
                if n <= 0 {
                    fputs("EOF_OR_RESET\n", stdout)
                    fflush(stdout)
                    return 0
                }
                sockBuf.append(tmp, count: n)
                while let nl = sockBuf.firstIndex(of: 0x0A) {
                    let lineData = sockBuf[..<nl]
                    sockBuf.removeSubrange(...nl)
                    let line = String(data: lineData, encoding: .utf8) ?? ""
                    fputs("RX:\(line)\n", stdout)
                    fflush(stdout)
                }
            }

            if (pfds[1].revents & Int16(POLLIN | POLLHUP)) != 0 {
                let n = read(stdinFD, &tmp, tmp.count)
                if n <= 0 {
                    // stdin closed; keep monitoring socket until killed or EOF
                    pfds[1].fd = -1
                    usleep(50_000)
                    continue
                }
                inBuf.append(tmp, count: n)
                while let nl = inBuf.firstIndex(of: 0x0A) {
                    let lineData = Data(inBuf[...nl])
                    inBuf.removeSubrange(...nl)
                    let sent = lineData.withUnsafeBytes { buf -> Int in
                        guard let base = buf.baseAddress else { return 0 }
                        return send(fd, base, buf.count, 0)
                    }
                    if sent <= 0 {
                        fputs("SEND_FAILED\n", stdout)
                        fflush(stdout)
                        return 0
                    }
                }
            }
        }
        return 0
    }

    // MARK: - Local Loopback Mock Servers (Strictly 127.0.0.1:0, != 17897)

    final class LoopbackMockUpstreamServer {
        private var listenFD: Int32 = -1
        private let lock = NSLock()
        private var running = false
        private var clientFDs: Set<Int32> = []
        private var _receivedMessages: [String] = []
        private(set) var port: UInt16 = 0
        private let acceptQueue = DispatchQueue(label: "test.mock.upstream.accept", attributes: .concurrent)

        var receivedMessages: [String] {
            lock.lock()
            defer { lock.unlock() }
            return _receivedMessages
        }

        func clearMessages() {
            lock.lock()
            _receivedMessages.removeAll()
            lock.unlock()
        }

        func start() throws -> UInt16 {
            for _ in 0..<5 {
                let fd = socket(AF_INET, SOCK_STREAM, 0)
                guard fd >= 0 else {
                    throw NSError(domain: "MockUpstream", code: Int(errno))
                }
                var addr = sockaddr_in()
                addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
                addr.sin_family = sa_family_t(AF_INET)
                addr.sin_port = 0
                _ = "127.0.0.1".withCString { inet_pton(AF_INET, $0, &addr.sin_addr) }

                let bindRC = withUnsafePointer(to: &addr) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                    }
                }
                guard bindRC == 0, listen(fd, 32) == 0 else {
                    _ = close(fd)
                    continue
                }
                var boundAddr = sockaddr_in()
                var len = socklen_t(MemoryLayout<sockaddr_in>.size)
                _ = withUnsafeMutablePointer(to: &boundAddr) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        getsockname(fd, $0, &len)
                    }
                }
                let p = UInt16(bigEndian: boundAddr.sin_port)
                if p == LocalGateProxy.defaultPort || p == 0 {
                    _ = close(fd)
                    continue
                }
                self.listenFD = fd
                self.port = p
                self.running = true
                _ = GuardRuntime.shared.publishConnectTarget(host: "127.0.0.1", port: Int(p), proto: .tcp)
                acceptQueue.async { [weak self] in self?.acceptLoop() }
                return p
            }
            throw NSError(domain: "MockUpstream", code: 1, userInfo: [NSLocalizedDescriptionKey: "Failed to bind loopback mock upstream"])
        }

        private func acceptLoop() {
            while true {
                lock.lock()
                let isRunning = running
                let lfd = listenFD
                lock.unlock()
                if !isRunning || lfd < 0 { break }

                var pfd = pollfd(fd: lfd, events: Int16(POLLIN), revents: 0)
                let pr = poll(&pfd, 1, 100)
                if pr <= 0 { continue }

                var caddr = sockaddr_in()
                var clen = socklen_t(MemoryLayout<sockaddr_in>.size)
                let cfd = withUnsafeMutablePointer(to: &caddr) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        accept(lfd, $0, &clen)
                    }
                }
                if cfd < 0 { continue }
                var one: Int32 = 1
                _ = setsockopt(cfd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))

                lock.lock()
                clientFDs.insert(cfd)
                lock.unlock()

                acceptQueue.async { [weak self] in
                    self?.handleClient(cfd)
                }
            }
        }

        private func handleClient(_ cfd: Int32) {
            defer {
                lock.lock()
                clientFDs.remove(cfd)
                lock.unlock()
                _ = close(cfd)
            }
            var buf = [UInt8](repeating: 0, count: 4096)
            var pending = Data()
            while true {
                var pfd = pollfd(fd: cfd, events: Int16(POLLIN), revents: 0)
                let pr = poll(&pfd, 1, 100)
                lock.lock()
                let isRunning = running
                lock.unlock()
                if !isRunning { break }
                if pr == 0 { continue }
                if pr < 0 { break }

                let n = recv(cfd, &buf, buf.count, 0)
                if n <= 0 { break }
                pending.append(buf, count: n)
                while let nl = pending.firstIndex(of: 0x0A) {
                    let lineData = pending[..<nl]
                    pending.removeSubrange(...nl)
                    let msg = String(data: lineData, encoding: .utf8) ?? ""
                    lock.lock()
                    _receivedMessages.append(msg)
                    lock.unlock()
                    let ack = "ACK:\(msg)\n"
                    _ = ack.withCString { send(cfd, $0, strlen($0), 0) }
                }
            }
        }

        func stop() {
            lock.lock()
            running = false
            let lfd = listenFD
            listenFD = -1
            let fds = clientFDs
            clientFDs.removeAll()
            let p = port
            lock.unlock()

            if p > 0 {
                GuardRuntime.shared.revokeConnectTarget(host: "127.0.0.1", port: Int(p), proto: .tcp)
            }
            if lfd >= 0 { _ = close(lfd) }
            for fd in fds { _ = shutdown(fd, SHUT_RDWR); _ = close(fd) }
        }
    }

    /// Loopback HTTP server compatible with BOTH proxy absolute URIs (`GET http://host/path HTTP/1.1`)
    /// and relative paths (`GET /configs HTTP/1.0`), plus configurable per-request handler & delay.
    final class LoopbackMockHTTPServer {
        struct Response {
            let status: Int
            let body: String
            let delayMs: Int
            let hangSeconds: Double

            init(status: Int = 200, body: String = "", delayMs: Int = 0, hangSeconds: Double = 0) {
                self.status = status
                self.body = body
                self.delayMs = delayMs
                self.hangSeconds = hangSeconds
            }
        }

        private var listenFD: Int32 = -1
        private let lock = NSLock()
        private var running = false
        private var clientFDs: Set<Int32> = []
        private var _requestLog: [String] = []
        private(set) var port: UInt16 = 0
        private let acceptQueue = DispatchQueue(label: "test.mock.http.accept", attributes: .concurrent)
        private var registeredAsController: Bool = false

        var handler: ((_ target: String, _ requestIndex: Int) -> Response)

        init(handler: @escaping (_ target: String, _ requestIndex: Int) -> Response) {
            self.handler = handler
        }

        var requestLog: [String] {
            lock.lock()
            defer { lock.unlock() }
            return _requestLog
        }

        func resetLog() {
            lock.lock()
            _requestLog.removeAll()
            lock.unlock()
        }

        func start(registerAsController: Bool = false) throws -> UInt16 {
            self.registeredAsController = registerAsController
            for _ in 0..<5 {
                let fd = socket(AF_INET, SOCK_STREAM, 0)
                guard fd >= 0 else { throw NSError(domain: "MockHTTP", code: Int(errno)) }
                var addr = sockaddr_in()
                addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
                addr.sin_family = sa_family_t(AF_INET)
                addr.sin_port = 0
                _ = "127.0.0.1".withCString { inet_pton(AF_INET, $0, &addr.sin_addr) }

                let bindRC = withUnsafePointer(to: &addr) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                    }
                }
                guard bindRC == 0, listen(fd, 32) == 0 else {
                    _ = close(fd)
                    continue
                }
                var boundAddr = sockaddr_in()
                var len = socklen_t(MemoryLayout<sockaddr_in>.size)
                _ = withUnsafeMutablePointer(to: &boundAddr) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        getsockname(fd, $0, &len)
                    }
                }
                let p = UInt16(bigEndian: boundAddr.sin_port)
                if p == LocalGateProxy.defaultPort || p == 0 {
                    _ = close(fd)
                    continue
                }
                self.listenFD = fd
                self.port = p
                self.running = true
                _ = GuardRuntime.shared.publishConnectTarget(host: "127.0.0.1", port: Int(p), proto: .tcp)
                if registerAsController {
                    _ = GuardRuntime.shared.publishController(.tcp(host: "127.0.0.1", port: Int(p), secret: nil))
                }
                acceptQueue.async { [weak self] in self?.acceptLoop() }
                return p
            }
            throw NSError(domain: "MockHTTP", code: 1, userInfo: [NSLocalizedDescriptionKey: "Failed to bind loopback mock HTTP server"])
        }

        private func acceptLoop() {
            while true {
                lock.lock()
                let isRunning = running
                let lfd = listenFD
                lock.unlock()
                if !isRunning || lfd < 0 { break }

                var pfd = pollfd(fd: lfd, events: Int16(POLLIN), revents: 0)
                if poll(&pfd, 1, 100) <= 0 { continue }

                var caddr = sockaddr_in()
                var clen = socklen_t(MemoryLayout<sockaddr_in>.size)
                let cfd = withUnsafeMutablePointer(to: &caddr) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        accept(lfd, $0, &clen)
                    }
                }
                if cfd < 0 { continue }
                var one: Int32 = 1
                _ = setsockopt(cfd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))

                lock.lock()
                clientFDs.insert(cfd)
                lock.unlock()
                acceptQueue.async { [weak self] in self?.handleClient(cfd) }
            }
        }

        private func handleClient(_ cfd: Int32) {
            defer {
                lock.lock()
                clientFDs.remove(cfd)
                lock.unlock()
                _ = close(cfd)
            }
            var data = Data()
            var buf = [UInt8](repeating: 0, count: 4096)
            let headerDelim = Data("\r\n\r\n".utf8)
            while data.range(of: headerDelim) == nil {
                var pfd = pollfd(fd: cfd, events: Int16(POLLIN), revents: 0)
                if poll(&pfd, 1, 2000) <= 0 { return }
                let n = recv(cfd, &buf, buf.count, 0)
                if n <= 0 { return }
                data.append(buf, count: n)
                if data.count > 65536 { return }
            }

            let reqStr = String(data: data, encoding: .utf8) ?? ""
            let firstLine = reqStr.split(separator: "\r\n", maxSplits: 1).first.map(String.init) ?? ""
            let parts = firstLine.split(separator: " ")
            let target = parts.count >= 2 ? String(parts[1]) : "/"

            lock.lock()
            let idx = _requestLog.count
            _requestLog.append(target)
            let currentHandler = handler
            lock.unlock()

            let resp = currentHandler(target, idx)
            if resp.hangSeconds > 0 {
                let end = Date().addingTimeInterval(resp.hangSeconds)
                while Date() < end {
                    lock.lock()
                    let isRunning = running
                    lock.unlock()
                    if !isRunning { return }
                    usleep(50_000)
                }
            } else if resp.delayMs > 0 {
                let end = Date().addingTimeInterval(Double(resp.delayMs) / 1000.0)
                while Date() < end {
                    lock.lock()
                    let isRunning = running
                    lock.unlock()
                    if !isRunning { return }
                    usleep(20_000)
                }
            }

            let bodyData = Data(resp.body.utf8)
            let reasonPhrase = (resp.status == 200) ? "OK" : "Error"
            let header = "HTTP/1.1 \(resp.status) \(reasonPhrase)\r\nContent-Length: \(bodyData.count)\r\nConnection: close\r\n\r\n"
            var full = Data(header.utf8)
            full.append(bodyData)
            full.withUnsafeBytes { rawBuf in
                guard let base = rawBuf.baseAddress else { return }
                var sent = 0
                while sent < rawBuf.count {
                    let n = send(cfd, base.advanced(by: sent), rawBuf.count - sent, 0)
                    if n <= 0 { break }
                    sent += n
                }
            }
        }

        func stop() {
            lock.lock()
            running = false
            let lfd = listenFD
            listenFD = -1
            let fds = clientFDs
            clientFDs.removeAll()
            let p = port
            let isCtrl = registeredAsController
            lock.unlock()

            if p > 0 {
                GuardRuntime.shared.revokeConnectTarget(host: "127.0.0.1", port: Int(p), proto: .tcp)
                if isCtrl {
                    GuardRuntime.shared.revokeController(.tcp(host: "127.0.0.1", port: Int(p), secret: nil))
                }
            }
            if lfd >= 0 { _ = close(lfd) }
            for fd in fds { _ = shutdown(fd, SHUT_RDWR); _ = close(fd) }
        }
    }

    /// Loopback Slow Mock Controller Server built on LoopbackMockHTTPServer for T3 & T5.
    final class LoopbackSlowMockControllerServer {
        private let server: LoopbackMockHTTPServer
        private let lock = NSLock()
        private var perPathDelayMs: [String: Int] = [:]
        private var perPathHangSeconds: [String: Double] = [:]
        private var perPathBody: [String: String] = [:]
        private var perPathStatus: [String: Int] = [:]

        var port: UInt16 { server.port }
        var controllerEndpoint: ControllerEndpoint { .tcp(host: "127.0.0.1", port: Int(server.port), secret: nil) }

        init() {
            var ref: LoopbackSlowMockControllerServer?
            self.server = LoopbackMockHTTPServer { target, _ in
                guard let me = ref else { return .init(status: 500, body: "{}") }
                return me.buildResponse(for: target)
            }
            ref = self
        }

        func configure(path: String, status: Int = 200, body: String, delayMs: Int = 0, hangSeconds: Double = 0) {
            lock.lock()
            perPathStatus[path] = status
            perPathBody[path] = body
            perPathDelayMs[path] = delayMs
            perPathHangSeconds[path] = hangSeconds
            lock.unlock()
        }

        func configureHealthyGlobal(node: String = "TEST-JP-01", delayMs: Int = 0, hangSeconds: Double = 0) {
            configure(path: "/configs", body: #"{"mode":"global","mixed-port":7897,"ipv6":false,"tun":{"enable":true}}"#, delayMs: delayMs, hangSeconds: hangSeconds)
            configure(path: "/proxies", body: #"{"proxies":{"GLOBAL":{"type":"Selector","now":"\#(node)"},"\#(node)":{"type":"Shadowsocks"}}}"#, delayMs: delayMs, hangSeconds: hangSeconds)
            configure(path: "/rules", body: #"{"rules":[]}"#, delayMs: delayMs, hangSeconds: hangSeconds)
        }

        private func buildResponse(for target: String) -> LoopbackMockHTTPServer.Response {
            lock.lock()
            let status = perPathStatus[target] ?? 404
            let body = perPathBody[target] ?? "{}"
            let delay = perPathDelayMs[target] ?? 0
            let hang = perPathHangSeconds[target] ?? 0
            lock.unlock()
            return LoopbackMockHTTPServer.Response(status: status, body: body, delayMs: delay, hangSeconds: hang)
        }

        func start() throws -> UInt16 {
            try server.start(registerAsController: true)
        }

        func stop() {
            server.stop()
        }
    }

    // MARK: - POSIX Test Client Helper

    private static func connectLoopbackTCP(port: UInt16) -> (fd: Int32, err: Int32) {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return (-1, errno) }
        var one: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        _ = "127.0.0.1".withCString { inet_pton(AF_INET, $0, &addr.sin_addr) }
        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        if rc != 0 {
            let e = errno
            _ = close(fd)
            return (-1, e)
        }
        return (fd, 0)
    }

    private static func sendLine(fd: Int32, _ line: String) -> Bool {
        let payload = line + "\n"
        return payload.withCString { cstr in
            send(fd, cstr, strlen(cstr), 0) > 0
        }
    }

    private static func recvLine(fd: Int32, timeoutMs: Int = 1500) -> (line: String?, eofOrReset: Bool) {
        var acc = Data()
        var buf = [UInt8](repeating: 0, count: 1024)
        let deadline = MonotonicDeadline(timeoutMs: timeoutMs)
        while !deadline.isExpired {
            var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            let pr = poll(&pfd, 1, Int32(min(max(1, deadline.remainingMs), 200)))
            if pr == 0 { continue }
            if pr < 0 { return (nil, true) }
            let n = recv(fd, &buf, buf.count, 0)
            if n <= 0 {
                return (nil, true)
            }
            acc.append(buf, count: n)
            if let nl = acc.firstIndex(of: 0x0A) {
                let s = String(data: acc[..<nl], encoding: .utf8) ?? ""
                return (s, false)
            }
        }
        return (nil, false)
    }

    private static func allocateFreeTestPortExcluding17897() -> UInt16 {
        var heldFDs: [Int32] = []
        defer { for fd in heldFDs { _ = close(fd) } }
        for _ in 0..<24 {
            let fd = socket(AF_INET, SOCK_STREAM, 0)
            guard fd >= 0 else { continue }
            var addr = sockaddr_in()
            addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_port = 0
            _ = "127.0.0.1".withCString { inet_pton(AF_INET, $0, &addr.sin_addr) }
            let b = withUnsafePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            var bound = sockaddr_in()
            var len = socklen_t(MemoryLayout<sockaddr_in>.size)
            _ = withUnsafeMutablePointer(to: &bound) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    getsockname(fd, $0, &len)
                }
            }
            let p = UInt16(bigEndian: bound.sin_port)
            if b == 0 && p >= 20000 && p != LocalGateProxy.defaultPort && GuardRuntime.shared.canBindPort(p) {
                _ = close(fd)
                return p
            }
            heldFDs.append(fd)
        }
        return 27899
    }

    private static func pumpMainRunLoop(milliseconds: Int) {
        let end = Date().addingTimeInterval(Double(milliseconds) / 1000.0)
        while Date() < end {
            RunLoop.main.run(mode: .default, before: Date().addingTimeInterval(0.02))
        }
    }

    // MARK: - T2: Deterministic 25-Scenario Suite (`--self-test`)

    static func runSelfTests() -> Int32 {
        let tempPaths: GuardPaths
        do {
            tempPaths = try GuardPaths.makeIsolatedTempRun(runId: "T2-\(UUID().uuidString.prefix(8))")
        } catch {
            print("[FAIL] Failed to create isolated temp run dir: \(error)")
            return 1
        }
        GuardPaths.writeProtectLivePaths = true
        GuardPaths.current = tempPaths
        GuardRuntime.shared.resetForTesting(policy: .strictLoopbackAllowlist)
        defer {
            GuardLogger.shared.flush()
            GuardPaths.cleanupTempRun(tempPaths)
            GuardPaths.current = .live
            GuardPaths.writeProtectLivePaths = false
            GuardRuntime.shared.policy = .live
        }

        print("==================================================")
        print("T2: 确定性 36 场景检查、LuLu 实读校验与按主机外联计数测试 (--self-test)")
        print("==================================================")

        var baseConfig = GuardConfig()
        baseConfig.expectedIP = "203.0.113.209"
        baseConfig.expectedCountry = "JP"
        baseConfig.minScore = 85.0
        baseConfig.expectedProfileUID = "TEST_UID_001"
        baseConfig.expectedProfileName = "TestSub"
        baseConfig.requireGlobalMode = true
        baseConfig.requireLuLu = true
        baseConfig.enableDirectIPv6Probe = false

        let healthyProxies: [String: [String: Any]] = [
            "GLOBAL": ["type": "Selector", "now": "JP-STATIC-01"],
            "CLAUDE-GRP": ["type": "Selector", "now": "JP-STATIC-01"],
            "AUX-GRP": ["type": "Selector", "now": "JP-STATIC-01"],
            "CHAIN-GRP": ["type": "Selector", "now": "JP-CHAIN-LEAF"],
            "JP-STATIC-01": ["type": "Shadowsocks"],
            "JP-ALT-02": ["type": "Shadowsocks"],
            "JP-RELAY-01": ["type": "Shadowsocks"],
            "JP-CHAIN-LEAF": ["type": "Shadowsocks", "dialer-proxy": "JP-RELAY-01"]
        ]

        func makeHealthyEnv(
            mode: String? = "global",
            coreRunning: Bool = true,
            coreIPv6: Bool? = false,
            luluRunning: Bool = true,
            profileUID: String? = "TEST_UID_001",
            profileName: String? = "TestSub",
            tunEnabled: Bool = false,
            proxiesMap: [String: [String: Any]]? = healthyProxies,
            rules: [[String: Any]]? = nil
        ) -> ClashEnvironment {
            var env = ClashEnvironment()
            env.clientType = .clashVergeRev
            env.configDir = tempPaths.appSupportDir.path
            env.proxyPort = 27897
            env.dnsEnabled = true
            env.dnsListenHost = "127.0.0.1"
            env.dnsListenPort = 1053
            env.controller = .tcp(host: "127.0.0.1", port: 29090, secret: nil)
            env.controllerVerifiedLocal = true
            env.coreRunning = coreRunning
            env.coreProcessName = "verge-mihomo"
            env.corePid = coreRunning ? 42001 : nil
            env.luluInstalled = true
            env.luluAppRunning = luluRunning
            env.luluAppPid = luluRunning ? 42002 : nil
            env.luluExtensionRunning = luluRunning
            env.luluExtensionPid = luluRunning ? 42003 : nil
            env.currentProfileUID = profileUID
            env.currentProfileName = profileName
            env.mode = mode
            env.tunEnabled = tunEnabled
            env.coreIPv6 = coreIPv6
            env.subscriptionProxyNames = ["JP-STATIC-01", "JP-ALT-02", "JP-RELAY-01", "JP-CHAIN-LEAF"]
            if coreRunning {
                ClashDetector.resolveEffectiveRoute(env: &env, proxiesMap: proxiesMap, rules: rules, queryController: { _, _, _ in nil })
            }
            return env
        }

        let goodScutil = """
        <dictionary> {
          HTTPEnable : 1
          HTTPPort : 27897
          HTTPProxy : 127.0.0.1
          HTTPSEnable : 1
          HTTPSPort : 27897
          HTTPSProxy : 127.0.0.1
        }
        """
        let offScutil = "<dictionary> {\n  HTTPEnable : 0\n  HTTPSEnable : 0\n}\n"
        let cleanIfconfig = "lo0: flags=8049\n\tinet 127.0.0.1 netmask 0xff000000\n\tinet6 ::1 prefixlen 128\nen0: flags=8863\n\tinet6 fe80::1%en0 prefixlen 64\n"
        let publicV6Ifconfig = cleanIfconfig + "\tinet6 2001:db8::42 prefixlen 64\n"
        let activeLuLuExt = "1 extension(s)\n* * TEAM com.objective-see.lulu.extension (2.0/2.0) LuLu [activated enabled]\n"

        func makeDeps(
            env: ClashEnvironment,
            recorder: OutboundAttemptRecorder,
            sysProxyOut: String = goodScutil,
            ifconfigOut: String = cleanIfconfig,
            luluExtOut: String = activeLuLuExt,
            luluSnapshot: LuLuAuditSnapshot = .healthyMock(),
            portOpen: Bool = true,
            traceIP: String = "203.0.113.209",
            traceCountry: String = "JP",
            scoreStatus: Int = 200,
            scoreValue: Double = 92.0,
            dnsResolverIP: String = "198.51.100.20",
            geoResponses: [String: (exitCode: Int32, body: String)] = [
                "ip-api.com": (0, #"{"status":"success","countryCode":"JP","isp":"ExampleJP"}"#),
                "ipinfo.io": (0, "JP"),
                "ipwho.is": (0, #"{"country_code":"JP"}"#)
            ]
        ) -> CheckDependencies {
            CheckDependencies(
                detectEnvironment: { _ in env },
                isTCPPortOpen: { _, _, _ in portOpen },
                readScutilProxy: { CommandOutput(exitCode: 0, stdout: sysProxyOut, stderr: "", timedOut: false, elapsedMs: 1) },
                readIfconfig: { CommandOutput(exitCode: 0, stdout: ifconfigOut, stderr: "", timedOut: false, elapsedMs: 1) },
                readSystemExtensionsList: { CommandOutput(exitCode: 0, stdout: luluExtOut, stderr: "", timedOut: false, elapsedMs: 1) },
                readLuLuAuditSnapshot: { _ in luluSnapshot },
                curlViaProxy: { url, _, _, _, _, _, _, _, _ in
                    if url.contains("claude.ai/cdn-cgi/trace") || url.contains("anthropic.com/cdn-cgi/trace") {
                        return CommandOutput(exitCode: 0, stdout: "ip=\(traceIP)\nloc=\(traceCountry)\ncolo=NRT\n", stderr: "", timedOut: false, elapsedMs: 15)
                    }
                    if url == "https://ipinfo.io/ip" {
                        return CommandOutput(exitCode: 0, stdout: "\(traceIP)\n", stderr: "", timedOut: false, elapsedMs: 12)
                    }
                    if url.contains("ip.net.coffee/api/iprisk/") {
                        if scoreStatus != 200 {
                            return CommandOutput(exitCode: 22, stdout: "", stderr: "HTTP \(scoreStatus)", timedOut: false, elapsedMs: 10)
                        }
                        let body = #"{"trust_score":\#(scoreValue),"cidr":"203.0.113.0/24","countryCode":"JP"}"#
                        return CommandOutput(exitCode: 0, stdout: body, stderr: "", timedOut: false, elapsedMs: 12)
                    }
                    if url.contains("ip-api.com") {
                        let r = geoResponses["ip-api.com"] ?? (22, "")
                        return CommandOutput(exitCode: r.exitCode, stdout: r.body, stderr: "", timedOut: false, elapsedMs: 10)
                    }
                    if url.contains("ipinfo.io/") {
                        let r = geoResponses["ipinfo.io"] ?? (22, "")
                        return CommandOutput(exitCode: r.exitCode, stdout: r.body, stderr: "", timedOut: false, elapsedMs: 10)
                    }
                    if url.contains("ipwho.is/") {
                        let r = geoResponses["ipwho.is"] ?? (22, "")
                        return CommandOutput(exitCode: r.exitCode, stdout: r.body, stderr: "", timedOut: false, elapsedMs: 10)
                    }
                    return CommandOutput(exitCode: 22, stdout: "", stderr: "unhandled mock url", timedOut: false, elapsedMs: 1)
                },
                probeHTTPStatusViaProxy: { _, _, _ in
                    CommandOutput(exitCode: 0, stdout: "405", stderr: "", timedOut: false, elapsedMs: 10)
                },
                digQuery: { _, _, _, _, domain, _ in
                    if domain == "whoami.ds.akahelp.net" {
                        return CommandOutput(exitCode: 0, stdout: "\"ns\" \"\(dnsResolverIP)\"\n", stderr: "", timedOut: false, elapsedMs: 5)
                    }
                    return CommandOutput(exitCode: 0, stdout: "\"\(dnsResolverIP)\"\n", stderr: "", timedOut: false, elapsedMs: 5)
                },
                probeDirectIPv6Literal: { _ in
                    CommandOutput(exitCode: -3, stdout: "", stderr: "BLOCKED", timedOut: false, elapsedMs: 0)
                },
                isPidAlive: { _ in true },
                readSystemProxiesDict: { nil },
                fastQueryController: { _, _, _ in nil },
                recorder: recorder,
                probeAllowHTTP: false
            )
        }

        var passedScenarios = 0
        var failedScenarios: [String] = []

        func verify(
            _ id: String,
            config: GuardConfig = baseConfig,
            env: ClashEnvironment,
            deps: CheckDependencies,
            recorder: OutboundAttemptRecorder,
            expectFailed: Set<Int>,
            expectPassed: Set<Int>,
            extraCheck: ((_ items: [CheckItem], _ recorder: OutboundAttemptRecorder) -> String?)? = nil
        ) {
            let (_, items) = CheckEngine.runAllChecks(
                config: config,
                dependencies: deps,
                onEnvironmentDetected: { _ in },
                onItemUpdate: { _ in }
            )
            let actualFailed = Set(items.filter { $0.status == .failed }.map(\.id))
            let actualPassed = Set(items.filter { $0.status == .passed }.map(\.id))
            var errors: [String] = []
            if actualFailed != expectFailed {
                errors.append("expected failed=\(expectFailed.sorted()), actual=\(actualFailed.sorted())")
            }
            if actualPassed != expectPassed {
                errors.append("expected passed=\(expectPassed.sorted()), actual=\(actualPassed.sorted())")
            }
            if recorder.count(category: .directIPv6) != 0 {
                errors.append("directIPv6 count must be 0, got \(recorder.count(category: .directIPv6))")
            }
            if let extraErr = extraCheck?(items, recorder) {
                errors.append(extraErr)
            }
            if errors.isEmpty {
                passedScenarios += 1
                print("  [PASS] \(id) | passed=\(actualPassed.count)/\(items.count) failed=\(actualFailed.sorted())")
            } else {
                failedScenarios.append("\(id): \(errors.joined(separator: "; "))")
                print("  [FAIL] \(id) | \(errors.joined(separator: "; "))")
                for it in items {
                    print("         #\(it.id) [\(it.status)] \(it.measuredValue) | \(it.detail)")
                }
            }
        }

        func clearCache() {
            try? FileManager.default.removeItem(at: CheckEngine.scoreCacheURL)
        }

        // S1: All healthy
        clearCache()
        do {
            let rec = OutboundAttemptRecorder()
            let env = makeHealthyEnv()
            verify("S1", env: env, deps: makeDeps(env: env, recorder: rec), recorder: rec,
                   expectFailed: [], expectPassed: [1, 2, 3, 4, 5, 6, 7, 8, 9]) { items, r in
                guard items.count == 9 else { return "expected 9 items" }
                guard items[6].detail.contains("跳过") else { return "#7 detail must note direct probe skipped" }
                for h in ["claude.ai", "anthropic.com", "api.anthropic.com", "ipinfo.io", "ip.net.coffee"] {
                    if r.count(host: h) < 1 { return "expected positive count for \(h)" }
                }
                guard LaunchGatePolicy.canSafeLaunch(isChecking: false, items: items) else { return "canSafeLaunch must be true" }
                return nil
            }
        }

        // S2: Clash core stopped (coreRunning=false, coreIPv6=nil)
        clearCache()
        do {
            let rec = OutboundAttemptRecorder()
            let env = makeHealthyEnv(coreRunning: false, coreIPv6: nil)
            verify("S2", env: env, deps: makeDeps(env: env, recorder: rec, portOpen: false), recorder: rec,
                   expectFailed: [1, 3, 4, 5, 6, 7, 8], expectPassed: [2, 9]) { items, r in
                guard r.totalCount() == 0 else { return "expected 0 outbound attempts, got \(r.totalCount())" }
                guard !LaunchGatePolicy.canSafeLaunch(isChecking: false, items: items) else { return "canSafeLaunch must be false" }
                return nil
            }
        }

        // S3: Profile UID mismatch
        clearCache()
        do {
            let rec = OutboundAttemptRecorder()
            let env = makeHealthyEnv(profileUID: "WRONG_UID_999", profileName: "OtherSub")
            verify("S3", env: env, deps: makeDeps(env: env, recorder: rec), recorder: rec,
                   expectFailed: [2], expectPassed: [1, 3, 4, 5, 6, 7, 8, 9]) { items, _ in
                guard items[1].detail.contains("不匹配") else { return "#2 must mention 不匹配" }
                guard !LaunchGatePolicy.canSafeLaunch(isChecking: false, items: items) else { return "canSafeLaunch must be false" }
                return nil
            }
        }

        // S4: System proxy and TUN both off
        clearCache()
        do {
            let rec = OutboundAttemptRecorder()
            let env = makeHealthyEnv(tunEnabled: false)
            verify("S4", env: env, deps: makeDeps(env: env, recorder: rec, sysProxyOut: offScutil), recorder: rec,
                   expectFailed: [3], expectPassed: [1, 2, 4, 5, 6, 7, 8, 9]) { items, _ in
                guard items[2].detail.contains("均未开启") else { return "#3 must mention 均未开启" }
                return nil
            }
        }

        // S5: Exit IP mismatch + score 503
        clearCache()
        do {
            let rec = OutboundAttemptRecorder()
            let env = makeHealthyEnv()
            verify("S5", env: env, deps: makeDeps(env: env, recorder: rec, traceIP: "198.51.100.99", scoreStatus: 503), recorder: rec,
                   expectFailed: [4, 5, 8], expectPassed: [1, 2, 3, 6, 7, 9]) { items, _ in
                guard !items[4].allowsManualConfirm else { return "#5 allowsManualConfirm must be false when exit IP failed" }
                guard !LaunchGatePolicy.canSafeLaunch(isChecking: false, items: items) else { return "canSafeLaunch must be false" }
                return nil
            }
        }

        // S6: Score too low (50 < 85)
        clearCache()
        do {
            let rec = OutboundAttemptRecorder()
            let env = makeHealthyEnv()
            verify("S6", env: env, deps: makeDeps(env: env, recorder: rec, scoreValue: 50.0), recorder: rec,
                   expectFailed: [5], expectPassed: [1, 2, 3, 4, 6, 7, 8, 9]) { items, _ in
                guard !items[4].allowsManualConfirm else { return "#5 allowsManualConfirm must be false on low score" }
                return nil
            }
        }

        // S7: Score real 503 + empty cache (exit IP passed) -> manual confirm -> canSafeLaunch true
        clearCache()
        do {
            let rec = OutboundAttemptRecorder()
            let env = makeHealthyEnv()
            verify("S7", env: env, deps: makeDeps(env: env, recorder: rec, scoreStatus: 503), recorder: rec,
                   expectFailed: [5], expectPassed: [1, 2, 3, 4, 6, 7, 8, 9]) { items, _ in
                guard items[4].allowsManualConfirm else { return "#5 allowsManualConfirm must be true on real 503 with valid exit IP" }
                var mutableItems = items
                guard LaunchGatePolicy.applyManualScoreOverride(items: &mutableItems, itemId: 5) else {
                    return "applyManualScoreOverride failed"
                }
                guard LaunchGatePolicy.canSafeLaunch(isChecking: false, items: mutableItems) else {
                    return "canSafeLaunch must be true after manual override"
                }
                return nil
            }
        }

        // S8: Score real 503 + valid 24h cache
        clearCache()
        CheckEngine.saveScoreCache(ip: "203.0.113.209", score: 91.0, cidr: "203.0.113.0/24", country: "JP")
        do {
            let rec = OutboundAttemptRecorder()
            let env = makeHealthyEnv()
            verify("S8", env: env, deps: makeDeps(env: env, recorder: rec, scoreStatus: 503), recorder: rec,
                   expectFailed: [], expectPassed: [1, 2, 3, 4, 5, 6, 7, 8, 9]) { items, _ in
                guard items[4].measuredValue.contains("24h缓存") else { return "#5 must indicate 24h缓存" }
                guard LaunchGatePolicy.canSafeLaunch(isChecking: false, items: items) else { return "canSafeLaunch must be true" }
                return nil
            }
        }

        // S9: DNS geo returns HK
        clearCache()
        do {
            let rec = OutboundAttemptRecorder()
            let env = makeHealthyEnv()
            let deps = makeDeps(env: env, recorder: rec, geoResponses: [
                "ip-api.com": (0, #"{"status":"success","countryCode":"HK","isp":"HKISP"}"#)
            ])
            verify("S9", env: env, deps: deps, recorder: rec,
                   expectFailed: [6], expectPassed: [1, 2, 3, 4, 5, 7, 8, 9]) { items, r in
                guard items[5].measuredValue.contains("HK") || items[5].detail.contains("HK") else { return "#6 must contain HK" }
                guard r.count(category: .geoLookup, host: "ip-api.com") >= 1 else { return "geoLookup(ip-api.com) must be >= 1" }
                return nil
            }
        }

        // S10a: ifconfig has global public IPv6 (coreIPv6=false)
        clearCache()
        do {
            let rec = OutboundAttemptRecorder()
            let env = makeHealthyEnv(coreIPv6: false)
            verify("S10a", env: env, deps: makeDeps(env: env, recorder: rec, ifconfigOut: publicV6Ifconfig), recorder: rec,
                   expectFailed: [7], expectPassed: [1, 2, 3, 4, 5, 6, 8, 9]) { items, _ in
                guard items[6].measuredValue.contains("公网 IPv6") || items[6].detail.contains("公网 IPv6") else {
                    return "#7 must mention 公网 IPv6"
                }
                return nil
            }
        }

        // S10b: ifconfig clean but coreIPv6 == nil
        clearCache()
        do {
            let rec = OutboundAttemptRecorder()
            let env = makeHealthyEnv(coreIPv6: nil)
            verify("S10b", env: env, deps: makeDeps(env: env, recorder: rec), recorder: rec,
                   expectFailed: [7], expectPassed: [1, 2, 3, 4, 5, 6, 8, 9]) { items, _ in
                guard items[6].measuredValue.contains("核心 IPv6 未知") else { return "#7 must report 核心 IPv6 未知" }
                return nil
            }
        }

        // S11: requireGlobalMode=true + mode=rule (even with valid 24h cache, 0 outbound & #5 must fail)
        clearCache()
        CheckEngine.saveScoreCache(ip: "203.0.113.209", score: 95.0, cidr: "203.0.113.0/24", country: "JP")
        do {
            let rec = OutboundAttemptRecorder()
            let ruleList: [[String: Any]] = [["type": "MATCH", "payload": "", "proxy": "CLAUDE-GRP"]]
            let env = makeHealthyEnv(mode: "rule", rules: ruleList)
            verify("S11", config: baseConfig, env: env, deps: makeDeps(env: env, recorder: rec), recorder: rec,
                   expectFailed: [4, 5, 6, 8], expectPassed: [1, 2, 3, 7, 9]) { items, r in
                guard r.totalCount() == 0 else { return "S11 must have 0 outbound attempts, got \(r.totalCount())" }
                guard !LaunchGatePolicy.canSafeLaunch(isChecking: false, items: items) else { return "canSafeLaunch must be false" }
                return nil
            }
        }

        // S12a: requireGlobalMode=false + Rule route split
        clearCache()
        do {
            var cfg = baseConfig; cfg.requireGlobalMode = false
            let rec = OutboundAttemptRecorder()
            let splitRules: [[String: Any]] = [
                ["type": "DOMAIN", "payload": "claude.ai", "proxy": "JP-STATIC-01"],
                ["type": "DOMAIN", "payload": "anthropic.com", "proxy": "JP-ALT-02"],
                ["type": "MATCH", "payload": "", "proxy": "JP-STATIC-01"]
            ]
            let env = makeHealthyEnv(mode: "rule", rules: splitRules)
            verify("S12a", config: cfg, env: env, deps: makeDeps(env: env, recorder: rec), recorder: rec,
                   expectFailed: [4, 5, 6, 8], expectPassed: [1, 2, 3, 7, 9]) { items, r in
                guard r.totalCount() == 0 else { return "S12a must have 0 outbound attempts" }
                guard items[7].detail.contains("路由分裂") else { return "#8 must mention 路由分裂" }
                return nil
            }
        }

        // S12b: requireGlobalMode=false + Rule all 7 hosts hit valid dialer-proxy chain leaf
        clearCache()
        do {
            var cfg = baseConfig; cfg.requireGlobalMode = false
            let rec = OutboundAttemptRecorder()
            let chainRules: [[String: Any]] = [["type": "MATCH", "payload": "", "proxy": "CHAIN-GRP"]]
            let env = makeHealthyEnv(mode: "rule", rules: chainRules)
            verify("S12b", config: cfg, env: env, deps: makeDeps(env: env, recorder: rec), recorder: rec,
                   expectFailed: [], expectPassed: [1, 2, 3, 4, 5, 6, 7, 8, 9]) { items, r in
                guard items[7].measuredValue.contains("链式:") else { return "#8 must contain 链式:" }
                guard r.count(host: "claude.ai") >= 1 && r.count(host: "ip.net.coffee") >= 1 else { return "expected positive outbound counts" }
                guard LaunchGatePolicy.canSafeLaunch(isChecking: false, items: items) else { return "canSafeLaunch must be true" }
                return nil
            }
        }

        // S13a: requireLuLu=true + LuLu stopped
        clearCache()
        do {
            let rec = OutboundAttemptRecorder()
            let env = makeHealthyEnv(luluRunning: false)
            verify("S13a", config: baseConfig, env: env, deps: makeDeps(env: env, recorder: rec), recorder: rec,
                   expectFailed: [9], expectPassed: [1, 2, 3, 4, 5, 6, 7, 8]) { items, _ in
                guard items.count == 9 else { return "expected 9 items" }
                guard !LaunchGatePolicy.canSafeLaunch(isChecking: false, items: items) else { return "canSafeLaunch must be false" }
                return nil
            }
        }

        // S13b: requireLuLu=false + LuLu stopped -> 8/8 dynamic denominator
        clearCache()
        do {
            var cfg = baseConfig; cfg.requireLuLu = false
            let rec = OutboundAttemptRecorder()
            let env = makeHealthyEnv(luluRunning: false)
            verify("S13b", config: cfg, env: env, deps: makeDeps(env: env, recorder: rec), recorder: rec,
                   expectFailed: [], expectPassed: [1, 2, 3, 4, 5, 6, 7, 8]) { items, _ in
                guard items.count == 8 else { return "expected 8 items when requireLuLu=false" }
                guard LaunchGatePolicy.canSafeLaunch(isChecking: false, items: items) else { return "canSafeLaunch must be true" }
                return nil
            }
        }

        // S14: mode == nil
        clearCache()
        do {
            let rec = OutboundAttemptRecorder()
            let env = makeHealthyEnv(mode: nil)
            verify("S14", env: env, deps: makeDeps(env: env, recorder: rec), recorder: rec,
                   expectFailed: [4, 5, 6, 8], expectPassed: [1, 2, 3, 7, 9]) { _, r in
                r.totalCount() == 0 ? nil : "S14 must have 0 outbound attempts"
            }
        }

        // S15: selectedNode == nil (Selector with no `now`)
        clearCache()
        do {
            let rec = OutboundAttemptRecorder()
            let noNowProxies: [String: [String: Any]] = ["GLOBAL": ["type": "Selector"]]
            let env = makeHealthyEnv(mode: "global", proxiesMap: noNowProxies)
            verify("S15", env: env, deps: makeDeps(env: env, recorder: rec), recorder: rec,
                   expectFailed: [4, 5, 6, 8], expectPassed: [1, 2, 3, 7, 9]) { _, r in
                r.totalCount() == 0 ? nil : "S15 must have 0 outbound attempts"
            }
        }

        // S16: Rule mode + /rules timeout/malformed (even though GLOBAL is valid -> MUST NOT fall back to GLOBAL!)
        clearCache()
        do {
            var cfg = baseConfig; cfg.requireGlobalMode = false
            let rec = OutboundAttemptRecorder()
            let env = makeHealthyEnv(mode: "rule", proxiesMap: healthyProxies, rules: nil)
            verify("S16", config: cfg, env: env, deps: makeDeps(env: env, recorder: rec), recorder: rec,
                   expectFailed: [4, 5, 6, 8], expectPassed: [1, 2, 3, 7, 9]) { _, r in
                r.totalCount() == 0 ? nil : "S16 must NOT fall back to GLOBAL and must have 0 outbound attempts"
            }
        }

        // S17: Rule mode + only claude.ai matched, api.anthropic.com unmatched
        clearCache()
        do {
            var cfg = baseConfig; cfg.requireGlobalMode = false
            let rec = OutboundAttemptRecorder()
            let partialRules: [[String: Any]] = [
                ["type": "DOMAIN", "payload": "claude.ai", "proxy": "CLAUDE-GRP"],
                ["type": "DOMAIN", "payload": "anthropic.com", "proxy": "CLAUDE-GRP"]
            ]
            let env = makeHealthyEnv(mode: "rule", rules: partialRules)
            verify("S17", config: cfg, env: env, deps: makeDeps(env: env, recorder: rec), recorder: rec,
                   expectFailed: [4, 5, 6, 8], expectPassed: [1, 2, 3, 7, 9]) { _, r in
                r.totalCount() == 0 ? nil : "S17 must have 0 outbound attempts"
            }
        }

        // S18: Missing /proxies mapping AND cyclic proxy group
        clearCache()
        do {
            let rec = OutboundAttemptRecorder()
            let missingMap: [String: [String: Any]] = ["GLOBAL": ["type": "Selector", "now": "GHOST-NODE"]]
            let envMissing = makeHealthyEnv(mode: "global", proxiesMap: missingMap)
            verify("S18", env: envMissing, deps: makeDeps(env: envMissing, recorder: rec), recorder: rec,
                   expectFailed: [4, 5, 6, 8], expectPassed: [1, 2, 3, 7, 9]) { _, r in
                guard r.totalCount() == 0 else { return "S18(missing) must have 0 outbound attempts" }
                // Also assert cyclic proxy group fails closed with 0 outbound attempts
                let cyclicMap: [String: [String: Any]] = [
                    "GLOBAL": ["type": "Selector", "now": "GRP-A"],
                    "GRP-A": ["type": "Selector", "now": "GRP-B"],
                    "GRP-B": ["type": "Selector", "now": "GRP-A"]
                ]
                let recCycle = OutboundAttemptRecorder()
                let envCycle = makeHealthyEnv(mode: "global", proxiesMap: cyclicMap)
                let (_, cItems) = CheckEngine.runAllChecks(
                    config: baseConfig,
                    dependencies: makeDeps(env: envCycle, recorder: recCycle),
                    onEnvironmentDetected: { _ in },
                    onItemUpdate: { _ in }
                )
                guard recCycle.totalCount() == 0 else { return "S18(cycle) must have 0 outbound attempts" }
                guard cItems[7].status == .failed else { return "S18(cycle) #8 must fail" }
                return nil
            }
        }

        // S19: Rule mode: business 3 verified, ipinfo.io & ip.net.coffee route to DIRECT
        clearCache()
        do {
            var cfg = baseConfig; cfg.requireGlobalMode = false
            let rec = OutboundAttemptRecorder()
            let s19Rules: [[String: Any]] = [
                ["type": "DOMAIN", "payload": "ipinfo.io", "proxy": "DIRECT"],
                ["type": "DOMAIN", "payload": "ip.net.coffee", "proxy": "DIRECT"],
                ["type": "MATCH", "payload": "", "proxy": "CLAUDE-GRP"]
            ]
            let env = makeHealthyEnv(mode: "rule", rules: s19Rules)
            verify("S19", config: cfg, env: env, deps: makeDeps(env: env, recorder: rec), recorder: rec,
                   expectFailed: [5], expectPassed: [1, 2, 3, 4, 6, 7, 8, 9]) { items, r in
                guard r.count(host: "claude.ai") >= 1 && r.count(host: "anthropic.com") >= 1 && r.count(host: "api.anthropic.com") >= 1 else {
                    return "business 3 hosts must have positive counts"
                }
                guard r.count(host: "ipinfo.io") == 0 else { return "ipinfo.io count must be 0, got \(r.count(host: "ipinfo.io"))" }
                guard r.count(host: "ip.net.coffee") == 0 else { return "ip.net.coffee count must be 0, got \(r.count(host: "ip.net.coffee"))" }
                guard !items[4].allowsManualConfirm else { return "#5 allowsManualConfirm must be false when route denied" }
                return nil
            }
        }

        // S20: Rule mode: business 3 + ip.net.coffee verified; ip-api.com verified but HTTP fails; ipinfo.io & ipwho.is unverified
        clearCache()
        do {
            var cfg = baseConfig; cfg.requireGlobalMode = false
            let rec = OutboundAttemptRecorder()
            let s20Rules: [[String: Any]] = [
                ["type": "DOMAIN", "payload": "claude.ai", "proxy": "CLAUDE-GRP"],
                ["type": "DOMAIN", "payload": "anthropic.com", "proxy": "CLAUDE-GRP"],
                ["type": "DOMAIN", "payload": "api.anthropic.com", "proxy": "CLAUDE-GRP"],
                ["type": "DOMAIN", "payload": "ip.net.coffee", "proxy": "AUX-GRP"],
                ["type": "DOMAIN", "payload": "ip-api.com", "proxy": "AUX-GRP"]
            ]
            let env = makeHealthyEnv(mode: "rule", rules: s20Rules)
            let deps = makeDeps(env: env, recorder: rec, geoResponses: [
                "ip-api.com": (22, ""),
                "ipinfo.io": (0, "JP"),
                "ipwho.is": (0, #"{"country_code":"JP"}"#)
            ])
            verify("S20", config: cfg, env: env, deps: deps, recorder: rec,
                   expectFailed: [6], expectPassed: [1, 2, 3, 4, 5, 7, 8, 9]) { _, r in
                guard r.count(category: .geoLookup, host: "ip-api.com") >= 1 else { return "ip-api.com count must be >= 1" }
                guard r.count(host: "ipinfo.io") == 0 else { return "ipinfo.io count must be 0, got \(r.count(host: "ipinfo.io"))" }
                guard r.count(host: "ipwho.is") == 0 else { return "ipwho.is count must be 0, got \(r.count(host: "ipwho.is"))" }
                return nil
            }
        }

        // S21: Rule mode with preceding RULE-SET / GEOSITE before MATCH -> .indeterminate -> .unverified
        clearCache()
        do {
            var cfg = baseConfig; cfg.requireGlobalMode = false
            let rec = OutboundAttemptRecorder()
            let s21Rules: [[String: Any]] = [
                ["type": "RULE-SET", "payload": "direct-list", "proxy": "DIRECT"],
                ["type": "GEOSITE", "payload": "cn", "proxy": "DIRECT"],
                ["type": "MATCH", "payload": "", "proxy": "CLAUDE-GRP"]
            ]
            let env = makeHealthyEnv(mode: "rule", rules: s21Rules)
            verify("S21", config: cfg, env: env, deps: makeDeps(env: env, recorder: rec), recorder: rec,
                   expectFailed: [4, 5, 6, 8], expectPassed: [1, 2, 3, 7, 9]) { _, r in
                guard r.totalCount() == 0 else { return "S21 must have 0 outbound attempts" }
                if case .unverified = env.businessRouteStatus { return nil }
                return "S21 businessRouteStatus must be .unverified"
            }
        }

        // S22: destinationRoutes explicitly missing key (`ip.net.coffee` + unit check missing `anthropic.com`)
        clearCache()
        do {
            let rec = OutboundAttemptRecorder()
            var env = makeHealthyEnv()
            env.destinationRoutes.removeValue(forKey: "ip.net.coffee")
            verify("S22", env: env, deps: makeDeps(env: env, recorder: rec), recorder: rec,
                   expectFailed: [5], expectPassed: [1, 2, 3, 4, 6, 7, 8, 9]) { _, r in
                guard r.count(host: "ip.net.coffee") == 0 else { return "missing ip.net.coffee key must produce 0 requests" }
                var envMissingAnth = makeHealthyEnv()
                envMissingAnth.destinationRoutes.removeValue(forKey: "anthropic.com")
                if case .blocked(let host, _) = OutboundGateEvaluator.evaluateDestinationRoute(host: "anthropic.com", env: envMissingAnth, config: baseConfig),
                   host == "anthropic.com" {
                    let rec2 = OutboundAttemptRecorder()
                    _ = CheckEngine.runAllChecks(
                        config: baseConfig,
                        dependencies: makeDeps(env: envMissingAnth, recorder: rec2),
                        onEnvironmentDetected: { _ in },
                        onItemUpdate: { _ in }
                    )
                    guard rec2.count(host: "anthropic.com") == 0 else { return "missing anthropic.com key must produce 0 requests" }
                    return nil
                }
                return "missing anthropic.com key must return .blocked"
            }
        }

        // S23: Multi-subscription allowlist accepts 1st & 2nd whitelisted URLs
        clearCache()
        do {
            var multiCfg = baseConfig
            multiCfg.allowedProfiles = [
                AllowedSubscriptionProfile(
                    url: "http://198.51.100.10:8080/sub-alpha-secret111",
                    host: "198.51.100.10",
                    name: "Sub-A",
                    uid: "UID_A"
                ),
                AllowedSubscriptionProfile(
                    url: "http://198.51.100.20:8080/sub-beta-secret222",
                    host: "198.51.100.20",
                    name: "Sub-B",
                    uid: "UID_B"
                )
            ]
            multiCfg.normalizeAndSyncAllowedProfiles()
            let rec = OutboundAttemptRecorder()
            var envB = makeHealthyEnv(profileUID: "UID_B", profileName: "Sub-B")
            envB.currentProfileHost = "198.51.100.20"
            envB.currentProfileURL = "http://198.51.100.20:8080/sub-beta-secret222"
            verify("S23", config: multiCfg, env: envB, deps: makeDeps(env: envB, recorder: rec), recorder: rec,
                   expectFailed: [], expectPassed: [1, 2, 3, 4, 5, 6, 7, 8, 9]) { items, _ in
                guard items[1].title.contains("2 项") else { return "#2 title must show 2 项, got \(items[1].title)" }
                guard !items[1].detail.contains("secret222") else { return "#2 detail must not leak raw subscription token" }
                var envA = envB
                envA.currentProfileUID = "UID_A"
                envA.currentProfileName = "Sub-A"
                envA.currentProfileHost = "198.51.100.10"
                envA.currentProfileURL = "http://198.51.100.10:8080/sub-alpha-secret111"
                let evalA = CheckEngine.evaluateSubscription(env: envA, config: multiCfg)
                guard evalA.ok else { return "1st whitelisted subscription must also pass: \(evalA.detail)" }
                return nil
            }
        }

        // S24: Multi-subscription allowlist rejects non-whitelisted 3rd subscription & redacts tokens
        clearCache()
        do {
            var multiCfg = baseConfig
            multiCfg.allowedProfiles = [
                AllowedSubscriptionProfile(
                    url: "http://198.51.100.10:8080/sub-alpha-secret111",
                    host: "198.51.100.10",
                    name: "Sub-A",
                    uid: "UID_A"
                ),
                AllowedSubscriptionProfile(
                    url: "http://198.51.100.20:8080/sub-beta-secret222",
                    host: "198.51.100.20",
                    name: "Sub-B",
                    uid: "UID_B"
                )
            ]
            multiCfg.normalizeAndSyncAllowedProfiles()
            let rec = OutboundAttemptRecorder()
            var envOther = makeHealthyEnv(profileUID: "UID_C", profileName: "Sub-C")
            envOther.currentProfileHost = "198.51.100.30"
            envOther.currentProfileURL = "http://198.51.100.30:8080/sub-gamma-secret333"
            verify("S24", config: multiCfg, env: envOther, deps: makeDeps(env: envOther, recorder: rec), recorder: rec,
                   expectFailed: [2], expectPassed: [1, 3, 4, 5, 6, 7, 8, 9]) { items, _ in
                let detail = items[1].detail
                guard detail.contains("不匹配") else { return "#2 detail must mention 不匹配" }
                guard !detail.contains("secret111") && !detail.contains("secret222") && !detail.contains("secret333") else {
                    return "#2 detail leaked raw token: \(detail)"
                }
                guard !LaunchGatePolicy.canSafeLaunch(isChecking: false, items: items) else { return "canSafeLaunch must be false" }
                return nil
            }
        }

        // S25: Clash profiles.yaml multi-profile parsing & legacy JSON migration
        clearCache()
        do {
            let sampleYAML = """
            current: UID_TWO
            items:
            - uid: Merge
              type: merge
              name: null
              file: Merge.yaml
            - uid: UID_ONE
              type: remote
              name: Line-One
              url: http://198.51.100.10:8080/sub-one-111111
              selected:
              - name: GLOBAL
                now: JP-NODE-1
              option:
                merge: Merge
            - uid: UID_TWO
              type: remote
              name: Line-Two
              url: http://198.51.100.20:8080/sub-two-222222
              selected:
              - name: GLOBAL
                now: JP-NODE-2
            """
            let parsed = ClashDetector.parseVergeProfiles(sampleYAML)
            let legacyJSON = #"{"expectedIP":"203.0.113.209","expectedProfileURL":"http://198.51.100.10:8080/sub-one-111111","expectedProfileHost":"198.51.100.10","expectedProfileName":"Line-One","expectedProfileUID":"UID_ONE"}"#
            let migrated = try? JSONDecoder().decode(GuardConfig.self, from: Data(legacyJSON.utf8))
            let emptyExplicitJSON = #"{"expectedIP":"203.0.113.209","allowedProfiles":[]}"#
            let emptyDecoded = try? JSONDecoder().decode(GuardConfig.self, from: Data(emptyExplicitJSON.utf8))

            let rec = OutboundAttemptRecorder()
            let env = makeHealthyEnv()
            verify("S25", env: env, deps: makeDeps(env: env, recorder: rec), recorder: rec,
                   expectFailed: [], expectPassed: [1, 2, 3, 4, 5, 6, 7, 8, 9]) { _, _ in
                guard parsed.uid == "UID_TWO",
                      parsed.name == "Line-Two",
                      parsed.host == "198.51.100.20",
                      parsed.url == "http://198.51.100.20:8080/sub-two-222222" else {
                    return "current profile mismatch: \(parsed)"
                }
                guard parsed.profiles.count == 2,
                      parsed.profiles.map(\.uid) == ["UID_ONE", "UID_TWO"],
                      parsed.profiles[0].name == "Line-One",
                      !parsed.profiles[0].isCurrent,
                      parsed.profiles[1].isCurrent else {
                    return "available profiles mismatch: \(parsed.profiles)"
                }
                guard let migrated, migrated.allowedProfiles.count == 1,
                      migrated.allowedProfiles[0].uid == "UID_ONE",
                      migrated.allowedProfiles[0].url == "http://198.51.100.10:8080/sub-one-111111" else {
                    return "legacy JSON auto-migration failed"
                }
                guard let emptyDecoded, emptyDecoded.effectiveAllowedProfiles.isEmpty else {
                    return "empty explicit allowedProfiles must fail closed"
                }
                let emptyEval = CheckEngine.evaluateSubscription(env: env, config: emptyDecoded)
                guard !emptyEval.ok && !emptyEval.hasRule else {
                    return "empty allowedProfiles must return ok=false, hasRule=false"
                }
                return nil
            }
        }

        // S26: Onboarding probeCurrentExitForSetup fails closed on direct mode, blocks restricted CN, and succeeds on valid overseas proxy
        clearCache()
        do {
            let recDirect = OutboundAttemptRecorder()
            let directEnv = makeHealthyEnv(mode: "direct")
            let directRes = CheckEngine.probeCurrentExitForSetup(config: baseConfig, dependencies: makeDeps(env: directEnv, recorder: recDirect))

            let recCN = OutboundAttemptRecorder()
            let cnEnv = makeHealthyEnv()
            let cnRes = CheckEngine.probeCurrentExitForSetup(config: baseConfig, dependencies: makeDeps(env: cnEnv, recorder: recCN, traceCountry: "CN"))

            let recOK = OutboundAttemptRecorder()
            let okEnv = makeHealthyEnv()
            let okRes = CheckEngine.probeCurrentExitForSetup(config: baseConfig, dependencies: makeDeps(env: okEnv, recorder: recOK))

            let recVerify = OutboundAttemptRecorder()
            verify("S26", env: okEnv, deps: makeDeps(env: okEnv, recorder: recVerify), recorder: recVerify,
                   expectFailed: [], expectPassed: [1, 2, 3, 4, 5, 6, 7, 8, 9]) { _, _ in
                guard case .failure(.routeBlocked) = directRes, recDirect.totalCount() == 0 else {
                    return "direct mode setup probe must block with 0 outbound attempts (got \(directRes), attempts=\(recDirect.totalCount()))"
                }
                guard case .failure(.restrictedRegion(_, let c)) = cnRes, c == "CN" else {
                    return "restricted region setup probe must fail with restrictedRegion(CN), got \(cnRes)"
                }
                guard case .success(let info) = okRes,
                      info.ip == "203.0.113.209",
                      info.country == "JP",
                      recOK.count(host: "claude.ai") == 1 else {
                    return "healthy setup probe must return 203.0.113.209/JP via claude.ai, got \(okRes)"
                }
                return nil
            }
        }

        // S27: LuLu Allow Localhost enabled while requireLuLuStrictLocalhost=true -> #9 MUST fail
        clearCache()
        do {
            let rec = OutboundAttemptRecorder()
            let env = makeHealthyEnv()
            let snap = LuLuAuditSnapshot.healthyMock(allowLocalHost: true)
            verify("S27", env: env, deps: makeDeps(env: env, recorder: rec, luluSnapshot: snap), recorder: rec,
                   expectFailed: [9], expectPassed: [1, 2, 3, 4, 5, 6, 7, 8]) { items, _ in
                guard items[8].detail.contains("Allow Localhost") && items[8].detail.contains("7897") else {
                    return "#9 must explain Allow Localhost 7897 bypass risk"
                }
                guard !LaunchGatePolicy.canSafeLaunch(isChecking: false, items: items) else { return "canSafeLaunch must be false" }
                return nil
            }
        }

        // S28: LuLu Allow Localhost enabled while requireLuLuStrictLocalhost=false -> #9 passes with rules verified
        clearCache()
        do {
            let rec = OutboundAttemptRecorder()
            let env = makeHealthyEnv()
            var cfg = baseConfig; cfg.requireLuLuStrictLocalhost = false
            let snap = LuLuAuditSnapshot.healthyMock(allowLocalHost: true)
            verify("S28", config: cfg, env: env, deps: makeDeps(env: env, recorder: rec, luluSnapshot: snap), recorder: rec,
                   expectFailed: [], expectPassed: [1, 2, 3, 4, 5, 6, 7, 8, 9]) { items, _ in
                guard items[8].measuredValue.contains("规则已验") else { return "#9 must confirm rules verified" }
                return nil
            }
        }

        // S29: LuLu disabled=true -> #9 MUST fail
        clearCache()
        do {
            let rec = OutboundAttemptRecorder()
            let env = makeHealthyEnv()
            let snap = LuLuAuditSnapshot.healthyMock(disabled: true)
            verify("S29", env: env, deps: makeDeps(env: env, recorder: rec, luluSnapshot: snap), recorder: rec,
                   expectFailed: [9], expectPassed: [1, 2, 3, 4, 5, 6, 7, 8]) { items, _ in
                guard items[8].measuredValue.contains("禁用") else { return "#9 must report 防火墙已禁用" }
                return nil
            }
        }

        // S30: LuLu passiveMode=true -> #9 MUST fail
        clearCache()
        do {
            let rec = OutboundAttemptRecorder()
            let env = makeHealthyEnv()
            let snap = LuLuAuditSnapshot.healthyMock(passiveMode: true)
            verify("S30", env: env, deps: makeDeps(env: env, recorder: rec, luluSnapshot: snap), recorder: rec,
                   expectFailed: [9], expectPassed: [1, 2, 3, 4, 5, 6, 7, 8]) { items, _ in
                guard items[8].measuredValue.contains("被动") else { return "#9 must report 被动模式告警" }
                return nil
            }
        }

        // S31: LuLu stray Allow *:* (or Allow 127.0.0.1:7897) on Claude -> #9 MUST fail
        clearCache()
        do {
            let rec = OutboundAttemptRecorder()
            let env = makeHealthyEnv()
            let stray = LuLuRuleSummary(
                groupKey: "com.anthropic.claude-code:Developer ID Application: Anthropic PBC (Q6L2SF6YDW)",
                action: 1, endpointAddr: "127.0.0.1", endpointPort: "7897", isDisabled: false,
                path: "/Users/test/.local/share/claude/versions/2.1.336"
            )
            let snap = LuLuAuditSnapshot.healthyMock(extraRules: [stray])
            verify("S31", env: env, deps: makeDeps(env: env, recorder: rec, luluSnapshot: snap), recorder: rec,
                   expectFailed: [9], expectPassed: [1, 2, 3, 4, 5, 6, 7, 8]) { items, _ in
                guard items[8].detail.contains("非 17897 放行规则") else { return "#9 must reject non-17897 allow rule" }
                return nil
            }
        }

        // S32: LuLu missing ShipIt Block *:* rule -> #9 MUST fail
        clearCache()
        do {
            let rec = OutboundAttemptRecorder()
            let env = makeHealthyEnv()
            let snap = LuLuAuditSnapshot.healthyMock(omitGroup: "ShipIt")
            let eval = CheckEngine.evaluateLuLuSnapshot(snap, config: baseConfig, requireDesktopRules: true, requireCLIRules: true)
            verify("S32", env: env, deps: makeDeps(env: env, recorder: rec, luluSnapshot: .healthyMock()), recorder: rec,
                   expectFailed: [], expectPassed: [1, 2, 3, 4, 5, 6, 7, 8, 9]) { _, _ in
                guard !eval.ok && eval.detail.contains("ShipIt") else {
                    return "evaluateLuLuSnapshot must fail when ShipIt Block rule is missing, got ok=\(eval.ok) detail=\(eval.detail)"
                }
                return nil
            }
        }

        // S33: Auto-lock new CLI binary in versions dir + Rogue Claude process detector (ShipIt / unguarded Desktop / unguarded CLI / zero false positives)
        clearCache()
        do {
            let rec = OutboundAttemptRecorder()
            let env = makeHealthyEnv()
            let mockVersionsDir = tempPaths.cachesDir.appendingPathComponent("mock-cli-versions", isDirectory: true)
            try? FileManager.default.createDirectory(at: mockVersionsDir, withIntermediateDirectories: true)
            let newBin = mockVersionsDir.appendingPathComponent("2.1.999")
            try? Data("#!/bin/sh\necho hi\n".utf8).write(to: newBin)
            _ = chmod(newBin.path, 0o755)

            let beforeLocked = ClaudeAppLock.isFileLocked(path: newBin.path)
            let relocked = ClaudeAppLock.lockUnlockedRegularFiles(inDirectory: mockVersionsDir.path)
            let afterLocked = ClaudeAppLock.isFileLocked(path: newBin.path)

            let home = "/Users/tester"
            let sampleTable: [ProcessGuard.ProcessTableEntry] = [
                .init(pid: 100, ppid: 1, args: "/Users/tester/Applications/Claude 安全启动.app/Contents/MacOS/claude-guard"),
                .init(pid: 200, ppid: 1, args: "/Applications/Claude.app/Contents/MacOS/Claude"),
                .init(pid: 201, ppid: 200, args: "/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper --type=renderer"),
                .init(pid: 202, ppid: 1, args: "/Applications/Claude.app/Contents/Frameworks/Squirrel.framework/Versions/A/Resources/ShipIt /tmp/update"),
                .init(pid: 300, ppid: 50, args: "/Users/tester/.local/share/claude/versions/2.1.336"),
                .init(pid: 301, ppid: 50, args: "/Users/tester/.local/share/claude/versions/2.1.336 --resume"),
                .init(pid: 400, ppid: 50, args: "/Users/tester/.local/bin/claude-haha"),
                .init(pid: 401, ppid: 50, args: "/usr/bin/grep claude /tmp/foo.log"),
                .init(pid: 402, ppid: 50, args: "/Users/tester/.local/bin/agy --mode=accept-edits")
            ]

            // Case A: no managed sessions -> Desktop(200,201), ShipIt(202), CLI(300,301) are ALL rogue; 100/400/401/402 are NOT touched
            let roguesIdle = ProcessGuard.detectRogueClaudeProcesses(
                table: sampleTable, managedDesktopPids: [], managedCLIPids: [], myPid: 100, homeDir: home
            )
            let idlePids = Set(roguesIdle.map(\.pid))

            // Case B: Desktop(200) + CLI(300) are managed -> only ShipIt(202) and unguarded CLI(301) are rogue!
            let roguesActive = ProcessGuard.detectRogueClaudeProcesses(
                table: sampleTable, managedDesktopPids: [200], managedCLIPids: [300], myPid: 100, homeDir: home
            )
            let activePids = Set(roguesActive.map(\.pid))

            verify("S33", env: env, deps: makeDeps(env: env, recorder: rec), recorder: rec,
                   expectFailed: [], expectPassed: [1, 2, 3, 4, 5, 6, 7, 8, 9]) { _, _ in
                guard !beforeLocked && afterLocked && relocked == [newBin.path] else {
                    return "auto-lock new CLI binary failed: before=\(beforeLocked) after=\(afterLocked) relocked=\(relocked)"
                }
                guard idlePids == Set([200, 201, 202, 300, 301]) else {
                    return "idle rogue pids mismatch: expected [200,201,202,300,301], got \(idlePids.sorted())"
                }
                guard activePids == Set([202, 301]) else {
                    return "active rogue pids mismatch: expected [202,301], got \(activePids.sorted())"
                }
                return nil
            }
        }

        print("==================================================")
        print("T2 总结: \(passedScenarios)/36 场景通过 | 失败数=\(failedScenarios.count)")
        for f in failedScenarios { print("  ! \(f)") }
        print("==================================================")
        return (passedScenarios == 36 && failedScenarios.isEmpty) ? 0 : 1
    }

    // MARK: - T3: Dual Watchdog Hot-Path, Monotonic Budget, IPMasker, Sanitize & 0600 (`--test-fast-watchdog`)

    static func runFastWatchdogTest() -> Int32 {
        let tempPaths: GuardPaths
        do {
            tempPaths = try GuardPaths.makeIsolatedTempRun(runId: "T3-\(UUID().uuidString.prefix(8))")
        } catch {
            print("[FAIL] temp dir error: \(error)")
            return 1
        }
        GuardPaths.writeProtectLivePaths = true
        GuardPaths.current = tempPaths
        GuardRuntime.shared.resetForTesting(policy: .strictLoopbackAllowlist)
        defer {
            GuardLogger.shared.flush()
            GuardPaths.cleanupTempRun(tempPaths)
            GuardPaths.current = .live
            GuardPaths.writeProtectLivePaths = false
            GuardRuntime.shared.policy = .live
        }

        print("==================================================")
        print("T3: 双守护热路径、单调预算、掩码、脱敏与 0600 落盘测试")
        print("==================================================")

        var failures: [String] = []
        func assertCheck(_ name: String, _ cond: Bool, _ detail: String = "") {
            if cond {
                print("  [PASS] \(name)")
            } else {
                failures.append("\(name): \(detail)")
                print("  [FAIL] \(name) — \(detail)")
            }
        }

        var cfg = GuardConfig()
        cfg.expectedIP = "203.0.113.209"
        cfg.expectedCountry = "JP"
        cfg.expectedProfileUID = "TEST_UID_001"
        cfg.expectedProfileName = "TestSub"
        cfg.requireGlobalMode = true
        cfg.requireLuLu = true

        // ① Dual watchdog hot-path: runFastLocalWatchdog + ProcessGuard.runZeroSubprocessFastCheck
        let slowCtrl = LoopbackSlowMockControllerServer()
        let proxyMock = LoopbackMockUpstreamServer()
        defer {
            slowCtrl.stop()
            proxyMock.stop()
        }

        do {
            let proxyPort = try proxyMock.start()
            _ = try slowCtrl.start()
            slowCtrl.configureHealthyGlobal(node: "JP-NODE-01")

            let baseEnv: ClashEnvironment = {
                var e = ClashEnvironment()
                e.coreRunning = true
                e.corePid = getpid()
                e.proxyPort = Int(proxyPort)
                e.controller = slowCtrl.controllerEndpoint
                e.controllerVerifiedLocal = true
                e.currentProfileUID = "TEST_UID_001"
                e.currentProfileName = "TestSub"
                e.luluInstalled = true
                e.luluAppRunning = true
                e.luluAppPid = getpid()
                e.luluExtensionRunning = true
                e.luluExtensionPid = getpid()
                e.mode = "global"
                e.tunEnabled = true
                e.subscriptionProxyNames = ["JP-NODE-01"]
                ClashDetector.resolveEffectiveRoute(env: &e, queryController: ShellHelper.fastQueryController)
                return e
            }()

            let sysProxiesOn: [String: Any] = [
                kSCPropNetProxiesHTTPEnable as String: 1,
                kSCPropNetProxiesHTTPSEnable as String: 1,
                kSCPropNetProxiesHTTPProxy as String: "127.0.0.1",
                kSCPropNetProxiesHTTPSProxy as String: "127.0.0.1",
                kSCPropNetProxiesHTTPPort as String: Int(proxyPort),
                kSCPropNetProxiesHTTPSPort as String: Int(proxyPort)
            ]
            let scutilOn = "HTTPEnable : 1\nHTTPProxy : 127.0.0.1\nHTTPPort : \(proxyPort)\nHTTPSEnable : 1\nHTTPSProxy : 127.0.0.1\nHTTPSPort : \(proxyPort)\n"
            let scutilOff = "HTTPEnable : 0\nHTTPSEnable : 0\n"

            func makeFastDeps(
                env: ClashEnvironment,
                sysOn: Bool = true,
                luluSnapshot: LuLuAuditSnapshot = .healthyMock()
            ) -> CheckDependencies {
                var d = CheckDependencies.live
                d.detectEnvironment = { _ in env }
                d.readScutilProxy = { CommandOutput(exitCode: 0, stdout: sysOn ? scutilOn : scutilOff, stderr: "", timedOut: false, elapsedMs: 1) }
                d.readIfconfig = { CommandOutput(exitCode: 0, stdout: "lo0:\n", stderr: "", timedOut: false, elapsedMs: 1) }
                d.readSystemProxiesDict = { sysOn ? sysProxiesOn : [kSCPropNetProxiesHTTPEnable as String: 0] }
                d.readLuLuAuditSnapshot = { _ in luluSnapshot }
                return d
            }

            let pg = ProcessGuard(sandboxMode: true, fixedGatePort: 0)

            // 1. Healthy
            let liveFast = CheckEngine.runFastLocalWatchdog(config: cfg, expectedNode: "JP-NODE-01", dependencies: makeFastDeps(env: baseEnv))
            let hotHealthy = pg.runZeroSubprocessFastCheck(config: cfg, env: baseEnv, expectedNode: "JP-NODE-01", dependencies: makeFastDeps(env: baseEnv))
            assertCheck("T3-1a healthy dual watchdog", liveFast.ok && hotHealthy == nil, "fast=\(liveFast) hot=\(hotHealthy ?? "nil")")

            // 2. mode == nil
            slowCtrl.configure(path: "/configs", body: #"{"tun":{"enable":true}}"#)
            var envNilMode = baseEnv; envNilMode.mode = nil
            let fNilMode = CheckEngine.runFastLocalWatchdog(config: cfg, expectedNode: "JP-NODE-01", dependencies: makeFastDeps(env: envNilMode))
            let hNilMode = pg.runZeroSubprocessFastCheck(config: cfg, env: baseEnv, expectedNode: "JP-NODE-01", dependencies: makeFastDeps(env: baseEnv))
            assertCheck("T3-1b mode==nil rejected", !fNilMode.ok && hNilMode != nil, "f=\(fNilMode) h=\(hNilMode ?? "nil")")

            // 3. selectedNode == nil
            slowCtrl.configureHealthyGlobal(node: "JP-NODE-01")
            slowCtrl.configure(path: "/proxies", body: #"{"proxies":{"GLOBAL":{"type":"Selector"}}}"#)
            var envNilNode = baseEnv
            ClashDetector.resolveEffectiveRoute(env: &envNilNode, proxiesMap: ["GLOBAL": ["type": "Selector"]])
            let fNilNode = CheckEngine.runFastLocalWatchdog(config: cfg, expectedNode: "JP-NODE-01", dependencies: makeFastDeps(env: envNilNode))
            let hNilNode = pg.runZeroSubprocessFastCheck(config: cfg, env: baseEnv, expectedNode: "JP-NODE-01", dependencies: makeFastDeps(env: baseEnv))
            assertCheck("T3-1c selectedNode==nil rejected", !fNilNode.ok && hNilNode != nil, "f=\(fNilNode) h=\(hNilNode ?? "nil")")

            // 4. Exit global mode (requireGlobalMode=true, mode=rule)
            slowCtrl.configure(path: "/configs", body: #"{"mode":"rule","tun":{"enable":true}}"#)
            slowCtrl.configure(path: "/proxies", body: #"{"proxies":{"GLOBAL":{"type":"Selector","now":"JP-NODE-01"},"JP-NODE-01":{"type":"Shadowsocks"}}}"#)
            slowCtrl.configure(path: "/rules", body: #"{"rules":[{"type":"MATCH","payload":"","proxy":"JP-NODE-01"}]}"#)
            var envRule = baseEnv; envRule.mode = "rule"
            let fExitGlobal = CheckEngine.runFastLocalWatchdog(config: cfg, expectedNode: "JP-NODE-01", dependencies: makeFastDeps(env: envRule))
            let hExitGlobal = pg.runZeroSubprocessFastCheck(config: cfg, env: baseEnv, expectedNode: "JP-NODE-01", dependencies: makeFastDeps(env: baseEnv))
            assertCheck("T3-1d exit global rejected", !fExitGlobal.ok && hExitGlobal != nil, "f=\(fExitGlobal) h=\(hExitGlobal ?? "nil")")

            // 5. direct mode & DIRECT node
            slowCtrl.configure(path: "/configs", body: #"{"mode":"direct","tun":{"enable":true}}"#)
            var envDirectMode = baseEnv; envDirectMode.mode = "direct"
            let fDirMode = CheckEngine.runFastLocalWatchdog(config: cfg, expectedNode: "JP-NODE-01", dependencies: makeFastDeps(env: envDirectMode))
            let hDirMode = pg.runZeroSubprocessFastCheck(config: cfg, env: baseEnv, expectedNode: "JP-NODE-01", dependencies: makeFastDeps(env: baseEnv))
            slowCtrl.configure(path: "/configs", body: #"{"mode":"global","tun":{"enable":true}}"#)
            slowCtrl.configure(path: "/proxies", body: #"{"proxies":{"GLOBAL":{"type":"Selector","now":"DIRECT"}}}"#)
            let hDirNode = pg.runZeroSubprocessFastCheck(config: cfg, env: baseEnv, expectedNode: "JP-NODE-01", dependencies: makeFastDeps(env: baseEnv))
            assertCheck("T3-1e direct/DIRECT rejected", !fDirMode.ok && hDirMode != nil && hDirNode != nil)

            // 6. System proxy off + TUN off
            slowCtrl.configure(path: "/configs", body: #"{"mode":"global","tun":{"enable":false}}"#)
            slowCtrl.configure(path: "/proxies", body: #"{"proxies":{"GLOBAL":{"type":"Selector","now":"JP-NODE-01"},"JP-NODE-01":{"type":"Shadowsocks"}}}"#)
            var envTunOff = baseEnv; envTunOff.tunEnabled = false
            let fSysOff = CheckEngine.runFastLocalWatchdog(config: cfg, expectedNode: "JP-NODE-01", dependencies: makeFastDeps(env: envTunOff, sysOn: false))
            let hSysOff = pg.runZeroSubprocessFastCheck(config: cfg, env: envTunOff, expectedNode: "JP-NODE-01", dependencies: makeFastDeps(env: envTunOff, sysOn: false))
            assertCheck("T3-1f system proxy + TUN off rejected", !fSysOff.ok && hSysOff != nil)

            // 7. LuLu dual switch (requireLuLu=true fails, requireLuLu=false passes)
            slowCtrl.configureHealthyGlobal(node: "JP-NODE-01")
            var envNoLuLu = baseEnv; envNoLuLu.luluAppRunning = false; envNoLuLu.luluAppPid = nil
            var cfgNoLuLu = cfg; cfgNoLuLu.requireLuLu = false
            let fLuLuOn = CheckEngine.runFastLocalWatchdog(config: cfg, expectedNode: "JP-NODE-01", dependencies: makeFastDeps(env: envNoLuLu))
            let hLuLuOn = pg.runZeroSubprocessFastCheck(config: cfg, env: envNoLuLu, expectedNode: "JP-NODE-01", dependencies: makeFastDeps(env: envNoLuLu))
            let fLuLuOff = CheckEngine.runFastLocalWatchdog(config: cfgNoLuLu, expectedNode: "JP-NODE-01", dependencies: makeFastDeps(env: envNoLuLu))
            let hLuLuOff = pg.runZeroSubprocessFastCheck(config: cfgNoLuLu, env: envNoLuLu, expectedNode: "JP-NODE-01", dependencies: makeFastDeps(env: envNoLuLu))
            assertCheck("T3-1g LuLu dual switch", !fLuLuOn.ok && hLuLuOn != nil && fLuLuOff.ok && hLuLuOff == nil)

            // 8. LuLu preferences tamper mid-session (disabled=true or allowLocalHost=true) -> both watchdogs fail-closed
            let snapDisabled = LuLuAuditSnapshot.healthyMock(disabled: true)
            let snapAllowLocal = LuLuAuditSnapshot.healthyMock(allowLocalHost: true)
            let fDis = CheckEngine.runFastLocalWatchdog(config: cfg, expectedNode: "JP-NODE-01", dependencies: makeFastDeps(env: baseEnv, luluSnapshot: snapDisabled))
            let hDis = pg.runZeroSubprocessFastCheck(config: cfg, env: baseEnv, expectedNode: "JP-NODE-01", dependencies: makeFastDeps(env: baseEnv, luluSnapshot: snapDisabled))
            let fLoc = CheckEngine.runFastLocalWatchdog(config: cfg, expectedNode: "JP-NODE-01", dependencies: makeFastDeps(env: baseEnv, luluSnapshot: snapAllowLocal))
            let hLoc = pg.runZeroSubprocessFastCheck(config: cfg, env: baseEnv, expectedNode: "JP-NODE-01", dependencies: makeFastDeps(env: baseEnv, luluSnapshot: snapAllowLocal))
            assertCheck("T3-1h LuLu disabled & allowLocalHost=true rejected mid-session", !fDis.ok && hDis != nil && !fLoc.ok && hLoc != nil)

            // ② Non-blocking MonotonicDeadline timeout & shared budget across /configs + /proxies + /rules
            slowCtrl.configureHealthyGlobal(node: "JP-NODE-01", hangSeconds: 3.0)
            let t0 = DispatchTime.now().uptimeNanoseconds
            let timeoutData = ShellHelper.fastQueryController(
                endpoint: slowCtrl.controllerEndpoint,
                path: "/configs",
                deadline: MonotonicDeadline(timeoutMs: 250)
            )
            let dtMs = Int((DispatchTime.now().uptimeNanoseconds - t0) / 1_000_000)
            assertCheck("T3-2a non-blocking recv monotonic timeout", timeoutData == nil && dtMs < 1000, "dt=\(dtMs)ms")

            // Shared budget across /configs (300ms) + /proxies (300ms) + /rules (300ms) > 700ms budget -> MUST fail & never inherit old node
            var cfgRule = cfg; cfgRule.requireGlobalMode = false
            slowCtrl.configure(path: "/configs", body: #"{"mode":"rule","tun":{"enable":true}}"#, delayMs: 300)
            slowCtrl.configure(path: "/proxies", body: #"{"proxies":{"JP-NODE-01":{"type":"Shadowsocks"}}}"#, delayMs: 300)
            slowCtrl.configure(path: "/rules", body: #"{"rules":[{"type":"MATCH","payload":"","proxy":"JP-NODE-01"}]}"#, delayMs: 300)
            let tBudget0 = DispatchTime.now().uptimeNanoseconds
            let sharedViolation = pg.runZeroSubprocessFastCheck(
                config: cfgRule,
                env: baseEnv,
                expectedNode: "JP-NODE-01",
                deadline: MonotonicDeadline(timeoutMs: 700),
                dependencies: makeFastDeps(env: baseEnv)
            )
            let dtBudgetMs = Int((DispatchTime.now().uptimeNanoseconds - tBudget0) / 1_000_000)
            assertCheck("T3-2b shared monotonic budget fails closed (no stale node)", sharedViolation != nil && dtBudgetMs < 1200, "dt=\(dtBudgetMs)ms violation=\(sharedViolation ?? "nil")")
        } catch {
            assertCheck("T3 mock setup", false, "\(error)")
        }

        // ③ IPMasker verification
        let maskTests: [(input: String, expected: String)] = [
            ("203.0.113.209", "***.***.113.209"),
            ("203.0.113.0/24", "***.***.113.0/24"),
            ("127.0.0.1:7897 10.0.0.1 192.168.1.5 172.16.0.9", "127.0.0.1:7897 10.0.0.1 192.168.1.5 172.16.0.9"),
            ("2606:4700:4700::1111", "****:****:4700::1111"),
            ("2001:db8::1/48", "****:****::1/48"),
            ("fe80::1%en0 ::1 fc00::1 fd12:3456::1", "fe80::1%en0 ::1 fc00::1 fd12:3456::1"),
            ("时间 12:18:24 正常", "时间 12:18:24 正常")
        ]
        var maskAllOK = true
        for (inp, exp) in maskTests {
            let got = IPMasker.maskPublicIPs(inp)
            if got != exp {
                maskAllOK = false
                failures.append("IPMasker('\(inp)'): got '\(got)' expected '\(exp)'")
            }
        }
        assertCheck("T3-3 IPMasker IPv4/IPv6/local/timestamp", maskAllOK)

        // ④ GuardLogger.sanitize across credential classes, URL userinfo, public IPs, and home path
        let credSamples: [(label: String, raw: String, secret: String)] = [
            ("url-userinfo", "fetch https://alice:SUPER_PASS_000@sub.example.com/sub", "SUPER_PASS_000"),
            ("url-query", "fetch https://sub.example.com/api?token=SUB_SECRET_111&flag=1", "SUB_SECRET_111"),
            ("auth-bearer", "Header Authorization: Bearer BEARER_HEADER_222 ok", "BEARER_HEADER_222"),
            ("auth-basic", "Header Authorization: Basic QVVUSF9CQVNJQ18zMzM= ok", "QVVUSF9CQVNJQ18zMzM="),
            ("standalone-bearer", "Sent Bearer STANDALONE_BEARER_444 done", "STANDALONE_BEARER_444"),
            ("standalone-basic", "Sent Basic U1RBTkRBTE9ORV81NTU= done", "U1RBTkRBTE9ORV81NTU="),
            ("key-secret", "clash secret: CLASH_SECRET_666 password=MY_PASS_667", "CLASH_SECRET_666"),
            ("apikey-cookie", "api_key=SK_TEST_777 cookie: SESSION_COOKIE_778", "SESSION_COOKIE_778")
        ]
        var sanitizeOK = true
        for sample in credSamples {
            let clean = GuardLogger.sanitize(sample.raw)
            if !clean.contains("***REDACTED***") || clean.contains(sample.secret) {
                sanitizeOK = false
                failures.append("sanitize[\(sample.label)] failed: \(clean)")
            }
        }
        let homePath = FileManager.default.homeDirectoryForCurrentUser.path
        let ipAndHomeRaw = "出口=203.0.113.209 门禁=127.0.0.1:17897 目录=\(homePath)/projects/demo"
        let ipAndHomeClean = GuardLogger.sanitize(ipAndHomeRaw)
        if ipAndHomeClean.contains("203.0.113.209")
            || !ipAndHomeClean.contains("***.***.113.209")
            || !ipAndHomeClean.contains("127.0.0.1:17897")
            || ipAndHomeClean.contains(homePath)
            || !ipAndHomeClean.contains("~/projects/demo") {
            sanitizeOK = false
            failures.append("sanitize[ip+home] failed: \(ipAndHomeClean)")
        }
        assertCheck("T3-4 GuardLogger.sanitize credentials + public IP + home path", sanitizeOK)

        // ⑤ Atomic 0600 write + log 0600 + live path write-protection
        do {
            try cfg.saveThrowing(to: tempPaths)
            var cfgStat = stat()
            let cfgStatOK = (stat(tempPaths.configURL.path, &cfgStat) == 0) && ((cfgStat.st_mode & 0o777) == 0o600)

            GuardLogger.shared.info("T3 0600 log probe")
            GuardLogger.shared.flush()
            var logStat = stat()
            let logStatOK = (stat(tempPaths.logURL.path, &logStat) == 0) && ((logStat.st_mode & 0o777) == 0o600)

            var liveBlocked = false
            do {
                try cfg.saveThrowing(to: .live)
            } catch let err as SecureFileWriter.WriteError {
                if case .writeProtected = err { liveBlocked = true }
            } catch {}

            assertCheck("T3-5 atomic 0600 config & log + live write-protection", cfgStatOK && logStatOK && liveBlocked,
                        "cfg0600=\(cfgStatOK) log0600=\(logStatOK) liveBlocked=\(liveBlocked)")
        } catch {
            assertCheck("T3-5 atomic 0600 write", false, "\(error)")
        }

        print("==================================================")
        print("T3 总结: 失败数=\(failures.count)")
        print("==================================================")
        return failures.isEmpty ? 0 : 1
    }

    // MARK: - T4: Gate Cutoff, 3-State Cancel Recovery, Dual Upstream Auth & Default-Deny Subprocess (`--test-gate-cutoff`)

    static func runGateCutoffTest() -> Int32 {
        let tempPaths: GuardPaths
        do {
            tempPaths = try GuardPaths.makeIsolatedTempRun(runId: "T4-\(UUID().uuidString.prefix(8))")
        } catch {
            print("[FAIL] temp dir error: \(error)")
            return 1
        }
        GuardPaths.writeProtectLivePaths = true
        GuardPaths.current = tempPaths
        GuardRuntime.shared.resetForTesting(policy: .strictLoopbackAllowlist)
        defer {
            ShellHelper.resetProcessLauncher()
            GuardLogger.shared.flush()
            GuardPaths.cleanupTempRun(tempPaths)
            GuardPaths.current = .live
            GuardPaths.writeProtectLivePaths = false
            GuardRuntime.shared.policy = .live
        }

        print("==================================================")
        print("T4: 门禁断流、三态取消恢复、双层上游与默认拒绝子进程测试")
        print("==================================================")

        var failures: [String] = []
        func assertCheck(_ name: String, _ cond: Bool, _ detail: String = "") {
            if cond {
                print("  [PASS] \(name)")
            } else {
                failures.append("\(name): \(detail)")
                print("  [FAIL] \(name) — \(detail)")
            }
        }

        let upstream = LoopbackMockUpstreamServer()
        defer { upstream.stop() }
        let upstreamPort: UInt16
        do {
            upstreamPort = try upstream.start()
        } catch {
            print("[FAIL] mock upstream start failed: \(error)")
            return 1
        }

        // ① & ② Bidirectional relay + immediate cutoff + EOF/RST + 0 AFTER-SHUT + ECONNREFUSED
        do {
            let gatePort = allocateFreeTestPortExcluding17897()
            let gate = LocalGateProxy(listenPort: gatePort, ownerEpoch: 1)
            let openRes = gate.openGate(upstreamPort: Int(upstreamPort))
            guard case .success = openRes else {
                assertCheck("T4-1 openGate", false, "\(openRes)")
                return 1
            }

            let conn = connectLoopbackTCP(port: gatePort)
            assertCheck("T4-1a client connect through gate", conn.fd >= 0, "errno=\(conn.err)")
            if conn.fd >= 0 {
                defer { _ = close(conn.fd) }
                let sent = sendLine(fd: conn.fd, "BEFORE-SHUT")
                let reply = recvLine(fd: conn.fd)
                assertCheck("T4-1b bidirectional relay ACK:BEFORE-SHUT", sent && reply.line == "ACK:BEFORE-SHUT", "reply=\(reply)")

                let cutoff = gate.initiateImmediateCutoff(waitForProbes: false)
                let cancelledOK = cutoff.waitForListenerCancelled(timeoutMs: 2000)

                // Client attempts sending AFTER-SHUT-<uuid> and must see EOF/reset
                let marker = "AFTER-SHUT-\(UUID().uuidString)"
                _ = sendLine(fd: conn.fd, marker)
                let afterRecv = recvLine(fd: conn.fd, timeoutMs: 800)
                let upstreamSawAfter = upstream.receivedMessages.contains { $0.contains(marker) }

                let newConn = connectLoopbackTCP(port: gatePort)
                if newConn.fd >= 0 { _ = close(newConn.fd) }
                let refused = (newConn.fd < 0 && newConn.err == ECONNREFUSED)

                assertCheck("T4-2 cutoff EOF/RST + 0 AFTER-SHUT + ECONNREFUSED",
                            cancelledOK && afterRecv.eofOrReset && !upstreamSawAfter && refused,
                            "cancelled=\(cancelledOK) eof=\(afterRecv.eofOrReset) sawAfter=\(upstreamSawAfter) newConnErr=\(newConn.err)")
            }
        }

        // ③ Exclusive bind on P2: gateB fails while gateA keeps forwarding
        do {
            let p2 = allocateFreeTestPortExcluding17897()
            let gateA = LocalGateProxy(listenPort: p2, ownerEpoch: 1)
            let gateB = LocalGateProxy(listenPort: p2, ownerEpoch: 2)
            let resA = gateA.openGate(upstreamPort: Int(upstreamPort))
            let resB = gateB.openGate(upstreamPort: Int(upstreamPort))
            defer {
                let h = gateA.initiateImmediateCutoff(waitForProbes: false)
                _ = h.waitForListenerCancelled(timeoutMs: 2000)
            }
            var aWorks = false
            let c = connectLoopbackTCP(port: p2)
            if c.fd >= 0 {
                defer { _ = close(c.fd) }
                if sendLine(fd: c.fd, "GATEA-ALIVE") {
                    aWorks = (recvLine(fd: c.fd).line == "ACK:GATEA-ALIVE")
                }
            }
            let okA: Bool = { if case .success = resA { return true }; return false }()
            let failB: Bool = { if case .failure = resB { return true }; return false }()
            assertCheck("T4-3 exclusive bind on P2", okA && failB && aWorks)
        }

        // ④ Three-state cancel recovery: T4-cancel-timely, T4-cancel-late, T4-cancel-stuck
        do {
            // T4-cancel-timely
            let pTimely = allocateFreeTestPortExcluding17897()
            let g1 = LocalGateProxy(listenPort: pTimely, ownerEpoch: 1)
            let r1 = g1.openGate(upstreamPort: Int(upstreamPort))
            let c1 = g1.initiateImmediateCutoff(waitForProbes: false)
            let w1 = c1.waitForListenerCancelled(timeoutMs: 2000)
            let g2 = LocalGateProxy(listenPort: pTimely, ownerEpoch: 2)
            let r2 = g2.openGate(upstreamPort: Int(upstreamPort))
            let c2 = g2.initiateImmediateCutoff(waitForProbes: false)
            _ = c2.waitForListenerCancelled(timeoutMs: 2000)
            let ok1: Bool = { if case .success = r1 { return true }; return false }()
            let ok2: Bool = { if case .success = r2 { return true }; return false }()
            assertCheck("T4-cancel-timely", ok1 && w1 && ok2)

            // T4-cancel-late (including spoofed stale Epoch 1 callback NOT clearing Epoch 2 lease!)
            let pLate = allocateFreeTestPortExcluding17897()
            let holdSem1 = DispatchSemaphore(value: 0)
            let gl1 = LocalGateProxy(listenPort: pLate, ownerEpoch: 1)
            gl1.testHoldListenerCancelSemaphore = holdSem1
            let rl1 = gl1.openGate(upstreamPort: Int(upstreamPort))
            let cl1 = gl1.initiateImmediateCutoff(waitForProbes: false)
            let timedOutFirst = !cl1.waitForListenerCancelled(timeoutMs: 200)

            // During timeout, rebind MUST be rejected by PortReleaseLease
            let glBlocked = LocalGateProxy(listenPort: pLate, ownerEpoch: 2)
            let rebindDuringTimeoutBlocked: Bool = {
                if case .failure = glBlocked.openGate(upstreamPort: Int(upstreamPort)) { return true }
                return false
            }()

            // Release delayed `.cancelled` -> lease cleared -> Epoch 2 rebind succeeds!
            holdSem1.signal()
            let lateConfirmed = cl1.waitForListenerCancelled(timeoutMs: 2000)
            let holdSem2 = DispatchSemaphore(value: 0)
            let gl2 = LocalGateProxy(listenPort: pLate, ownerEpoch: 2)
            gl2.testHoldListenerCancelSemaphore = holdSem2
            let rl2 = gl2.openGate(upstreamPort: Int(upstreamPort))
            let okL1: Bool = { if case .success = rl1 { return true }; return false }()
            let okL2: Bool = { if case .success = rl2 { return true }; return false }()

            // Initiate cutoff on Epoch 2 (held), then inject spoofed stale Epoch 1 completion
            let cl2 = gl2.initiateImmediateCutoff(waitForProbes: false)
            let spoofRejected = !GuardRuntime.shared.completeListenerRelease(
                port: pLate,
                ownerEpoch: 1,
                gateInstanceId: gl1.gateInstanceId
            )
            let stillLockedAfterSpoof = !GuardRuntime.shared.canBindPort(pLate)
            holdSem2.signal()
            let ep2Confirmed = cl2.waitForListenerCancelled(timeoutMs: 2000)
            assertCheck("T4-cancel-late + ownership spoof protection",
                        okL1 && timedOutFirst && rebindDuringTimeoutBlocked && lateConfirmed && okL2 && spoofRejected && stillLockedAfterSpoof && ep2Confirmed,
                        "to=\(timedOutFirst) blk=\(rebindDuringTimeoutBlocked) late=\(lateConfirmed) ok2=\(okL2) spoofRej=\(spoofRejected) locked=\(stillLockedAfterSpoof)")

            // T4-cancel-stuck
            let pStuck = allocateFreeTestPortExcluding17897()
            let gStuck = LocalGateProxy(listenPort: pStuck, ownerEpoch: 1)
            gStuck.testSuppressListenerCancelRelease = true
            let rStuck = gStuck.openGate(upstreamPort: Int(upstreamPort))
            let cStuck = gStuck.initiateImmediateCutoff(waitForProbes: false)
            let stuckTimedOut = !cStuck.waitForListenerCancelled(timeoutMs: 200)
            let gRetry = LocalGateProxy(listenPort: pStuck, ownerEpoch: 2)
            let stuckRebindRejected: Bool = {
                if case .failure = gRetry.openGate(upstreamPort: Int(upstreamPort)) { return true }
                return false
            }()
            // Other ports remain usable
            let otherPort = allocateFreeTestPortExcluding17897()
            let gOther = LocalGateProxy(listenPort: otherPort, ownerEpoch: 2)
            let otherOK: Bool = {
                if case .success = gOther.openGate(upstreamPort: Int(upstreamPort)) { return true }
                return false
            }()
            _ = gOther.initiateImmediateCutoff(waitForProbes: false).waitForListenerCancelled(timeoutMs: 1000)
            let okStuck: Bool = { if case .success = rStuck { return true }; return false }()
            assertCheck("T4-cancel-stuck", okStuck && stuckTimedOut && stuckRebindRejected && otherOK,
                        "okStuck=\(okStuck) timedOut=\(stuckTimedOut) rebindRej=\(stuckRebindRejected) otherOK=\(otherOK) pStuck=\(pStuck) otherPort=\(otherPort)")
        }

        // ⑤ Dual-layer upstream authorization: T4-neg-1 & T4-neg-2
        do {
            // T4-neg-1: unauthorized upstream port 65431 blocked at openGate entry, 0 upstream connections created
            var factoryCount1 = 0
            let pNeg1 = allocateFreeTestPortExcluding17897()
            let gNeg1 = LocalGateProxy(listenPort: pNeg1, ownerEpoch: 1)
            gNeg1.upstreamConnectorFactory = { port in
                factoryCount1 += 1
                return NWConnection(host: .ipv4(.loopback), port: port, using: .tcp)
            }
            let rNeg1 = gNeg1.openGate(upstreamPort: 65431)
            let neg1Failed: Bool = { if case .failure = rNeg1 { return true }; return false }()
            assertCheck("T4-neg-1 openGate(65431) entry deny", neg1Failed && factoryCount1 == 0)

            // T4-neg-2: open valid gate -> revoke upstream auth -> client hits handleIncoming -> deniedCount >= 1 & factoryCount == 0
            var factoryCount2 = 0
            let pNeg2 = allocateFreeTestPortExcluding17897()
            let gNeg2 = LocalGateProxy(listenPort: pNeg2, ownerEpoch: 1)
            gNeg2.upstreamConnectorFactory = { port in
                factoryCount2 += 1
                return NWConnection(host: .ipv4(.loopback), port: port, using: .tcp)
            }
            let rNeg2 = gNeg2.openGate(upstreamPort: Int(upstreamPort))
            defer {
                _ = gNeg2.initiateImmediateCutoff(waitForProbes: false).waitForListenerCancelled(timeoutMs: 1000)
                _ = GuardRuntime.shared.publishConnectTarget(host: "127.0.0.1", port: Int(upstreamPort), proto: .tcp)
            }
            let neg2Opened: Bool = { if case .success = rNeg2 { return true }; return false }()
            GuardRuntime.shared.revokeConnectTarget(host: "127.0.0.1", port: Int(upstreamPort), proto: .tcp)
            let c2 = connectLoopbackTCP(port: pNeg2)
            if c2.fd >= 0 {
                _ = sendLine(fd: c2.fd, "SHOULD-DENY")
                _ = recvLine(fd: c2.fd, timeoutMs: 500)
                _ = close(c2.fd)
            }
            usleep(100_000)
            assertCheck("T4-neg-2 handleIncoming deny after upstream revoke",
                        neg2Opened && gNeg2.handleIncomingDeniedCount >= 1 && factoryCount2 == 0,
                        "denied=\(gNeg2.handleIncomingDeniedCount) factory=\(factoryCount2)")
        }

        // ⑥ T4-subprocess-default-deny: 4 categories with processLauncher spy == 0
        do {
            var spyProcessSpawnCount = 0
            let spyLock = NSLock()
            ShellHelper.processLauncher = { _, _, _, _, _, _, _ in
                spyLock.lock()
                spyProcessSpawnCount += 1
                spyLock.unlock()
                return CommandOutput(exitCode: 0, stdout: "", stderr: "", timedOut: false, elapsedMs: 0)
            }
            defer { ShellHelper.resetProcessLauncher() }

            // Re-publish upstream mock so authorized port exists for tamper-mismatch check
            _ = GuardRuntime.shared.publishConnectTarget(host: "127.0.0.1", port: Int(upstreamPort), proto: .tcp)

            // (a) Unknown programs
            let rUnk1 = ShellHelper.run(executable: "/usr/bin/id", arguments: [])
            let rUnk2 = ShellHelper.run(executable: "/bin/ls", arguments: ["/"])

            // (b) Interpreter wrappers (raw + forged AuthorizedSubprocessRequest)
            let rZsh = ShellHelper.run(executable: "/bin/zsh", arguments: ["-c", "echo hi"])
            let rSh = ShellHelper.run(executable: "/bin/sh", arguments: ["-c", "echo hi"])
            let rPy = ShellHelper.run(executable: "/usr/bin/python3", arguments: ["-c", "print(1)"])
            let rEnv = ShellHelper.run(executable: "/usr/bin/env", arguments: ["curl", "https://example.com"])
            let rOsa = ShellHelper.run(executable: "/usr/bin/osascript", arguments: ["-e", "return 1"])
            let forgedInterp = AuthorizedSubprocessRequest.unsafeForTamperTest(
                executable: "/usr/bin/python3",
                arguments: ["-c", "import socket"],
                category: .localReadOnlyMetadata,
                expectedEndpoint: nil
            )
            let rForgedInterp = ShellHelper.run(authorized: forgedInterp)

            // (c) Unauthorized / 17897 dig, curl, direct IPv6 probe
            let rCurl17897 = ShellHelper.curlViaProxy(url: "https://claude.ai/cdn-cgi/trace", proxyPort: 17897, timeoutSeconds: 2, retries: 0)
            let rCurlUnauth = ShellHelper.curlViaProxy(url: "https://claude.ai/cdn-cgi/trace", proxyPort: 65430, timeoutSeconds: 2, retries: 0)
            let rDig17897 = ShellHelper.digQuery(host: "127.0.0.1", port: 17897, proto: .udp, recordType: "TXT", domain: "whoami.ds.akahelp.net")
            let rDigUnauth = ShellHelper.digQuery(host: "8.8.8.8", port: 53, proto: .udp, recordType: "TXT", domain: "whoami.ds.akahelp.net")
            let rDirectV6 = ShellHelper.probeDirectIPv6Literal(timeoutSeconds: 2)

            // (d) Tampered/mismatched AuthorizedSubprocessRequest (authorized endpoint != actual CLI args)
            let tamperedCurl = AuthorizedSubprocessRequest.unsafeForTamperTest(
                executable: "/usr/bin/curl",
                arguments: ["--disable", "--proxy", "http://127.0.0.1:65431", "--noproxy", "", "--max-redirs", "0", "https://claude.ai"],
                category: .loopbackNetworkProbe(.curlProxy),
                expectedEndpoint: AuthorizedEndpoint(host: "127.0.0.1", port: Int(upstreamPort), proto: .tcp)
            )
            let rTamperCurl = ShellHelper.run(authorized: tamperedCurl)

            let tamperedDig = AuthorizedSubprocessRequest.unsafeForTamperTest(
                executable: "/usr/bin/dig",
                arguments: ["+short", "-p", "53", "@8.8.8.8", "TXT", "whoami.ds.akahelp.net"],
                category: .loopbackNetworkProbe(.dig),
                expectedEndpoint: AuthorizedEndpoint(host: "127.0.0.1", port: Int(upstreamPort), proto: .udp)
            )
            let rTamperDig = ShellHelper.run(authorized: tamperedDig)

            let tamperedClient = AuthorizedSubprocessRequest.unsafeForTamperTest(
                executable: GuardRuntime.selfExecutablePath,
                arguments: ["--internal-sandbox-client", "127.0.0.1", "17897"],
                category: .loopbackTestClient(gatePort: Int(upstreamPort)),
                expectedEndpoint: AuthorizedEndpoint(host: "127.0.0.1", port: Int(upstreamPort), proto: .tcp)
            )
            let rTamperClient = ShellHelper.run(authorized: tamperedClient)

            let allCodes = [
                rUnk1, rUnk2, rZsh, rSh, rPy, rEnv, rOsa, rForgedInterp,
                rCurl17897, rCurlUnauth, rDig17897, rDigUnauth, rDirectV6,
                rTamperCurl, rTamperDig, rTamperClient
            ].map(\.exitCode)
            let allDenied = allCodes.allSatisfy { $0 == -3 }
            spyLock.lock()
            let spawns = spyProcessSpawnCount
            spyLock.unlock()

            assertCheck("T4-subprocess-default-deny (4 classes, spyProcessSpawnCount == 0)",
                        allDenied && spawns == 0,
                        "codes=\(allCodes) spySpawns=\(spawns)")
        }

        print("==================================================")
        print("T4 总结: 失败数=\(failures.count)")
        print("==================================================")
        return failures.isEmpty ? 0 : 1
    }

    // MARK: - T5: Production ProcessGuard Full State Machine, Atomic Permits, Joint Release & Slow I/O (`--test-lifecycle`)

    final class SandboxClientHarness {
        let owner: SandboxChildOwner
        let inPipe: Pipe
        let outPipe: Pipe
        private let lock = NSLock()
        private var lines: [String] = []
        private let lineSem = DispatchSemaphore(value: 0)

        init(gatePort: UInt16, mode: String = "hold") throws {
            guard let req = AuthorizedSubprocessRequest.loopbackTestClient(gatePort: Int(gatePort), extraArgs: ["--mode", mode]) else {
                throw NSError(domain: "SandboxClientHarness", code: 1, userInfo: [NSLocalizedDescriptionKey: "Failed to authorize loopbackTestClient"])
            }
            if case .failure(let denyErr) = ShellHelper.validateAuthorizedRequest(req) {
                throw NSError(domain: "SandboxClientHarness", code: 2, userInfo: [NSLocalizedDescriptionKey: denyErr.message])
            }
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: req.executable)
            proc.arguments = req.arguments
            self.inPipe = Pipe()
            self.outPipe = Pipe()
            proc.standardInput = inPipe
            proc.standardOutput = outPipe
            proc.standardError = FileHandle.nullDevice
            try proc.run()
            self.owner = SandboxChildOwner(process: proc, label: "sandbox-client(\(mode))")

            let readHandle = outPipe.fileHandleForReading
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                var buf = Data()
                while true {
                    let chunk = readHandle.availableData
                    if chunk.isEmpty { break }
                    buf.append(chunk)
                    while let nl = buf.firstIndex(of: 0x0A) {
                        let s = String(data: buf[..<nl], encoding: .utf8) ?? ""
                        buf.removeSubrange(...nl)
                        self?.appendLine(s)
                    }
                }
            }
        }

        private func appendLine(_ s: String) {
            lock.lock()
            lines.append(s)
            lock.unlock()
            lineSem.signal()
        }

        func sendCommand(_ text: String) {
            if let data = (text + "\n").data(using: .utf8) {
                try? inPipe.fileHandleForWriting.write(contentsOf: data)
            }
        }

        func waitForLine(matching pred: (String) -> Bool, timeoutMs: Int = 2000) -> String? {
            let deadline = MonotonicDeadline(timeoutMs: timeoutMs)
            while !deadline.isExpired {
                lock.lock()
                if let idx = lines.firstIndex(where: pred) {
                    let found = lines.remove(at: idx)
                    lock.unlock()
                    return found
                }
                lock.unlock()
                _ = lineSem.wait(timeout: .now() + .milliseconds(min(50, max(1, deadline.remainingMs))))
            }
            return nil
        }

        func closePipes() {
            try? inPipe.fileHandleForWriting.close()
        }
    }

    static func runLifecycleTest() -> Int32 {
        let tempPaths: GuardPaths
        do {
            tempPaths = try GuardPaths.makeIsolatedTempRun(runId: "T5-\(UUID().uuidString.prefix(8))")
        } catch {
            print("[FAIL] temp dir error: \(error)")
            return 1
        }
        GuardPaths.writeProtectLivePaths = true
        GuardPaths.current = tempPaths
        GuardRuntime.shared.resetForTesting(policy: .strictLoopbackAllowlist)
        defer {
            ShellHelper.resetProcessLauncher()
            GuardLogger.shared.flush()
            GuardPaths.cleanupTempRun(tempPaths)
            GuardPaths.current = .live
            GuardPaths.writeProtectLivePaths = false
            GuardRuntime.shared.policy = .live
        }

        print("==================================================")
        print("T5: 生产 ProcessGuard 全状态机、原子许可/联合释放与慢 I/O 测试")
        print("==================================================")

        var failures: [String] = []
        func assertCheck(_ name: String, _ cond: Bool, _ detail: String = "") {
            if cond {
                print("  [PASS] \(name)")
            } else {
                failures.append("\(name): \(detail)")
                print("  [FAIL] \(name) — \(detail)")
            }
        }

        let upstream = LoopbackMockUpstreamServer()
        let ctrl = LoopbackSlowMockControllerServer()
        defer {
            upstream.stop()
            ctrl.stop()
        }
        let upstreamPort: UInt16
        do {
            upstreamPort = try upstream.start()
            _ = try ctrl.start()
            ctrl.configureHealthyGlobal(node: "SANDBOX-JP-01")
        } catch {
            print("[FAIL] mock setup failed: \(error)")
            return 1
        }

        var cfg = GuardConfig()
        cfg.expectedIP = "203.0.113.209"
        cfg.expectedCountry = "JP"
        cfg.expectedProfileUID = "TEST_UID_001"
        cfg.expectedProfileName = "TestSub"
        cfg.requireGlobalMode = true
        cfg.requireLuLu = false

        func makeSandboxEnv(proxyPort: UInt16 = upstreamPort, controller: ControllerEndpoint = ctrl.controllerEndpoint) -> ClashEnvironment {
            var e = ClashEnvironment()
            e.coreRunning = true
            e.corePid = getpid()
            e.proxyPort = Int(proxyPort)
            e.controller = controller
            e.controllerVerifiedLocal = true
            e.mode = "global"
            e.tunEnabled = true
            e.selectedNode = "SANDBOX-JP-01"
            e.effectiveRouteGroup = "GLOBAL"
            e.subscriptionProxyNames = ["SANDBOX-JP-01"]
            e.businessRouteStatus = .verified(leafNode: "SANDBOX-JP-01", routeGroup: "GLOBAL", dialerProxy: nil)
            return e
        }

        // ① T5a: Dual sessions parallel traffic, closeSession(s1, sync: true) reaps s1 while s2 keeps streaming
        do {
            let pg = ProcessGuard(sandboxMode: true, fixedGatePort: 0)
            var harnesses: [SandboxClientHarness] = []
            let hLock = NSLock()
            pg.sandboxClientLauncher = { _, gatePort, _ in
                do {
                    let h = try SandboxClientHarness(gatePort: gatePort, mode: "hold")
                    hLock.lock(); harnesses.append(h); hLock.unlock()
                    return .success(h.owner)
                } catch {
                    return .failure(error)
                }
            }
            let env = makeSandboxEnv()
            let r1 = pg.launch(target: .cliTerminal, config: cfg, env: env)
            let r2 = pg.launch(target: .cliTerminal, config: cfg, env: env)
            if case .success(let s1) = r1, case .success(_) = r2, harnesses.count == 2 {
                let c1OK = harnesses[0].waitForLine(matching: { $0 == "CONNECTED" }) != nil
                let c2OK = harnesses[1].waitForLine(matching: { $0 == "CONNECTED" }) != nil
                harnesses[0].sendCommand("S1-HELLO")
                harnesses[1].sendCommand("S2-HELLO-1")
                let a1 = harnesses[0].waitForLine(matching: { $0 == "RX:ACK:S1-HELLO" }) != nil
                let a2 = harnesses[1].waitForLine(matching: { $0 == "RX:ACK:S2-HELLO-1" }) != nil

                let closeRep = pg.closeSession(id: s1.id, sync: true)
                let s1Dead = harnesses[0].owner.isTerminated
                harnesses[1].sendCommand("S2-STILL-ALIVE")
                let s2Continues = harnesses[1].waitForLine(matching: { $0 == "RX:ACK:S2-STILL-ALIVE" }) != nil
                let shutRep = pg.safeShutdown(sync: true)
                assertCheck("T5a dual sessions closeSession(s1) keeps s2 streaming",
                            c1OK && c2OK && a1 && a2 && (closeRep?.clientsReaped == true) && s1Dead && s2Continues && (shutRep?.allSucceeded == true))
            } else {
                _ = pg.safeShutdown(sync: true)
                assertCheck("T5a launch dual sessions", false, "r1=\(r1) r2=\(r2)")
            }
        }

        // ② T5b: handleWatchdogViolation: gate_slammed < process_kill_started, TeardownReport all true, ECONNREFUSED, callback on main
        do {
            let pg = ProcessGuard(sandboxMode: true, fixedGatePort: 0)
            var gateSlammedNs: UInt64 = 0
            var killStartedNs: UInt64 = 0
            var alertReceived: String? = nil
            let timeLock = NSLock()

            pg.onGateSlammedHook = {
                timeLock.lock()
                if gateSlammedNs == 0 { gateSlammedNs = DispatchTime.now().uptimeNanoseconds }
                timeLock.unlock()
            }
            pg.onProcessKillStartedHook = {
                timeLock.lock()
                if killStartedNs == 0 { killStartedNs = DispatchTime.now().uptimeNanoseconds }
                timeLock.unlock()
            }
            pg.onWatchdogAlertAndKilled = { reason in
                alertReceived = reason
            }

            var harness: SandboxClientHarness?
            pg.sandboxClientLauncher = { _, gatePort, _ in
                do {
                    let h = try SandboxClientHarness(gatePort: gatePort, mode: "hold")
                    harness = h
                    return .success(h.owner)
                } catch { return .failure(error) }
            }

            let res = pg.launch(target: .cliTerminal, config: cfg, env: makeSandboxEnv())
            let gatePort = pg.activeGatePort ?? 0
            let connected = harness?.waitForLine(matching: { $0 == "CONNECTED" }) != nil
            let report = pg.triggerWatchdogViolationForTest(reason: "T5b synthetic violation", waitForTeardown: true)
            pumpMainRunLoop(milliseconds: 120)

            let cAfter = connectLoopbackTCP(port: gatePort)
            if cAfter.fd >= 0 { _ = close(cAfter.fd) }
            let refused = (cAfter.fd < 0 && cAfter.err == ECONNREFUSED)

            let launched: Bool = { if case .success = res { return true }; return false }()
            assertCheck("T5b violation ordering + TeardownReport + ECONNREFUSED + alert callback",
                        launched && connected && gateSlammedNs > 0 && killStartedNs > gateSlammedNs
                        && (report?.allSucceeded == true) && refused && alertReceived == "T5b synthetic violation",
                        "slammed=\(gateSlammedNs) kill=\(killStartedNs) rep=\(String(describing: report)) err=\(cAfter.err) alert=\(alertReceived ?? "nil")")
        }

        // ③ T5c: Concurrent dual launch() waits off-queue, gate opened ONLY ONCE, safeShutdown reaps both
        do {
            let pg = ProcessGuard(sandboxMode: true, fixedGatePort: 0)
            var gateOpenCount = 0
            let countLock = NSLock()
            pg.onGateCreatedForTest = { gate, _ in
                countLock.lock(); gateOpenCount += 1; countLock.unlock()
                gate.onBeforeBindBarrier = { usleep(120_000) }
            }
            pg.sandboxClientLauncher = { _, gatePort, _ in
                do { return .success(try SandboxClientHarness(gatePort: gatePort, mode: "hold").owner) }
                catch { return .failure(error) }
            }

            let env = makeSandboxEnv()
            let grp = DispatchGroup()
            var rA: Result<ManagedSession, Error>?
            var rB: Result<ManagedSession, Error>?
            grp.enter()
            DispatchQueue.global().async { rA = pg.launch(target: .cliTerminal, config: cfg, env: env); grp.leave() }
            grp.enter()
            DispatchQueue.global().async { usleep(20_000); rB = pg.launch(target: .cliTerminal, config: cfg, env: env); grp.leave() }
            grp.wait()

            let okA: Bool = { if case .success = rA { return true }; return false }()
            let okB: Bool = { if case .success = rB { return true }; return false }()
            let rep = pg.safeShutdown(sync: true)
            assertCheck("T5c concurrent dual launch opens gate once + full reap",
                        okA && okB && gateOpenCount == 1 && (rep?.allSucceeded == true),
                        "okA=\(okA) okB=\(okB) gateOpenCount=\(gateOpenCount) rep=\(String(describing: rep))")
        }

        // ④ T5-race1, T5-race2, T5-race3 & T5-fail
        do {
            // T5-race1: existing session active, 2nd launch paused mid-spawn while safeShutdown fires -> 2nd child reaped
            let pg1 = ProcessGuard(sandboxMode: true, fixedGatePort: 0)
            let enteredSpawn2 = DispatchSemaphore(value: 0)
            let releaseSpawn2 = DispatchSemaphore(value: 0)
            var spawnIndex = 0
            var child2Owner: SandboxChildOwner?
            pg1.sandboxClientLauncher = { _, gatePort, _ in
                spawnIndex += 1
                if spawnIndex == 1 {
                    do { return .success(try SandboxClientHarness(gatePort: gatePort, mode: "hold").owner) }
                    catch { return .failure(error) }
                }
                do {
                    let h = try SandboxClientHarness(gatePort: gatePort, mode: "sleep-only")
                    child2Owner = h.owner
                    enteredSpawn2.signal()
                    releaseSpawn2.wait()
                    return .success(h.owner)
                } catch { return .failure(error) }
            }
            let rFirst = pg1.launch(target: .cliTerminal, config: cfg, env: makeSandboxEnv())
            var rSecond: Result<ManagedSession, Error>?
            let gRace1 = DispatchGroup()
            gRace1.enter()
            DispatchQueue.global().async {
                rSecond = pg1.launch(target: .cliTerminal, config: cfg, env: makeSandboxEnv())
                gRace1.leave()
            }
            enteredSpawn2.wait()
            let rep1 = pg1.safeShutdown(sync: true)
            releaseSpawn2.signal()
            gRace1.wait()
            usleep(150_000)
            let firstOK: Bool = { if case .success = rFirst { return true }; return false }()
            let secondFailed: Bool = { if case .failure = rSecond { return true }; return false }()
            let child2Reaped = child2Owner?.waitForExit(timeoutMs: 1500) != .timedOutUnreaped
            assertCheck("T5-race1 mid-spawn shutdown reaps 2nd child",
                        firstOK && secondFailed && (rep1?.allSucceeded == true) && child2Reaped,
                        "firstOK=\(firstOK) secondFailed=\(secondFailed) rep1=\(String(describing: rep1)) child2Reaped=\(child2Reaped)")

            // T5-race2: first launch paused mid-spawn while safeShutdown fires -> first child reaped & gate closed
            let pg2 = ProcessGuard(sandboxMode: true, fixedGatePort: 0)
            let enteredFirst = DispatchSemaphore(value: 0)
            let releaseFirst = DispatchSemaphore(value: 0)
            var firstOwner: SandboxChildOwner?
            pg2.sandboxClientLauncher = { _, gatePort, _ in
                do {
                    let h = try SandboxClientHarness(gatePort: gatePort, mode: "sleep-only")
                    firstOwner = h.owner
                    enteredFirst.signal()
                    releaseFirst.wait()
                    return .success(h.owner)
                } catch { return .failure(error) }
            }
            var rRace2: Result<ManagedSession, Error>?
            let gRace2 = DispatchGroup()
            gRace2.enter()
            DispatchQueue.global().async {
                rRace2 = pg2.launch(target: .cliTerminal, config: cfg, env: makeSandboxEnv())
                gRace2.leave()
            }
            enteredFirst.wait()
            let rep2 = pg2.safeShutdown(sync: true)
            releaseFirst.signal()
            gRace2.wait()
            let firstReaped = firstOwner?.waitForExit(timeoutMs: 1500) != .timedOutUnreaped
            let r2Failed: Bool = { if case .failure = rRace2 { return true }; return false }()
            assertCheck("T5-race2 first-launch mid-spawn shutdown reaps child",
                        r2Failed && (rep2?.allSucceeded == true) && firstReaped,
                        "r2Failed=\(r2Failed) rep2=\(String(describing: rep2)) firstReaped=\(firstReaped) pid=\(firstOwner?.pid ?? -1)")

            // T5-race3: session 1 exits naturally while session 2 is mid-spawn -> gate stays open for session 2!
            let pg3 = ProcessGuard(sandboxMode: true, fixedGatePort: 0)
            let enteredS2 = DispatchSemaphore(value: 0)
            let releaseS2 = DispatchSemaphore(value: 0)
            var s1Harness: SandboxClientHarness?
            var s2Harness: SandboxClientHarness?
            var launchNum = 0
            pg3.sandboxClientLauncher = { _, gatePort, _ in
                launchNum += 1
                do {
                    if launchNum == 1 {
                        let h = try SandboxClientHarness(gatePort: gatePort, mode: "hold")
                        s1Harness = h
                        return .success(h.owner)
                    } else {
                        enteredS2.signal()
                        releaseS2.wait()
                        let h = try SandboxClientHarness(gatePort: gatePort, mode: "hold")
                        s2Harness = h
                        return .success(h.owner)
                    }
                } catch { return .failure(error) }
            }
            _ = pg3.launch(target: .cliTerminal, config: cfg, env: makeSandboxEnv())
            _ = s1Harness?.waitForLine(matching: { $0 == "CONNECTED" })
            var rS2: Result<ManagedSession, Error>?
            let gRace3 = DispatchGroup()
            gRace3.enter()
            DispatchQueue.global().async {
                rS2 = pg3.launch(target: .cliTerminal, config: cfg, env: makeSandboxEnv())
                gRace3.leave()
            }
            enteredS2.wait()
            // Kill s1 naturally while s2 is in pendingLaunches
            _ = s1Harness?.owner.terminateAndReap(freezeFirst: false)
            usleep(120_000)
            releaseS2.signal()
            gRace3.wait()
            let s2OK: Bool = { if case .success = rS2 { return true }; return false }()
            let s2Conn = s2Harness?.waitForLine(matching: { $0 == "CONNECTED" }) != nil
            s2Harness?.sendCommand("RACE3-ALIVE")
            let s2Ack = s2Harness?.waitForLine(matching: { $0 == "RX:ACK:RACE3-ALIVE" }) != nil
            let rep3 = pg3.safeShutdown(sync: true)
            assertCheck("T5-race3 natural exit during concurrent spawn preserves gate",
                        s2OK && s2Conn && s2Ack && (rep3?.allSucceeded == true))

            // T5-fail: spawn failure closes gate + immediate child exit closes gate
            let pgFail = ProcessGuard(sandboxMode: true, fixedGatePort: 0)
            var failedGatePort: UInt16 = 0
            pgFail.onGateCreatedForTest = { gate, _ in
                // Port will be assigned when opened
                _ = gate
            }
            pgFail.sandboxClientLauncher = { _, gatePort, _ in
                failedGatePort = gatePort
                return .failure(NSError(domain: "T5Fail", code: 1))
            }
            let rFail1 = pgFail.launch(target: .cliTerminal, config: cfg, env: makeSandboxEnv())
            usleep(150_000)
            let cFail1 = connectLoopbackTCP(port: failedGatePort)
            if cFail1.fd >= 0 { _ = close(cFail1.fd) }

            pgFail.sandboxClientLauncher = { _, gatePort, _ in
                failedGatePort = gatePort
                do {
                    let h = try SandboxClientHarness(gatePort: gatePort, mode: "exit-immediate")
                    _ = h.owner.waitForExit(timeoutMs: 1000)
                    return .success(h.owner)
                } catch { return .failure(error) }
            }
            let rFail2 = pgFail.launch(target: .cliTerminal, config: cfg, env: makeSandboxEnv())
            usleep(150_000)
            let cFail2 = connectLoopbackTCP(port: failedGatePort)
            if cFail2.fd >= 0 { _ = close(cFail2.fd) }
            let fail1OK: Bool = { if case .failure = rFail1 { return true }; return false }()
            let fail2OK: Bool = { if case .failure = rFail2 { return true }; return false }()
            assertCheck("T5-fail spawn error & immediate exit close gate",
                        fail1OK && cFail1.fd < 0 && fail2OK && cFail2.fd < 0 && pgFail.currentPhaseForTest == .idle)
        }

        // ⑤ T5-open-prebind & T5-open-preready
        do {
            // T5-open-prebind
            let pgPreBind = ProcessGuard(sandboxMode: true, fixedGatePort: 0)
            let preBindEntered = DispatchSemaphore(value: 0)
            let preBindRelease = DispatchSemaphore(value: 0)
            var firstGateRef: LocalGateProxy?
            var createNum = 0
            pgPreBind.onGateCreatedForTest = { gate, _ in
                createNum += 1
                if createNum == 1 {
                    firstGateRef = gate
                    gate.onBeforeBindBarrier = {
                        preBindEntered.signal()
                        preBindRelease.wait()
                    }
                }
            }
            pgPreBind.sandboxClientLauncher = { _, gatePort, _ in
                do { return .success(try SandboxClientHarness(gatePort: gatePort, mode: "hold").owner) }
                catch { return .failure(error) }
            }
            var rPreBind: Result<ManagedSession, Error>?
            let gPB = DispatchGroup()
            gPB.enter()
            DispatchQueue.global().async {
                rPreBind = pgPreBind.launch(target: .cliTerminal, config: cfg, env: makeSandboxEnv())
                gPB.leave()
            }
            preBindEntered.wait()
            _ = pgPreBind.safeShutdown(sync: true)
            preBindRelease.signal()
            gPB.wait()
            let rNewEpoch = pgPreBind.launch(target: .cliTerminal, config: cfg, env: makeSandboxEnv())
            let oldNotOpen = (firstGateRef?.isOpen == false)
            let pbFailed: Bool = { if case .failure = rPreBind { return true }; return false }()
            let newEpochOK: Bool = { if case .success = rNewEpoch { return true }; return false }()
            let repPB = pgPreBind.safeShutdown(sync: true)
            assertCheck("T5-open-prebind cancelled before bind & new epoch succeeds",
                        pbFailed && oldNotOpen && newEpochOK && (repPB?.allSucceeded == true))

            // T5-open-preready (dual semaphores inside .ready barrier)
            let pgPreReady = ProcessGuard(sandboxMode: true, fixedGatePort: 0)
            let readyEntered = DispatchSemaphore(value: 0)
            let readyRelease = DispatchSemaphore(value: 0)
            var oldReadyGate: LocalGateProxy?
            var readyCreateNum = 0
            pgPreReady.onGateCreatedForTest = { gate, _ in
                readyCreateNum += 1
                if readyCreateNum == 1 {
                    oldReadyGate = gate
                    gate.onBeforeReadyCommitBarrier = {
                        readyEntered.signal()
                        readyRelease.wait()
                    }
                }
            }
            pgPreReady.sandboxClientLauncher = { _, gatePort, _ in
                do { return .success(try SandboxClientHarness(gatePort: gatePort, mode: "hold").owner) }
                catch { return .failure(error) }
            }
            var rPreReady: Result<ManagedSession, Error>?
            let gPR = DispatchGroup()
            gPR.enter()
            DispatchQueue.global().async {
                rPreReady = pgPreReady.launch(target: .cliTerminal, config: cfg, env: makeSandboxEnv())
                gPR.leave()
            }
            readyEntered.wait()
            _ = pgPreReady.safeShutdown(sync: true)
            readyRelease.signal()
            gPR.wait()
            let oldReadyNotOpen = (oldReadyGate?.isOpen == false)
            let prFailed: Bool = { if case .failure = rPreReady { return true }; return false }()
            let rNewReady = pgPreReady.launch(target: .cliTerminal, config: cfg, env: makeSandboxEnv())
            let newReadyOK: Bool = { if case .success = rNewReady { return true }; return false }()
            let repPR = pgPreReady.safeShutdown(sync: true)
            assertCheck("T5-open-preready dual-semaphore barrier + new epoch succeeds",
                        prFailed && oldReadyNotOpen && newReadyOK && (repPR?.allSucceeded == true))
        }

        // ⑥ T5-probe-pre-first, T5-probe-between-retry, T5-probe-spawned-unconnected
        do {
            let mockHTTP = LoopbackMockHTTPServer { _, _ in
                .init(status: 200, body: "ip=203.0.113.209\nloc=JP\ncolo=NRT\n")
            }
            let httpPort = try mockHTTP.start()
            defer { mockHTTP.stop() }

            // (a) T5-probe-pre-first: barrier right after permit reservation & before lock+proc.run() -> revoke -> 0 spawns!
            let pgPreFirst = ProcessGuard(sandboxMode: true, fixedGatePort: 0)
            pgPreFirst.testBypassFastCheckInRemoteProbe = true
            pgPreFirst.dependencies.probeAllowHTTP = true
            pgPreFirst.sandboxClientLauncher = { _, gatePort, _ in
                do { return .success(try SandboxClientHarness(gatePort: gatePort, mode: "sleep-only").owner) }
                catch { return .failure(error) }
            }
            let preFirstEntered = DispatchSemaphore(value: 0)
            let preFirstRelease = DispatchSemaphore(value: 0)
            pgPreFirst.probeBeforeLockBarrier = {
                preFirstEntered.signal()
                preFirstRelease.wait()
            }

            var spySpawnsPreFirst = 0
            let spyLock1 = NSLock()
            let origLauncher = ShellHelper.defaultProcessLauncher
            ShellHelper.processLauncher = { exe, args, envDict, to, tok, gate, beforeLock in
                // Delegate to real atomic permit logic, counting ONLY actual proc.run executions!
                if let tok, let gate {
                    guard let pid = tok.reserveSpawnPermit(gate: gate) else {
                        return CommandOutput(exitCode: -4, stdout: "", stderr: "no permit", timedOut: false, elapsedMs: 0)
                    }
                    let res = tok.executeSpawnIfPermitted(permitId: pid, gate: gate, beforeLockBarrier: beforeLock) {
                        spyLock1.lock(); spySpawnsPreFirst += 1; spyLock1.unlock()
                        throw NSError(domain: "Spy", code: 1)
                    }
                    tok.markPermitExitedAndReaped(pid)
                    switch res {
                    case .success: return CommandOutput(exitCode: 0, stdout: "", stderr: "", timedOut: false, elapsedMs: 0)
                    case .failure: return CommandOutput(exitCode: -4, stdout: "", stderr: "revoked", timedOut: false, elapsedMs: 0)
                    }
                }
                return origLauncher(exe, args, envDict, to, tok, gate, beforeLock)
            }

            _ = pgPreFirst.launch(target: .cliTerminal, config: cfg, env: makeSandboxEnv(proxyPort: httpPort))
            let probeDone1 = DispatchSemaphore(value: 0)
            pgPreFirst.triggerRemoteProbeNowForTest { probeDone1.signal() }
            preFirstEntered.wait()
            let repPreFirst = pgPreFirst.triggerWatchdogViolationForTest(reason: "T5-probe-pre-first revoke", waitForTeardown: true)
            preFirstRelease.signal()
            _ = probeDone1.wait(timeout: .now() + 2.0)
            ShellHelper.resetProcessLauncher()
            assertCheck("T5-probe-pre-first atomic permit blocks spawn (0 spawns)",
                        spySpawnsPreFirst == 0 && (repPreFirst?.allSucceeded == true),
                        "spawns=\(spySpawnsPreFirst) rep=\(String(describing: repPreFirst))")

            // (b) T5-probe-between-retry: attempt 0 gets 503 -> enters between-retry barrier -> revoke wakes interruptibleWait -> 0 retry spawns
            mockHTTP.handler = { _, _ in .init(status: 503, body: "busy") }
            var totalProbeSpawns = 0
            let spyLock2 = NSLock()
            ShellHelper.processLauncher = { exe, args, envDict, to, tok, gate, beforeLock in
                if exe == "/usr/bin/curl" {
                    spyLock2.lock(); totalProbeSpawns += 1; spyLock2.unlock()
                }
                return origLauncher(exe, args, envDict, to, tok, gate, beforeLock)
            }
            let pgRetry = ProcessGuard(sandboxMode: true, fixedGatePort: 0)
            pgRetry.testBypassFastCheckInRemoteProbe = true
            pgRetry.dependencies.probeAllowHTTP = true
            pgRetry.sandboxClientLauncher = { _, gatePort, _ in
                do { return .success(try SandboxClientHarness(gatePort: gatePort, mode: "sleep-only").owner) }
                catch { return .failure(error) }
            }
            let retryEntered = DispatchSemaphore(value: 0)
            let retryRelease = DispatchSemaphore(value: 0)
            pgRetry.probeBetweenRetryBarrier = {
                retryEntered.signal()
                retryRelease.wait()
            }
            _ = pgRetry.launch(target: .cliTerminal, config: cfg, env: makeSandboxEnv(proxyPort: httpPort))
            let probeDone2 = DispatchSemaphore(value: 0)
            pgRetry.triggerRemoteProbeNowForTest { probeDone2.signal() }
            let gotRetryBarrier = (retryEntered.wait(timeout: .now() + 3.0) == .success)
            let repRetry = pgRetry.triggerWatchdogViolationForTest(reason: "T5-probe-between-retry revoke", waitForTeardown: true)
            retryRelease.signal()
            _ = probeDone2.wait(timeout: .now() + 2.0)
            ShellHelper.resetProcessLauncher()
            assertCheck("T5-probe-between-retry 0 retry spawns",
                        gotRetryBarrier && totalProbeSpawns == 1 && (repRetry?.allSucceeded == true),
                        "barrier=\(gotRetryBarrier) spawns=\(totalProbeSpawns) rep=\(String(describing: repRetry))")

            // (c) T5-probe-spawned-unconnected: real probe child spawned & in-flight -> listener cancelled,
            //     same-port rebind BLOCKED by PortReleaseLease until probe child exits & reaps -> then rebind succeeds, new epoch upstream receives 0 requests!
            let sharedPort = allocateFreeTestPortExcluding17897()
            mockHTTP.resetLog()
            mockHTTP.handler = { _, _ in .init(status: 200, body: "ip=203.0.113.209\nloc=JP\ncolo=NRT\n", delayMs: 400) }
            let pgUnconn = ProcessGuard(sandboxMode: true, fixedGatePort: sharedPort)
            pgUnconn.testBypassFastCheckInRemoteProbe = true
            pgUnconn.dependencies.probeAllowHTTP = true
            pgUnconn.sandboxClientLauncher = { _, gatePort, _ in
                do { return .success(try SandboxClientHarness(gatePort: gatePort, mode: "sleep-only").owner) }
                catch { return .failure(error) }
            }

            let probeSpawnedSem = DispatchSemaphore(value: 0)
            let drainInFlightEntered = DispatchSemaphore(value: 0)
            let drainInFlightRelease = DispatchSemaphore(value: 0)
            ShellHelper.processLauncher = { exe, args, envDict, to, tok, gate, beforeLock in
                if exe == "/usr/bin/curl", let tok, let gate {
                    // Spawn a real sleep-only child under the real EpochCancellationToken atomic permit so it is spawned-but-unconnected!
                    guard let permitId = tok.reserveSpawnPermit(gate: gate) else {
                        return CommandOutput(exitCode: -4, stdout: "", stderr: "no permit", timedOut: false, elapsedMs: 0)
                    }
                    let spawnRes = tok.executeSpawnIfPermitted(permitId: permitId, gate: gate, beforeLockBarrier: beforeLock) {
                        let p = Process()
                        p.executableURL = URL(fileURLWithPath: GuardRuntime.selfExecutablePath)
                        p.arguments = ["--internal-sandbox-client", "127.0.0.1", "\(gate.listenPort)", "--mode", "sleep-only"]
                        p.standardOutput = FileHandle.nullDevice
                        p.standardError = FileHandle.nullDevice
                        try p.run()
                        return SandboxChildOwner(process: p, label: "probe-unconnected")
                    }
                    switch spawnRes {
                    case .success(let childOwner):
                        probeSpawnedSem.signal()
                        _ = childOwner.waitForExit(timeoutMs: 5000)
                        tok.markPermitExitedAndReaped(permitId)
                        return CommandOutput(exitCode: -4, stdout: "", stderr: "reaped", timedOut: false, elapsedMs: 0)
                    case .failure:
                        tok.markPermitExitedAndReaped(permitId)
                        return CommandOutput(exitCode: -4, stdout: "", stderr: "revoked", timedOut: false, elapsedMs: 0)
                    }
                }
                return origLauncher(exe, args, envDict, to, tok, gate, beforeLock)
            }

            pgUnconn.onBeforeProbeDrainInTeardown = { _ in
                drainInFlightEntered.signal()
                drainInFlightRelease.wait()
            }

            _ = pgUnconn.launch(target: .cliTerminal, config: cfg, env: makeSandboxEnv(proxyPort: httpPort))
            pgUnconn.triggerRemoteProbeNowForTest()
            let spawnedOK = (probeSpawnedSem.wait(timeout: .now() + 2.0) == .success)

            var repUnconn: TeardownReport?
            let gUnconn = DispatchGroup()
            gUnconn.enter()
            DispatchQueue.global().async {
                repUnconn = pgUnconn.triggerWatchdogViolationForTest(reason: "T5-probe-spawned-unconnected", waitForTeardown: true)
                gUnconn.leave()
            }

            // At this point listener IS `.cancelled`, but probe child is NOT yet reaped -> PortReleaseLease MUST block same-port rebind!
            let enteredDrain = (drainInFlightEntered.wait(timeout: .now() + 2.0) == .success)
            let leaseDuringDrain = GuardRuntime.shared.activeLease(for: sharedPort)
            let blockedGate = LocalGateProxy(listenPort: sharedPort, ownerEpoch: 99)
            let rebindBlockedWhileProbesInFlight: Bool = {
                if case .failure = blockedGate.openGate(upstreamPort: Int(httpPort)) { return true }
                return false
            }()

            // Release probe drain -> old probe child terminated & reaped -> PortReleaseLease releases!
            drainInFlightRelease.signal()
            gUnconn.wait()
            ShellHelper.resetProcessLauncher()

            // New epoch rebind on the EXACT SAME port succeeds, and fresh upstream receives 0 requests!
            let newEpochUpstream = LoopbackMockHTTPServer { _, _ in .init(status: 200, body: "ok") }
            let newUpPort = try newEpochUpstream.start()
            defer { newEpochUpstream.stop() }
            let newGate = LocalGateProxy(listenPort: sharedPort, ownerEpoch: 100)
            let rebindAfterDrainOK: Bool = {
                if case .success = newGate.openGate(upstreamPort: Int(newUpPort)) { return true }
                return false
            }()
            usleep(120_000)
            let newEpochUpstreamCount = newEpochUpstream.requestLog.count
            _ = newGate.initiateImmediateCutoff(waitForProbes: false).waitForListenerCancelled(timeoutMs: 1000)

            assertCheck("T5-probe-spawned-unconnected joint PortReleaseLease barrier + 0 new-epoch upstream hits",
                        spawnedOK && enteredDrain && (leaseDuringDrain?.listenerReleased == true)
                        && (leaseDuringDrain?.probesDrained == false) && rebindBlockedWhileProbesInFlight
                        && (repUnconn?.allSucceeded == true) && rebindAfterDrainOK && newEpochUpstreamCount == 0,
                        "lease=\(String(describing: leaseDuringDrain)) blocked=\(rebindBlockedWhileProbesInFlight) rep=\(String(describing: repUnconn)) rebind=\(rebindAfterDrainOK) hits=\(newEpochUpstreamCount)")
        } catch {
            assertCheck("T5-probe setup", false, "\(error)")
        }

        // ⑦ T5-slow-io & T5-stale-budget
        do {
            // T5-slow-io: 3s blocking slow mock controller -> Phase 1 cutoff < 300ms, Phase 2 TeardownReport bounded,
            //             Epoch 2 launched immediately and NOT disturbed when Epoch 1's slow check completes!
            let slowCtrl1 = LoopbackSlowMockControllerServer()
            let healthyCtrl2 = LoopbackSlowMockControllerServer()
            defer { slowCtrl1.stop(); healthyCtrl2.stop() }
            _ = try slowCtrl1.start()
            _ = try healthyCtrl2.start()
            slowCtrl1.configureHealthyGlobal(node: "SANDBOX-JP-01", hangSeconds: 3.0)
            healthyCtrl2.configureHealthyGlobal(node: "SANDBOX-JP-01", delayMs: 0)

            let pgSlow = ProcessGuard(sandboxMode: true, fixedGatePort: 0)
            pgSlow.fastWatchdogIntervalMs = 100
            pgSlow.fastCheckBudgetMs = 1200
            pgSlow.staleThresholdMs = 4000
            var activeHarness: SandboxClientHarness?
            pgSlow.sandboxClientLauncher = { _, gatePort, _ in
                do {
                    let h = try SandboxClientHarness(gatePort: gatePort, mode: "hold")
                    activeHarness = h
                    return .success(h.owner)
                } catch { return .failure(error) }
            }

            _ = pgSlow.launch(target: .cliTerminal, config: cfg, env: makeSandboxEnv(controller: slowCtrl1.controllerEndpoint))
            _ = activeHarness?.waitForLine(matching: { $0 == "CONNECTED" })
            let slowGatePort = pgSlow.activeGatePort ?? 0
            let rawConn = connectLoopbackTCP(port: slowGatePort)
            defer { if rawConn.fd >= 0 { _ = close(rawConn.fd) } }
            let rawBeforeOK = (rawConn.fd >= 0) && sendLine(fd: rawConn.fd, "SLOW-BEFORE-SHUT")
                && (recvLine(fd: rawConn.fd).line == "ACK:SLOW-BEFORE-SHUT")

            // Wait for fast check to enter the 3s slow mock on watchdogIOQueue
            usleep(220_000)

            upstream.clearMessages()
            let teardownDoneSem = DispatchSemaphore(value: 0)
            var slowReport: TeardownReport?
            pgSlow.onTeardownCompleted = { rep in
                if slowReport == nil {
                    slowReport = rep
                    teardownDoneSem.signal()
                }
            }

            let cutStartNs = DispatchTime.now().uptimeNanoseconds
            _ = pgSlow.safeShutdown(sync: false)

            // Phase 1 observable cutoff: active raw TCP client immediately observes EOF/RST in < 300ms & 0 AFTER-SHUT at upstream
            let afterMarker = "AFTER-SHUT-\(UUID().uuidString)"
            if rawConn.fd >= 0 { _ = sendLine(fd: rawConn.fd, afterMarker) }
            let afterRecv: (line: String?, eofOrReset: Bool) = (rawConn.fd >= 0) ? recvLine(fd: rawConn.fd, timeoutMs: 800) : (line: nil, eofOrReset: false)
            let cutoffLatencyMs = Int((DispatchTime.now().uptimeNanoseconds - cutStartNs) / 1_000_000)
            let sawAfterSlow = upstream.receivedMessages.contains { $0.contains(afterMarker) }

            // Phase 2 observable full reclamation: bounded TeardownReport
            let repWaitOK = (teardownDoneSem.wait(timeout: .now() + 3.0) == .success)

            // Start Epoch 2 immediately on healthy controller; verify old Epoch 1 slow result (completing at ~1200ms) doesn't disturb Epoch 2
            let ep1VerifiedAnchor = pgSlow.currentActiveEpochLastVerifiedAtNsForTest
            let rEp2 = pgSlow.launch(target: .cliTerminal, config: cfg, env: makeSandboxEnv(controller: healthyCtrl2.controllerEndpoint))
            let ep2VerifiedAnchor = pgSlow.currentActiveEpochLastVerifiedAtNsForTest
            let ep2Epoch = pgSlow.currentEpochForTest
            usleep(1_400_000) // allow old Epoch 1 slow check to finish & confirm it's discarded
            let ep2StillActive = (pgSlow.currentPhaseForTest == .active(epoch: ep2Epoch))
            let repEp2 = pgSlow.safeShutdown(sync: true)
            let ep2Launched: Bool = { if case .success = rEp2 { return true }; return false }()

            assertCheck("T5-slow-io Phase1 cutoff < 300ms + Phase2 report + Epoch2 unharmed",
                        rawBeforeOK && afterRecv.eofOrReset && cutoffLatencyMs < 300 && !sawAfterSlow
                        && repWaitOK && (slowReport?.allSucceeded == true)
                        && ep2Launched && ep2VerifiedAnchor >= ep1VerifiedAnchor && ep2StillActive && (repEp2?.allSucceeded == true),
                        "before=\(rawBeforeOK) eof=\(afterRecv.eofOrReset) cutoffMs=\(cutoffLatencyMs) sawAfter=\(sawAfterSlow) rep=\(String(describing: slowReport)) ep2Active=\(ep2StillActive)")

            // T5-stale-budget: continuous unverified state with inFlightFastCheck == true triggers violation > 1500ms at 250ms timer entry!
            let hangCtrl = LoopbackSlowMockControllerServer()
            defer { hangCtrl.stop() }
            _ = try hangCtrl.start()
            hangCtrl.configureHealthyGlobal(node: "SANDBOX-JP-01", hangSeconds: 4.0)

            let pgStale = ProcessGuard(sandboxMode: true, fixedGatePort: 0)
            pgStale.fastWatchdogIntervalMs = 250
            pgStale.fastCheckBudgetMs = 3500 // keeps inFlightFastCheck == true across multiple 250ms ticks!
            pgStale.staleThresholdMs = 1500
            var staleAlertReason: String?
            let staleAlertSem = DispatchSemaphore(value: 0)
            pgStale.onWatchdogAlertAndKilled = { reason in
                staleAlertReason = reason
                staleAlertSem.signal()
            }
            pgStale.sandboxClientLauncher = { _, gatePort, _ in
                do { return .success(try SandboxClientHarness(gatePort: gatePort, mode: "sleep-only").owner) }
                catch { return .failure(error) }
            }

            let tStaleStart = DispatchTime.now().uptimeNanoseconds
            _ = pgStale.launch(target: .cliTerminal, config: cfg, env: makeSandboxEnv(controller: hangCtrl.controllerEndpoint))
            let staleAnchor = pgStale.currentActiveEpochLastVerifiedAtNsForTest

            // Pump main runloop while waiting up to 3.0s for the 1500ms stale budget violation
            let waitDeadline = Date().addingTimeInterval(3.0)
            while staleAlertReason == nil && Date() < waitDeadline {
                RunLoop.main.run(mode: .default, before: Date().addingTimeInterval(0.05))
            }
            let staleElapsedMs = Int((DispatchTime.now().uptimeNanoseconds - tStaleStart) / 1_000_000)
            _ = pgStale.safeShutdown(sync: true)

            assertCheck("T5-stale-budget epoch anchor reset + >1500ms trigger while inFlightFastCheck==true",
                        staleAnchor >= tStaleStart && staleAlertReason != nil && staleElapsedMs >= 1450 && staleElapsedMs < 2600,
                        "elapsedMs=\(staleElapsedMs) reason=\(staleAlertReason ?? "nil")")
        } catch {
            assertCheck("T5-slow-io / stale-budget", false, "\(error)")
        }

        // Verify zero leftover sandbox child owners
        usleep(100_000)
        assertCheck("T5 zero residual SandboxChildOwners", GuardRuntime.shared.remainingChildOwnerCount() == 0,
                    "remaining=\(GuardRuntime.shared.remainingChildOwnerCount())")

        print("==================================================")
        print("T5 总结: 失败数=\(failures.count)")
        print("==================================================")
        return failures.isEmpty ? 0 : 1
    }

    // MARK: - T6b: Read-Only Local Metadata Audit (`--live-check`, Zero Network Packets)

    static func runLiveReadOnlyAudit() -> Int32 {
        let tempPaths: GuardPaths
        do {
            tempPaths = try GuardPaths.makeIsolatedTempRun(runId: "T6b-\(UUID().uuidString.prefix(8))")
        } catch {
            print("LIVE_AUDIT_STATUS=ERROR")
            print("[FAIL] Failed to create isolated temp dir: \(error)")
            return 1
        }
        GuardPaths.writeProtectLivePaths = true
        GuardPaths.current = tempPaths
        GuardRuntime.shared.resetForTesting(policy: .localMetadataOnly)
        defer {
            GuardLogger.shared.flush()
            GuardPaths.cleanupTempRun(tempPaths)
            GuardPaths.current = .live
            GuardPaths.writeProtectLivePaths = false
            GuardRuntime.shared.policy = .live
        }

        print("==================================================")
        print("T6b: 本机只读元数据审计 (--live-check, .localMetadataOnly, 零网络发包)")
        print("==================================================")

        // Read live config strictly read-only (zero writes to ~/Library)
        let liveConfig = GuardConfig.load(from: .live)
        let env = ClashDetector.detect()

        var findings: [String] = []

        // 1. Clash core metadata
        if env.coreRunning, let pid = env.corePid {
            print("  [OK]   #1 Clash 核心进程: \(env.coreProcessName) (PID \(pid)) | 客户端=\(env.clientType.rawValue)")
        } else {
            let msg = "#1 Clash 核心进程未运行"
            findings.append(msg)
            print("  [FIND] \(msg)")
        }

        // 2. Endpoint safety (loopback & non-17897)
        if let unsafe = env.unsafeEndpointReason {
            let msg = "#1b 端点合规告警: \(unsafe)"
            findings.append(msg)
            print("  [FIND] \(msg)")
        } else {
            print("  [OK]   #1b 本地端点合规: proxy=127.0.0.1:\(env.proxyPort) dns=\(env.dnsListenHost):\(env.dnsListenPort) controller=\(env.controller.displayDescription) localVerified=\(env.controllerVerifiedLocal)")
        }

        // 3. Subscription metadata
        let subEval = CheckEngine.evaluateSubscription(env: env, config: liveConfig)
        if !subEval.hasRule {
            let msg = "#2 线上 config.json 未配置指定订阅地址/服务器/UID/名称"
            findings.append(msg)
            print("  [FIND] \(msg)")
        } else if subEval.ok {
            print("  [OK]   #2 \(subEval.detail)")
        } else {
            let msg = "#2 \(subEval.detail)"
            findings.append(msg)
            print("  [FIND] \(msg)")
        }

        // 4. System proxy / TUN metadata (zero network probes)
        let scutil = ShellHelper.runMetadata(executable: "/usr/sbin/scutil", arguments: ["--proxy"], timeoutSeconds: 4)
        let proxyInfo = CheckEngine.parseScutilProxy(scutil.stdout)
        let sysProxyOK = proxyInfo.httpEnable && proxyInfo.httpsEnable
            && proxyInfo.httpHost == "127.0.0.1" && proxyInfo.httpsHost == "127.0.0.1"
            && proxyInfo.httpPort == env.proxyPort && proxyInfo.httpsPort == env.proxyPort

        let ifconfig = ShellHelper.runMetadata(executable: "/sbin/ifconfig", arguments: [], timeoutSeconds: 4)
        let tunUp = ifconfig.stdout.contains("198.18.0.1")
        if sysProxyOK || tunUp {
            print("  [OK]   #3 系统代理/TUN 元数据激活 (sysProxy=\(sysProxyOK), tun=\(tunUp))")
        } else {
            let msg = "#3 系统代理与 TUN 均未开启"
            findings.append(msg)
            print("  [FIND] \(msg)")
        }

        // 5. Local network interface public IPv6 check (zero direct probes)
        let globalV6 = CheckEngine.extractGlobalIPv6Addresses(from: ifconfig.stdout)
        if globalV6.isEmpty {
            print("  [OK]   #7a 本机网卡未见公网 IPv6 地址")
        } else {
            let msg = "#7a 本机网卡存在公网 IPv6 地址（已脱敏）：\(IPMasker.maskPublicIPs(globalV6.joined(separator: ", ")))"
            findings.append(msg)
            print("  [FIND] \(msg)")
        }

        // 6. Active network probes explicitly skipped
        print("  [SKIP] #4 出口 IP 公网探测: SKIPPED (DEFAULT_LOCAL_METADATA_ONLY)")
        print("  [SKIP] #5 ip.net.coffee 声誉分探测: SKIPPED (DEFAULT_LOCAL_METADATA_ONLY)")
        print("  [SKIP] #6 Clash DNS 抽检与归属查询: SKIPPED (DEFAULT_LOCAL_METADATA_ONLY)")
        print("  [SKIP] #7b 公网直连 IPv6 探针: SKIPPED (DEFAULT_LOCAL_METADATA_ONLY)")
        print("  [SKIP] #8 Clash 控制器实时路由查询: SKIPPED (DEFAULT_LOCAL_METADATA_ONLY)")

        // 7. LuLu metadata & real plist/rules inspection (if required)
        if liveConfig.requireLuLu {
            let extList = ShellHelper.runMetadata(executable: "/usr/bin/systemextensionsctl", arguments: ["list"], timeoutSeconds: 4)
            let extActivated = extList.stdout.split(separator: "\n").contains {
                let l = $0.lowercased()
                return l.contains("com.objective-see.lulu.extension") && l.contains("activated enabled")
            }
            if env.luluInstalled && env.luluAppRunning && env.luluExtensionRunning && extActivated {
                let snap = CheckEngine.readLiveLuLuAuditSnapshot(includeRules: true)
                let eval = CheckEngine.evaluateLuLuSnapshot(
                    snap,
                    config: liveConfig,
                    requireDesktopRules: ClaudeAppLock.exists(),
                    requireCLIRules: !ClaudeAppLock.cliBinaryPaths().isEmpty
                )
                if eval.ok {
                    print("  [OK]   #9 LuLu 实读校验通过: \(eval.shortStatus)")
                } else {
                    let msg = "#9 LuLu 实读校验未通过 [\(eval.shortStatus)]: \(eval.detail)"
                    findings.append(msg)
                    print("  [FIND] \(msg)")
                }
            } else {
                let msg = "#9 LuLu 防火墙未完全激活 (installed=\(env.luluInstalled), app=\(env.luluAppRunning), ext=\(env.luluExtensionRunning), activated=\(extActivated))"
                findings.append(msg)
                print("  [FIND] \(msg)")
            }
        } else {
            print("  [SKIP] #9 LuLu 防火墙要求未开启")
        }

        print("==================================================")
        if findings.isEmpty {
            print("LIVE_AUDIT_STATUS=OK")
            return 0
        } else {
            print("LIVE_AUDIT_STATUS=AUDIT_COMPLETED_WITH_FINDINGS")
            print("发现项 (\(findings.count)):")
            for f in findings { print("  - \(f)") }
            return 10
        }
    }
}
