import Darwin
import Foundation
import SystemConfiguration

struct CommandOutput {
    let exitCode: Int32
    let stdout: String
    let stderr: String
    let timedOut: Bool
    let elapsedMs: Int
}

struct MonotonicDeadline {
    let deadlineNs: UInt64

    init(timeoutMs: Int) {
        let now = DispatchTime.now().uptimeNanoseconds
        let delta = UInt64(max(0, timeoutMs)) * 1_000_000
        let (sum, overflow) = now.addingReportingOverflow(delta)
        self.deadlineNs = overflow ? UInt64.max : sum
    }

    var remainingMs: Int {
        let now = DispatchTime.now().uptimeNanoseconds
        if now >= deadlineNs { return 0 }
        return Int((deadlineNs - now) / 1_000_000)
    }

    var isExpired: Bool {
        DispatchTime.now().uptimeNanoseconds >= deadlineNs
    }
}

enum ShellHelper {
    typealias ProcessLauncher = (
        _ executable: String,
        _ arguments: [String],
        _ environment: [String: String]?,
        _ timeoutSeconds: Double,
        _ token: EpochCancellationToken?,
        _ gate: LocalGateProxy?,
        _ beforeLockBarrier: (() -> Void)?
    ) -> CommandOutput

    private static let launcherLock = NSLock()
    private static var _processLauncher: ProcessLauncher = defaultProcessLauncher
    static let maxControllerResponseBytes: Int = 4 * 1024 * 1024

    static var processLauncher: ProcessLauncher {
        get {
            launcherLock.lock()
            defer { launcherLock.unlock() }
            return _processLauncher
        }
        set {
            launcherLock.lock()
            _processLauncher = newValue
            launcherLock.unlock()
        }
    }

    static func resetProcessLauncher() {
        processLauncher = defaultProcessLauncher
    }

    static func isLoopbackHost(_ host: String) -> Bool {
        let lower = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return lower == "127.0.0.1" || lower == "::1" || lower == "localhost"
    }

    static func copyLiveSystemProxiesDict() -> [String: Any]? {
        SCDynamicStoreCopyProxies(nil) as? [String: Any]
    }

    // MARK: - Default-Deny Subprocess Execution

    /// Raw unauthorized execution is ONLY allowed in `.live` mode.
    /// In `.strictLoopbackAllowlist` and `.localMetadataOnly`, it is ALWAYS denied (exitCode = -3, 0 spawns).
    static func run(
        executable: String,
        arguments: [String],
        environment: [String: String]? = nil,
        timeoutSeconds: Double = 10.0
    ) -> CommandOutput {
        let policy = GuardRuntime.shared.policy
        if policy != .live {
            return CommandOutput(
                exitCode: -3,
                stdout: "",
                stderr: "DENIED: unauthorized subprocess '\(executable)' blocked under \(policy)",
                timedOut: false,
                elapsedMs: 0
            )
        }
        return processLauncher(executable, arguments, environment, timeoutSeconds, nil, nil, nil)
    }

    struct SubprocessDenyError: LocalizedError {
        let message: String
        var errorDescription: String? { message }
    }

    /// Executes a factory-issued `AuthorizedSubprocessRequest` after full second-stage validation
    /// of executable, arguments, category, and endpoint consistency.
    static func run(
        authorized request: AuthorizedSubprocessRequest,
        environment: [String: String]? = nil,
        timeoutSeconds: Double = 10.0,
        token: EpochCancellationToken? = nil,
        gate: LocalGateProxy? = nil,
        beforeLockBarrier: (() -> Void)? = nil
    ) -> CommandOutput {
        if case .failure(let denyErr) = validateAuthorizedRequest(request) {
            return CommandOutput(
                exitCode: -3,
                stdout: "",
                stderr: "DENIED: \(denyErr.message)",
                timedOut: false,
                elapsedMs: 0
            )
        }
        return processLauncher(
            request.executable,
            request.arguments,
            environment,
            timeoutSeconds,
            token,
            gate,
            beforeLockBarrier
        )
    }

    static func validateAuthorizedRequest(_ request: AuthorizedSubprocessRequest) -> Result<Void, SubprocessDenyError> {
        func deny(_ msg: String) -> Result<Void, SubprocessDenyError> { .failure(SubprocessDenyError(message: msg)) }
        let policy = GuardRuntime.shared.policy
        let forbiddenInterpreters: Set<String> = [
            "/bin/sh", "/bin/zsh", "/bin/bash", "/usr/bin/env",
            "/usr/bin/python", "/usr/bin/python3", "/usr/bin/osascript",
            "/usr/bin/perl", "/usr/bin/ruby", "/usr/bin/open"
        ]
        if policy != .live && forbiddenInterpreters.contains(request.executable) {
            return deny("解释器/包装器 \(request.executable) 在非 live 模式下被禁止")
        }

        switch request.category {
        case .localReadOnlyMetadata:
            guard request.expectedEndpoint == nil else {
                return deny("只读元数据命令不得绑定网络端点")
            }
            let matched = AuthorizedSubprocessRequest.allowedReadOnlyMetadataCommands.contains {
                $0.executable == request.executable && $0.arguments == request.arguments
            }
            guard matched else {
                return deny("命令或参数不在只读元数据白名单中：\(request.executable) \(request.arguments.joined(separator: " "))")
            }
            return .success(())

        case .loopbackTestClient(let gatePort):
            guard policy == .strictLoopbackAllowlist else {
                return deny("沙箱测试客户端仅允许在 .strictLoopbackAllowlist 模式下执行")
            }
            guard let expected = request.expectedEndpoint,
                  expected == AuthorizedEndpoint(host: "127.0.0.1", port: gatePort, proto: .tcp) else {
                return deny("测试客户端端点与声明端口不一致")
            }
            guard gatePort != Int(LocalGateProxy.defaultPort), (1024...65535).contains(gatePort) else {
                return deny("测试客户端禁止连接 17897 或非法端口 \(gatePort)")
            }
            guard request.executable == GuardRuntime.selfExecutablePath else {
                return deny("测试客户端可执行路径不匹配当前隔离程序")
            }
            guard request.arguments.count >= 3,
                  request.arguments[0] == "--internal-sandbox-client",
                  request.arguments[1] == "127.0.0.1",
                  Int(request.arguments[2]) == gatePort else {
                return deny("测试客户端实际命令行参数与授权端口 127.0.0.1:\(gatePort) 不一致")
            }
            if case .failure(let err) = GuardRuntime.shared.validateConnect(
                host: "127.0.0.1",
                port: gatePort,
                proto: .tcp,
                kind: .gateListener
            ) {
                return deny(err.localizedDescription)
            }
            return .success(())

        case .loopbackNetworkProbe(let probeKind):
            guard policy != .localMetadataOnly else {
                return deny("只读元数据模式禁止执行网络探针子进程")
            }
            guard let expected = request.expectedEndpoint else {
                return deny("网络探针缺少授权端点绑定")
            }

            switch probeKind {
            case .curlProxy:
                guard request.executable == "/usr/bin/curl" else {
                    return deny("curlProxy 请求的可执行路径必须是 /usr/bin/curl")
                }
                guard expected.host == "127.0.0.1", expected.proto == .tcp else {
                    return deny("curlProxy 仅允许 127.0.0.1 TCP 代理端点")
                }
                // Re-verify actual arguments match expectedEndpoint and forbid proxy bypass flags
                var proxyValues: [String] = []
                var hasEmptyNoProxy = false
                var hasZeroRedirs = false
                var idx = 0
                while idx < request.arguments.count {
                    let arg = request.arguments[idx]
                    if arg == "-6" || arg == "--ipv6" || arg == "-x" || arg == "--unix-socket"
                        || arg.hasPrefix("--socks") || arg.hasPrefix("--proxy=") {
                        return deny("curlProxy 包含被禁止的参数：\(arg)")
                    }
                    if arg == "--proxy" {
                        guard idx + 1 < request.arguments.count else {
                            return deny("curlProxy 缺少 --proxy 值")
                        }
                        proxyValues.append(request.arguments[idx + 1])
                        idx += 2
                        continue
                    }
                    if arg == "--noproxy" {
                        guard idx + 1 < request.arguments.count else {
                            return deny("curlProxy 缺少 --noproxy 值")
                        }
                        if request.arguments[idx + 1] == "" {
                            hasEmptyNoProxy = true
                        } else {
                            return deny("curlProxy 禁止非空 --noproxy 值")
                        }
                        idx += 2
                        continue
                    }
                    if arg == "--max-redirs" {
                        guard idx + 1 < request.arguments.count, request.arguments[idx + 1] == "0" else {
                            return deny("curlProxy 必须设置 --max-redirs 0")
                        }
                        hasZeroRedirs = true
                        idx += 2
                        continue
                    }
                    idx += 1
                }
                let expectedProxyArg = "http://127.0.0.1:\(expected.port)"
                guard proxyValues.count == 1, proxyValues[0] == expectedProxyArg, hasEmptyNoProxy, hasZeroRedirs else {
                    return deny("curlProxy 实际参数与授权代理端点 \(expectedProxyArg) 不一致")
                }

                if policy == .strictLoopbackAllowlist {
                    guard expected.port != Int(LocalGateProxy.defaultPort) else {
                        return deny("隔离模式严禁代理探针访问 17897")
                    }
                    let okAsGate = (try? GuardRuntime.shared.validateConnect(
                        host: "127.0.0.1",
                        port: expected.port,
                        proto: .tcp,
                        kind: .gateListener
                    ).get()) != nil
                    let okAsMock = (try? GuardRuntime.shared.validateConnect(
                        host: "127.0.0.1",
                        port: expected.port,
                        proto: .tcp,
                        kind: .mockTestServer
                    ).get()) != nil
                    guard okAsGate || okAsMock else {
                        return deny("代理端口 127.0.0.1:\(expected.port) 未在测试白名单或活跃门禁中授权")
                    }
                }
                return .success(())

            case .dig:
                guard request.executable == "/usr/bin/dig" else {
                    return deny("dig 请求的可执行路径必须是 /usr/bin/dig")
                }
                var parsedPorts: [Int] = []
                var parsedHosts: [String] = []
                var hasTCPFlag = false
                var idx = 0
                while idx < request.arguments.count {
                    let arg = request.arguments[idx]
                    if arg == "-p" {
                        guard idx + 1 < request.arguments.count, let p = Int(request.arguments[idx + 1]) else {
                            return deny("dig 缺少合法 -p 端口参数")
                        }
                        parsedPorts.append(p)
                        idx += 2
                        continue
                    }
                    if arg.hasPrefix("@") {
                        parsedHosts.append(String(arg.dropFirst()))
                    } else if arg == "+tcp" {
                        hasTCPFlag = true
                    }
                    idx += 1
                }
                guard parsedPorts.count == 1, parsedPorts[0] == expected.port,
                      parsedHosts.count == 1, parsedHosts[0] == expected.host else {
                    return deny("dig 实际参数与授权端点 \(expected.host):\(expected.port) 不一致")
                }
                if expected.proto == .tcp && !hasTCPFlag {
                    return deny("dig 声明 TCP 协议但缺少 +tcp 参数")
                }
                if policy == .strictLoopbackAllowlist {
                    if case .failure(let err) = GuardRuntime.shared.validateConnect(
                        host: expected.host,
                        port: expected.port,
                        proto: expected.proto,
                        kind: .dnsServer
                    ) {
                        return deny(err.localizedDescription)
                    }
                }
                return .success(())
            }
        }
    }

    static func defaultProcessLauncher(
        executable: String,
        arguments: [String],
        environment: [String: String]?,
        timeoutSeconds: Double,
        token: EpochCancellationToken?,
        gate: LocalGateProxy?,
        beforeLockBarrier: (() -> Void)?
    ) -> CommandOutput {
        let started = Date()
        let outPipe = Pipe()
        let errPipe = Pipe()
        var outData = Data()
        var errData = Data()
        let readGroup = DispatchGroup()

        let makeProcess: () -> Process = {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: executable)
            p.arguments = arguments
            if let environment {
                p.environment = environment
            }
            p.standardOutput = outPipe
            p.standardError = errPipe
            return p
        }

        let owner: SandboxChildOwner
        var reservedPermitId: UUID? = nil

        if let token, let gate {
            guard let permitId = token.reserveSpawnPermit(gate: gate) else {
                let ms = Int(Date().timeIntervalSince(started) * 1000)
                return CommandOutput(exitCode: -4, stdout: "", stderr: "cancelled before permit", timedOut: false, elapsedMs: ms)
            }
            reservedPermitId = permitId
            let spawnRes = token.executeSpawnIfPermitted(
                permitId: permitId,
                gate: gate,
                beforeLockBarrier: beforeLockBarrier
            ) {
                let p = makeProcess()
                try p.run()
                return SandboxChildOwner(process: p, label: executable)
            }
            switch spawnRes {
            case .success(let childOwner):
                owner = childOwner
            case .failure(.revokedBeforeSpawn):
                let ms = Int(Date().timeIntervalSince(started) * 1000)
                return CommandOutput(exitCode: -4, stdout: "", stderr: "revoked before spawn", timedOut: false, elapsedMs: ms)
            case .failure(.launchFailed(let error)):
                let ms = Int(Date().timeIntervalSince(started) * 1000)
                return CommandOutput(exitCode: -1, stdout: "", stderr: error.localizedDescription, timedOut: false, elapsedMs: ms)
            }
        } else {
            let p = makeProcess()
            do {
                try p.run()
            } catch {
                let ms = Int(Date().timeIntervalSince(started) * 1000)
                return CommandOutput(exitCode: -1, stdout: "", stderr: error.localizedDescription, timedOut: false, elapsedMs: ms)
            }
            owner = SandboxChildOwner(process: p, label: executable)
        }

        defer {
            if let token, let permitId = reservedPermitId {
                token.markPermitExitedAndReaped(permitId)
            }
        }

        // Close parent's write ends so EOF propagates immediately when child exits
        try? outPipe.fileHandleForWriting.close()
        try? errPipe.fileHandleForWriting.close()

        readGroup.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            outData = outPipe.fileHandleForReading.readDataToEndOfFile()
            readGroup.leave()
        }

        readGroup.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            errData = errPipe.fileHandleForReading.readDataToEndOfFile()
            readGroup.leave()
        }

        let timeoutMs = max(100, Int(timeoutSeconds * 1000))
        let waitRes = owner.waitForExit(timeoutMs: timeoutMs)
        var timedOut = false
        let exitCode: Int32
        switch waitRes {
        case .exited(let status):
            exitCode = status
        case .timedOutUnreaped:
            timedOut = true
            _ = owner.terminateAndReap(freezeFirst: false, graceTimeoutMs: 200, killTimeoutMs: 800)
            exitCode = -2
        }

        _ = readGroup.wait(timeout: .now() + 1.0)
        let ms = Int(Date().timeIntervalSince(started) * 1000)
        let stdout = String(data: outData, encoding: .utf8) ?? ""
        let stderr = String(data: errData, encoding: .utf8) ?? ""
        return CommandOutput(exitCode: exitCode, stdout: stdout, stderr: stderr, timedOut: timedOut, elapsedMs: ms)
    }

    // MARK: - Controlled Subprocess Entrypoints

    static func runMetadata(executable: String, arguments: [String], timeoutSeconds: Double = 4.0) -> CommandOutput {
        guard let req = AuthorizedSubprocessRequest.localMetadata(executable: executable, arguments: arguments) else {
            return CommandOutput(exitCode: -3, stdout: "", stderr: "DENIED: metadata command not whitelisted", timedOut: false, elapsedMs: 0)
        }
        return run(authorized: req, timeoutSeconds: timeoutSeconds)
    }

    private static let transientCurlCodes: Set<Int32> = [6, 7, 16, 18, 22, 28, 35, 52, 55, 56, 92]

    /// Strict proxy fetch through a local numeric Clash/Gate HTTP proxy. NEVER allows direct fallback or redirects.
    /// Integrates with `EpochCancellationToken` atomic spawn permits and interruptible retry backoff.
    static func curlViaProxy(
        url: String,
        proxyPort: Int,
        timeoutSeconds: Int = 12,
        allowHTTP: Bool = false,
        retries: Int = 3,
        token: EpochCancellationToken? = nil,
        gate: LocalGateProxy? = nil,
        beforeLockBarrier: (() -> Void)? = nil,
        onBetweenRetryBarrier: (() -> Void)? = nil
    ) -> CommandOutput {
        guard let req = AuthorizedSubprocessRequest.curlProxy(
            url: url,
            proxyPort: proxyPort,
            timeoutSeconds: timeoutSeconds,
            allowHTTP: allowHTTP,
            statusOnly: false
        ) else {
            return CommandOutput(exitCode: -3, stdout: "", stderr: "DENIED: invalid curl proxy request", timedOut: false, elapsedMs: 0)
        }

        var lastResult = CommandOutput(exitCode: -1, stdout: "", stderr: "", timedOut: false, elapsedMs: 0)
        for attempt in 0...max(0, retries) {
            if attempt > 0 {
                onBetweenRetryBarrier?()
                if let token {
                    guard token.interruptibleWait(milliseconds: 250 * attempt) else {
                        return CommandOutput(exitCode: -4, stdout: "", stderr: "cancelled during retry backoff", timedOut: false, elapsedMs: lastResult.elapsedMs)
                    }
                } else {
                    usleep(useconds_t(250_000 * attempt))
                }
            }
            if token?.isRevoked == true {
                return CommandOutput(exitCode: -4, stdout: "", stderr: "cancelled before attempt", timedOut: false, elapsedMs: lastResult.elapsedMs)
            }
            let res = run(
                authorized: req,
                timeoutSeconds: Double(timeoutSeconds + 2),
                token: token,
                gate: gate,
                beforeLockBarrier: (attempt == 0) ? beforeLockBarrier : nil
            )
            lastResult = res
            if res.exitCode == 0 || res.exitCode == -3 || res.exitCode == -4 {
                return res
            }
            if !transientCurlCodes.contains(res.exitCode) && !res.timedOut {
                return res
            }
        }
        return lastResult
    }

    static func probeHTTPStatusViaProxy(
        url: String,
        proxyPort: Int,
        timeoutSeconds: Int = 8,
        allowHTTP: Bool = false,
        token: EpochCancellationToken? = nil,
        gate: LocalGateProxy? = nil
    ) -> CommandOutput {
        guard let req = AuthorizedSubprocessRequest.curlProxy(
            url: url,
            proxyPort: proxyPort,
            timeoutSeconds: timeoutSeconds,
            allowHTTP: allowHTTP,
            statusOnly: true
        ) else {
            return CommandOutput(exitCode: -3, stdout: "", stderr: "DENIED: invalid status probe request", timedOut: false, elapsedMs: 0)
        }
        return run(authorized: req, timeoutSeconds: Double(timeoutSeconds + 2), token: token, gate: gate)
    }

    static func digQuery(
        host: String,
        port: Int,
        proto: NetworkTransportProto = .udp,
        recordType: String = "TXT",
        domain: String,
        timeoutSeconds: Int = 4
    ) -> CommandOutput {
        guard let req = AuthorizedSubprocessRequest.dig(
            host: host,
            port: port,
            proto: proto,
            recordType: recordType,
            domain: domain,
            timeoutSeconds: timeoutSeconds
        ) else {
            return CommandOutput(exitCode: -3, stdout: "", stderr: "DENIED: invalid dig request", timedOut: false, elapsedMs: 0)
        }
        return run(authorized: req, timeoutSeconds: Double(timeoutSeconds + 2))
    }

    /// Direct IPv6 literal probe. Strictly disabled in `.strictLoopbackAllowlist` and `.localMetadataOnly`.
    static func probeDirectIPv6Literal(timeoutSeconds: Int = 4) -> CommandOutput {
        let policy = GuardRuntime.shared.policy
        if policy != .live {
            return CommandOutput(
                exitCode: -3,
                stdout: "",
                stderr: "DENIED: direct IPv6 literal probe blocked under \(policy)",
                timedOut: false,
                elapsedMs: 0
            )
        }
        return run(
            executable: "/usr/bin/curl",
            arguments: [
                "-6", "--disable", "--noproxy", "*",
                "--connect-timeout", "\(max(1, min(3, timeoutSeconds)))",
                "--max-time", "\(max(1, timeoutSeconds))",
                "-sS", "https://[2606:4700:4700::1111]/cdn-cgi/trace"
            ],
            timeoutSeconds: Double(timeoutSeconds + 2)
        )
    }

    // MARK: - Non-Blocking POSIX Sockets with MonotonicDeadline & 4MB Cap

    private static func setNonBlockingAndNoSigPipe(_ fd: Int32) -> Bool {
        let flags = fcntl(fd, F_GETFL, 0)
        guard flags >= 0, fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0 else { return false }
        var one: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        return true
    }

    private static func pollWait(fd: Int32, events: Int16, deadline: MonotonicDeadline) -> Bool {
        while true {
            let rem = deadline.remainingMs
            if rem <= 0 { return false }
            var pfd = pollfd(fd: fd, events: events, revents: 0)
            let rc = poll(&pfd, 1, Int32(min(rem, Int(Int32.max))))
            if rc > 0 {
                return (pfd.revents & (events | Int16(POLLERR | POLLHUP | POLLNVAL))) != 0
            }
            if rc == 0 {
                return false
            }
            if errno == EINTR {
                continue
            }
            return false
        }
    }

    private static func nonBlockingConnect(fd: Int32, addrPtr: UnsafePointer<sockaddr>, addrLen: socklen_t, deadline: MonotonicDeadline) -> Bool {
        let rc = connect(fd, addrPtr, addrLen)
        if rc == 0 { return true }
        if errno != EINPROGRESS { return false }
        guard pollWait(fd: fd, events: Int16(POLLOUT), deadline: deadline) else { return false }
        var soErr: Int32 = 0
        var len = socklen_t(MemoryLayout<Int32>.size)
        guard getsockopt(fd, SOL_SOCKET, SO_ERROR, &soErr, &len) == 0 else { return false }
        return soErr == 0
    }

    private static func nonBlockingSendAll(fd: Int32, data: Data, deadline: MonotonicDeadline) -> Bool {
        return data.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return true }
            var offset = 0
            while offset < rawBuf.count {
                if deadline.isExpired { return false }
                let n = send(fd, base.advanced(by: offset), rawBuf.count - offset, 0)
                if n > 0 {
                    offset += n
                } else if n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) {
                    if !pollWait(fd: fd, events: Int16(POLLOUT), deadline: deadline) { return false }
                } else if n < 0 && errno == EINTR {
                    continue
                } else {
                    return false
                }
            }
            return true
        }
    }

    private static func nonBlockingRecvAll(fd: Int32, deadline: MonotonicDeadline, maxBytes: Int = maxControllerResponseBytes) -> Data? {
        var response = Data()
        var buf = [UInt8](repeating: 0, count: 4096)
        while true {
            if deadline.isExpired { return nil }
            let n = recv(fd, &buf, buf.count, 0)
            if n > 0 {
                if response.count + n > maxBytes {
                    return nil
                }
                response.append(buf, count: n)
            } else if n == 0 {
                return response
            } else if errno == EAGAIN || errno == EWOULDBLOCK {
                if !pollWait(fd: fd, events: Int16(POLLIN), deadline: deadline) { return nil }
            } else if errno == EINTR {
                continue
            } else {
                return nil
            }
        }
    }

    static func isTCPPortOpen(host: String = "127.0.0.1", port: Int, deadline: MonotonicDeadline? = nil) -> Bool {
        if GuardRuntime.shared.policy == .localMetadataOnly { return false }
        if GuardRuntime.shared.policy == .strictLoopbackAllowlist {
            let okMock = (try? GuardRuntime.shared.validateConnect(host: host, port: port, proto: .tcp, kind: .mockTestServer).get()) != nil
            let okGate = (try? GuardRuntime.shared.validateConnect(host: host, port: port, proto: .tcp, kind: .gateListener).get()) != nil
            let okCtrl = (try? GuardRuntime.shared.validateConnect(host: host, port: port, proto: .tcp, kind: .controller).get()) != nil
            guard okMock || okGate || okCtrl else { return false }
        }
        guard let p = UInt16(exactly: port) else { return false }
        let effDeadline = deadline ?? MonotonicDeadline(timeoutMs: 800)
        if effDeadline.isExpired { return false }

        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { _ = close(fd) }
        guard setNonBlockingAndNoSigPipe(fd) else { return false }

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = p.bigEndian
        let targetHost = (host == "localhost") ? "127.0.0.1" : host
        guard targetHost.withCString({ inet_pton(AF_INET, $0, &addr.sin_addr) == 1 }) else { return false }

        return withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                nonBlockingConnect(fd: fd, addrPtr: $0, addrLen: socklen_t(MemoryLayout<sockaddr_in>.size), deadline: effDeadline)
            }
        }
    }

    /// Non-blocking POSIX Unix socket HTTP GET honoring MonotonicDeadline and 4MB cap (zero subprocesses).
    static func fastUnixSocketGET(socketPath: String, path: String, deadline: MonotonicDeadline? = nil) -> Data? {
        if case .failure = GuardRuntime.shared.validateControllerConnect(.unixSocket(socketPath)) {
            return nil
        }
        let effDeadline = deadline ?? MonotonicDeadline(timeoutMs: 800)
        if effDeadline.isExpired { return nil }

        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        defer { _ = close(fd) }
        guard setNonBlockingAndNoSigPipe(fd) else { return nil }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(socketPath.utf8)
        let maxLen = MemoryLayout.size(ofValue: addr.sun_path)
        guard pathBytes.count < maxLen else { return nil }
        withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
            ptr.withMemoryRebound(to: UInt8.self, capacity: maxLen) { dst in
                for i in 0..<pathBytes.count { dst[i] = pathBytes[i] }
                dst[pathBytes.count] = 0
            }
        }

        let connected = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                nonBlockingConnect(fd: fd, addrPtr: $0, addrLen: socklen_t(MemoryLayout<sockaddr_un>.size), deadline: effDeadline)
            }
        }
        guard connected else { return nil }

        let req = "GET \(path) HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        guard let reqData = req.data(using: .utf8),
              nonBlockingSendAll(fd: fd, data: reqData, deadline: effDeadline),
              let response = nonBlockingRecvAll(fd: fd, deadline: effDeadline) else {
            return nil
        }

        return extractHTTPBody(from: response)
    }

    /// Non-blocking POSIX TCP HTTP GET for Clash TCP external-controller honoring MonotonicDeadline and 4MB cap.
    /// NEVER sends controller secret to a non-loopback host.
    static func fastTCPControllerGET(
        host: String,
        port: Int,
        secret: String?,
        path: String,
        deadline: MonotonicDeadline? = nil
    ) -> Data? {
        // Never send secret to non-loopback host
        if let secret, !secret.isEmpty, !isLoopbackHost(host) {
            GuardLogger.shared.warn("拒绝向非本机回环控制器 (\(host):\(port)) 发送认证 secret")
            return nil
        }
        if case .failure = GuardRuntime.shared.validateControllerConnect(.tcp(host: host, port: port, secret: secret)) {
            return nil
        }
        guard let p = UInt16(exactly: port) else { return nil }
        let effDeadline = deadline ?? MonotonicDeadline(timeoutMs: 800)
        if effDeadline.isExpired { return nil }

        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        defer { _ = close(fd) }
        guard setNonBlockingAndNoSigPipe(fd) else { return nil }

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = p.bigEndian
        let targetHost = (host == "localhost") ? "127.0.0.1" : host
        guard targetHost.withCString({ inet_pton(AF_INET, $0, &addr.sin_addr) == 1 }) else { return nil }

        let connected = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                nonBlockingConnect(fd: fd, addrPtr: $0, addrLen: socklen_t(MemoryLayout<sockaddr_in>.size), deadline: effDeadline)
            }
        }
        guard connected else { return nil }

        var req = "GET \(path) HTTP/1.0\r\nHost: \(host):\(port)\r\nConnection: close\r\n"
        if let secret, !secret.isEmpty {
            req += "Authorization: Bearer \(secret)\r\n"
        }
        req += "\r\n"
        guard let reqData = req.data(using: .utf8),
              nonBlockingSendAll(fd: fd, data: reqData, deadline: effDeadline),
              let response = nonBlockingRecvAll(fd: fd, deadline: effDeadline) else {
            return nil
        }

        return extractHTTPBody(from: response)
    }

    private static func extractHTTPBody(from response: Data) -> Data? {
        guard let headerEnd = response.range(of: Data("\r\n\r\n".utf8)) else { return nil }
        let headerText = String(data: response[..<headerEnd.lowerBound], encoding: .utf8) ?? ""
        // Validate 2xx HTTP status line
        let firstLine = headerText.split(separator: "\r\n", maxSplits: 1).first.map(String.init) ?? ""
        let statusParts = firstLine.split(separator: " ")
        guard statusParts.count >= 2, let code = Int(statusParts[1]), (200...299).contains(code) else {
            return nil
        }
        let rawBody = Data(response[headerEnd.upperBound...])
        if headerText.lowercased().contains("transfer-encoding: chunked") {
            return decodeChunked(rawBody)
        }
        return rawBody
    }

    private static func decodeChunked(_ data: Data) -> Data {
        var out = Data()
        var idx = data.startIndex
        let crlf = Data("\r\n".utf8)
        while idx < data.endIndex {
            guard let lineEnd = data.range(of: crlf, in: idx..<data.endIndex) else { break }
            let sizeLine = String(data: data[idx..<lineEnd.lowerBound], encoding: .utf8)?
                .split(separator: ";").first?
                .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            guard let chunkSize = Int(sizeLine, radix: 16), chunkSize > 0 else { break }
            let chunkStart = lineEnd.upperBound
            guard let chunkEnd = data.index(chunkStart, offsetBy: chunkSize, limitedBy: data.endIndex) else { break }
            out.append(data[chunkStart..<chunkEnd])
            idx = data.index(chunkEnd, offsetBy: 2, limitedBy: data.endIndex) ?? data.endIndex
        }
        return out
    }

    /// Unified zero-subprocess non-blocking GET across Unix socket and TCP Clash controllers.
    static func fastQueryController(endpoint: ControllerEndpoint, path: String, deadline: MonotonicDeadline? = nil) -> Data? {
        let normalized = path.hasPrefix("/") ? path : "/\(path)"
        switch endpoint {
        case .unixSocket(let socketPath):
            return fastUnixSocketGET(socketPath: socketPath, path: normalized, deadline: deadline)
        case .tcp(let host, let port, let secret):
            return fastTCPControllerGET(host: host, port: port, secret: secret, path: normalized, deadline: deadline)
        case .none:
            return nil
        }
    }

    /// Query Clash external controller API (read-only GET) via non-blocking POSIX socket (zero subprocesses).
    static func queryController(endpoint: ControllerEndpoint, path: String, timeoutSeconds: Int = 4) -> Data? {
        return fastQueryController(endpoint: endpoint, path: path, deadline: MonotonicDeadline(timeoutMs: timeoutSeconds * 1000))
    }

    /// Checks whether a PID is alive (works even for root-owned processes where kill() returns EPERM).
    static func isPidAlive(_ pid: Int32) -> Bool {
        if kill(pid, 0) == 0 { return true }
        return errno == EPERM
    }
}
