import Darwin
import Foundation

enum LaunchTarget: String, Codable, CaseIterable, Identifiable {
    case desktopApp = "desktop"
    case cliTerminal = "cli"

    var id: String { rawValue }

    var displayName: String {
        switch self {
        case .desktopApp: return "Claude 桌面端"
        case .cliTerminal: return "Claude Code 终端"
        }
    }

    var systemImage: String {
        switch self {
        case .desktopApp: return "macwindow"
        case .cliTerminal: return "terminal"
        }
    }
}

enum TerminalChoice: String, Codable, CaseIterable, Identifiable {
    case auto = "auto"
    case ghostty = "ghostty"
    case terminal = "terminal"
    case iterm = "iterm"

    var id: String { rawValue }

    var displayName: String {
        switch self {
        case .auto: return "自动选择"
        case .ghostty: return "Ghostty"
        case .terminal: return "Terminal"
        case .iterm: return "iTerm2"
        }
    }
}

enum AppThemeMode: String, Codable, CaseIterable, Identifiable {
    case light = "light"
    case dark = "dark"

    var id: String { rawValue }

    var displayName: String {
        switch self {
        case .light: return "明亮"
        case .dark: return "黑夜"
        }
    }

    var systemImage: String {
        switch self {
        case .light: return "sun.max.fill"
        case .dark: return "moon.stars.fill"
        }
    }
}

// MARK: - Isolated GuardPaths & Atomic 0600 Writer

struct GuardPaths: Equatable {
    let appSupportDir: URL
    let logsDir: URL
    let cachesDir: URL
    let runTempDirURL: URL?

    var configURL: URL { appSupportDir.appendingPathComponent("config.json") }
    var scoreCacheURL: URL { appSupportDir.appendingPathComponent("score-cache.json") }
    var logURL: URL { logsDir.appendingPathComponent("claude-guard.log") }

    static let live: GuardPaths = {
        let home = FileManager.default.homeDirectoryForCurrentUser
        return GuardPaths(
            appSupportDir: home.appendingPathComponent("Library/Application Support/claude-guard", isDirectory: true),
            logsDir: home.appendingPathComponent("Library/Logs", isDirectory: true),
            cachesDir: home.appendingPathComponent("Library/Caches/claude-guard", isDirectory: true),
            runTempDirURL: nil
        )
    }()

    private static let lock = NSLock()
    private static var _current: GuardPaths = .live
    private static var _writeProtectLive: Bool = false

    static var current: GuardPaths {
        get {
            lock.lock()
            defer { lock.unlock() }
            return _current
        }
        set {
            lock.lock()
            _current = newValue
            lock.unlock()
        }
    }

    static var writeProtectLivePaths: Bool {
        get {
            lock.lock()
            defer { lock.unlock() }
            return _writeProtectLive
        }
        set {
            lock.lock()
            _writeProtectLive = newValue
            lock.unlock()
        }
    }

    static func isWriteProtected(url: URL) -> Bool {
        guard writeProtectLivePaths else { return false }
        let path = url.standardizedFileURL.path
        let liveAppSupport = live.appSupportDir.standardizedFileURL.path
        let liveCaches = live.cachesDir.standardizedFileURL.path
        let liveLog = live.logURL.standardizedFileURL.path
        if path == liveLog { return true }
        if path == liveAppSupport || path.hasPrefix(liveAppSupport + "/") { return true }
        if path == liveCaches || path.hasPrefix(liveCaches + "/") { return true }
        return false
    }

    static func makeIsolatedTempRun(runId: String = UUID().uuidString) throws -> GuardPaths {
        let fm = FileManager.default
        let root = fm.temporaryDirectory.appendingPathComponent("claude-guard-run-\(runId)", isDirectory: true)
        let appSupport = root.appendingPathComponent("app-support", isDirectory: true)
        let logs = root.appendingPathComponent("logs", isDirectory: true)
        let caches = root.appendingPathComponent("caches", isDirectory: true)

        for dir in [root, appSupport, logs, caches] {
            try fm.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            _ = chmod(dir.path, 0o700)
        }
        GuardRuntime.shared.registerTempDir(root)
        return GuardPaths(appSupportDir: appSupport, logsDir: logs, cachesDir: caches, runTempDirURL: root)
    }

    static func cleanupTempRun(_ paths: GuardPaths) {
        guard let root = paths.runTempDirURL else { return }
        try? FileManager.default.removeItem(at: root)
        GuardRuntime.shared.unregisterTempDir(root)
    }
}

enum SecureFileWriter {
    enum WriteError: LocalizedError, Equatable {
        case writeProtected(String)
        case posix(operation: String, code: Int32)
        case permissionMismatch(expected: mode_t, actual: mode_t)

        var errorDescription: String? {
            switch self {
            case .writeProtected(let path):
                return "目标路径处于写保护状态，禁止写入：\(path)"
            case .posix(let op, let code):
                return "原子写入失败 [\(op)] errno=\(code): \(String(cString: strerror(code)))"
            case .permissionMismatch(let expected, let actual):
                return String(format: "文件权限校验失败：期望 %04o 实际 %04o", expected, actual)
            }
        }
    }

    static func writeAtomic0600(_ data: Data, to url: URL) throws {
        if GuardPaths.isWriteProtected(url: url) {
            throw WriteError.writeProtected(url.path)
        }
        let dir = url.deletingLastPathComponent()
        if GuardPaths.isWriteProtected(url: dir) {
            throw WriteError.writeProtected(dir.path)
        }
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)

        let tmpName = ".\(url.lastPathComponent).tmp.\(UUID().uuidString)"
        let tmpURL = dir.appendingPathComponent(tmpName)
        let tmpPath = tmpURL.path

        let fd = open(tmpPath, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
        if fd < 0 {
            throw WriteError.posix(operation: "open", code: errno)
        }

        var moved = false
        defer {
            if !moved {
                _ = unlink(tmpPath)
            }
        }

        do {
            try data.withUnsafeBytes { rawBuf in
                guard let base = rawBuf.baseAddress else { return }
                var written = 0
                while written < rawBuf.count {
                    let n = write(fd, base.advanced(by: written), rawBuf.count - written)
                    if n < 0 {
                        if errno == EINTR { continue }
                        throw WriteError.posix(operation: "write", code: errno)
                    }
                    written += n
                }
            }

            if fchmod(fd, 0o600) != 0 {
                throw WriteError.posix(operation: "fchmod", code: errno)
            }

            if fsync(fd) != 0 {
                throw WriteError.posix(operation: "fsync", code: errno)
            }

            var st = stat()
            if fstat(fd, &st) != 0 {
                throw WriteError.posix(operation: "fstat", code: errno)
            }
            let mode = st.st_mode & 0o777
            if mode != 0o600 {
                throw WriteError.permissionMismatch(expected: 0o600, actual: mode)
            }

            if close(fd) != 0 {
                throw WriteError.posix(operation: "close", code: errno)
            }
        } catch {
            _ = close(fd)
            throw error
        }

        if rename(tmpPath, url.path) != 0 {
            throw WriteError.posix(operation: "rename", code: errno)
        }
        moved = true
    }
}

// MARK: - Subscription Profiles & GuardConfig

struct ClashProfileInfo: Codable, Equatable, Hashable, Identifiable {
    var uid: String
    var name: String
    var host: String
    var url: String
    var isCurrent: Bool = false

    var id: String { uid }

    var displayName: String {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmed.isEmpty { return trimmed }
        if !uid.isEmpty { return "UID: \(uid)" }
        return "未命名订阅"
    }
}

struct AllowedSubscriptionProfile: Codable, Equatable, Hashable, Identifiable {
    var id: UUID = UUID()
    var url: String = ""
    var host: String = ""
    var name: String = ""
    var uid: String = ""

    enum CodingKeys: String, CodingKey {
        case id, url, host, name, uid
    }

    init(id: UUID = UUID(), url: String = "", host: String = "", name: String = "", uid: String = "") {
        self.id = id
        self.url = url
        self.host = host
        self.name = name
        self.uid = uid
    }

    init(from clashProfile: ClashProfileInfo) {
        self.id = UUID()
        self.url = clashProfile.url.trimmingCharacters(in: .whitespacesAndNewlines)
        if !clashProfile.host.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            self.host = clashProfile.host.trimmingCharacters(in: .whitespacesAndNewlines)
        } else if let parsedHost = URLComponents(string: self.url)?.host {
            self.host = parsedHost
        } else {
            self.host = ""
        }
        self.name = clashProfile.name.trimmingCharacters(in: .whitespacesAndNewlines)
        self.uid = clashProfile.uid.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decodeIfPresent(UUID.self, forKey: .id) ?? UUID()
        url = try c.decodeIfPresent(String.self, forKey: .url) ?? ""
        host = try c.decodeIfPresent(String.self, forKey: .host) ?? ""
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        uid = try c.decodeIfPresent(String.self, forKey: .uid) ?? ""
    }

    var isConfigured: Bool {
        !url.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            || !host.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            || !uid.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            || !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    var effectiveHost: String {
        let h = host.trimmingCharacters(in: .whitespacesAndNewlines)
        if !h.isEmpty { return h }
        let u = url.trimmingCharacters(in: .whitespacesAndNewlines)
        if !u.isEmpty, let parsed = URLComponents(string: u)?.host, !parsed.isEmpty {
            return parsed
        }
        return ""
    }

    var displayTitle: String {
        let n = name.trimmingCharacters(in: .whitespacesAndNewlines)
        if !n.isEmpty { return n }
        let h = effectiveHost
        if !h.isEmpty { return IPMasker.maskPublicIPs(h) }
        let u = uid.trimmingCharacters(in: .whitespacesAndNewlines)
        if !u.isEmpty { return "UID: \(u)" }
        return "未命名订阅"
    }

    /// Strict identity match against a Clash profile item for multi-select checkboxes in Settings.
    /// Matches by normalized URL when URL is present; falls back to UID when rule has no URL.
    func matchesClashProfileSelection(_ profile: ClashProfileInfo) -> Bool {
        let myURL = CheckEngine.normalizeSubscriptionURL(url)
        let profileURL = CheckEngine.normalizeSubscriptionURL(profile.url)
        if !myURL.isEmpty {
            return !profileURL.isEmpty && myURL == profileURL
        }
        let myUID = uid.trimmingCharacters(in: .whitespacesAndNewlines)
        if !myUID.isEmpty && !profile.uid.isEmpty {
            return myUID == profile.uid
        }
        return false
    }
}

struct GuardConfig: Codable, Equatable {
    // Clean generic defaults (personal values live in ~/Library/Application Support/claude-guard/config.json)
    var expectedIP: String = ""
    var expectedCountry: String = "JP"
    var minScore: Double = 85.0
    var expectedProfileUID: String = ""
    var expectedProfileName: String = ""
    var expectedProfileHost: String = ""
    var expectedProfileURL: String = ""
    var allowedProfiles: [AllowedSubscriptionProfile] = []
    var launchTarget: LaunchTarget = .desktopApp
    var terminalChoice: TerminalChoice = .auto
    var cliWorkingDirectory: String = FileManager.default.homeDirectoryForCurrentUser.path
    var maxLatencyMs: Int = 6000
    var requireGlobalMode: Bool = true
    var requireLuLu: Bool = FileManager.default.fileExists(atPath: "/Applications/LuLu.app")
    var requireLuLuStrictLocalhost: Bool = true
    var enableDirectIPv6Probe: Bool = false
    var themeMode: AppThemeMode = .light

    enum CodingKeys: String, CodingKey {
        case expectedIP, expectedCountry, minScore, expectedProfileUID, expectedProfileName, expectedProfileHost, expectedProfileURL
        case allowedProfiles
        case launchTarget, terminalChoice, cliWorkingDirectory, maxLatencyMs, requireGlobalMode, requireLuLu, requireLuLuStrictLocalhost
        case enableDirectIPv6Probe, themeMode
    }

    init() {}

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let def = GuardConfig()
        expectedIP = try c.decodeIfPresent(String.self, forKey: .expectedIP) ?? def.expectedIP
        expectedCountry = try c.decodeIfPresent(String.self, forKey: .expectedCountry) ?? def.expectedCountry
        minScore = try c.decodeIfPresent(Double.self, forKey: .minScore) ?? def.minScore
        expectedProfileUID = try c.decodeIfPresent(String.self, forKey: .expectedProfileUID) ?? def.expectedProfileUID
        expectedProfileName = try c.decodeIfPresent(String.self, forKey: .expectedProfileName) ?? def.expectedProfileName
        expectedProfileHost = try c.decodeIfPresent(String.self, forKey: .expectedProfileHost) ?? def.expectedProfileHost
        expectedProfileURL = try c.decodeIfPresent(String.self, forKey: .expectedProfileURL) ?? def.expectedProfileURL
        if c.contains(.allowedProfiles) {
            allowedProfiles = try c.decodeIfPresent([AllowedSubscriptionProfile].self, forKey: .allowedProfiles) ?? []
        } else {
            let legacy = AllowedSubscriptionProfile(
                url: expectedProfileURL,
                host: expectedProfileHost,
                name: expectedProfileName,
                uid: expectedProfileUID
            )
            allowedProfiles = legacy.isConfigured ? [legacy] : []
        }
        launchTarget = try c.decodeIfPresent(LaunchTarget.self, forKey: .launchTarget) ?? def.launchTarget
        terminalChoice = try c.decodeIfPresent(TerminalChoice.self, forKey: .terminalChoice) ?? def.terminalChoice
        cliWorkingDirectory = try c.decodeIfPresent(String.self, forKey: .cliWorkingDirectory) ?? def.cliWorkingDirectory
        maxLatencyMs = try c.decodeIfPresent(Int.self, forKey: .maxLatencyMs) ?? def.maxLatencyMs
        requireGlobalMode = try c.decodeIfPresent(Bool.self, forKey: .requireGlobalMode) ?? def.requireGlobalMode
        requireLuLu = try c.decodeIfPresent(Bool.self, forKey: .requireLuLu) ?? def.requireLuLu
        requireLuLuStrictLocalhost = try c.decodeIfPresent(Bool.self, forKey: .requireLuLuStrictLocalhost) ?? true
        enableDirectIPv6Probe = try c.decodeIfPresent(Bool.self, forKey: .enableDirectIPv6Probe) ?? false
        themeMode = try c.decodeIfPresent(AppThemeMode.self, forKey: .themeMode) ?? .light
    }

    /// Whether the minimum required onboarding fields (expected exit IPv4 & at least one allowed subscription) are configured.
    var isSetupComplete: Bool {
        !expectedIP.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && !effectiveAllowedProfiles.isEmpty
    }

    /// Effective configured subscription allowlist.
    /// Uses `allowedProfiles` when populated; falls back to legacy single-profile fields when `allowedProfiles` is empty.
    var effectiveAllowedProfiles: [AllowedSubscriptionProfile] {
        let explicit = allowedProfiles.filter(\.isConfigured)
        if !explicit.isEmpty {
            return explicit
        }
        let legacy = AllowedSubscriptionProfile(
            url: expectedProfileURL,
            host: expectedProfileHost,
            name: expectedProfileName,
            uid: expectedProfileUID
        )
        return legacy.isConfigured ? [legacy] : []
    }

    /// Normalizes & deduplicates `allowedProfiles` and syncs legacy single-profile fields for backward compatibility.
    mutating func normalizeAndSyncAllowedProfiles() {
        var cleaned: [AllowedSubscriptionProfile] = []
        var seenKeys: Set<String> = []
        for var entry in allowedProfiles {
            entry.url = entry.url.trimmingCharacters(in: .whitespacesAndNewlines)
            entry.host = entry.host.trimmingCharacters(in: .whitespacesAndNewlines)
            entry.name = entry.name.trimmingCharacters(in: .whitespacesAndNewlines)
            entry.uid = entry.uid.trimmingCharacters(in: .whitespacesAndNewlines)
            if !entry.url.isEmpty, let parsedHost = URLComponents(string: entry.url)?.host, !parsedHost.isEmpty {
                entry.host = parsedHost
            }
            guard entry.isConfigured else { continue }
            let normURL = CheckEngine.normalizeSubscriptionURL(entry.url)
            let dedupKey = !normURL.isEmpty
                ? "url:\(normURL)"
                : "meta:\(entry.uid)|\(entry.host.lowercased())|\(entry.name)"
            if seenKeys.insert(dedupKey).inserted {
                cleaned.append(entry)
            }
        }
        allowedProfiles = cleaned
        if let first = cleaned.first {
            expectedProfileURL = first.url
            expectedProfileHost = first.host
            expectedProfileName = first.name
            expectedProfileUID = first.uid
        } else {
            expectedProfileURL = ""
            expectedProfileHost = ""
            expectedProfileName = ""
            expectedProfileUID = ""
        }
    }

    static var configURL: URL {
        GuardPaths.current.configURL
    }

    static func load(from paths: GuardPaths = GuardPaths.current) -> GuardConfig {
        let url = paths.configURL
        guard let data = try? Data(contentsOf: url),
              let decoded = try? JSONDecoder().decode(GuardConfig.self, from: data) else {
            return GuardConfig()
        }
        return decoded
    }

    func saveThrowing(to paths: GuardPaths = GuardPaths.current) throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(self)
        try SecureFileWriter.writeAtomic0600(data, to: paths.configURL)
    }

    func save(to paths: GuardPaths = GuardPaths.current) {
        do {
            try saveThrowing(to: paths)
        } catch {
            GuardLogger.shared.error("保存配置失败：\(error.localizedDescription)")
        }
    }
}

// MARK: - Clash & Explicit Three-State Route Models

enum ClashClientType: String {
    case clashVergeRev = "Clash Verge Rev"
    case mihomoParty = "Mihomo Party"
    case unknown = "未检测到 Clash 客户端"
}

enum ControllerEndpoint: Equatable, Hashable {
    case unixSocket(String)
    case tcp(host: String, port: Int, secret: String?)
    case none

    var displayDescription: String {
        switch self {
        case .unixSocket(let path):
            return "unix:\(path)"
        case .tcp(let host, let port, _):
            return "\(host):\(port)"
        case .none:
            return "未检测到"
        }
    }
}

enum RouteResolutionStatus: Equatable {
    case verified(leafNode: String, routeGroup: String, dialerProxy: String?)
    case unverified(reason: String)
    case denied(reason: String)

    var leafNode: String? {
        if case .verified(let leaf, _, _) = self { return leaf }
        return nil
    }
}

enum OutboundGateDecision: Equatable {
    case allowed(leafNode: String)
    case blocked(reason: String)
}

enum DestinationGateDecision: Equatable {
    case allowed(host: String, leafNode: String)
    case blocked(host: String, reason: String)
}

struct ClashEnvironment {
    static let businessHosts: [String] = ["claude.ai", "anthropic.com", "api.anthropic.com"]
    static let auxiliaryHosts: [String] = ["ipinfo.io", "ip.net.coffee", "ip-api.com", "ipwho.is"]
    static let allRequiredHosts: [String] = businessHosts + auxiliaryHosts

    var clientType: ClashClientType = .unknown
    var configDir: String = ""
    var proxyPort: Int = 7897
    var dnsEnabled: Bool = false
    var dnsListenHost: String = "127.0.0.1"
    var dnsListenPort: Int = 53
    var controller: ControllerEndpoint = .none
    var controllerVerifiedLocal: Bool = false
    var unsafeEndpointReason: String? = nil
    var coreRunning: Bool = false
    var coreProcessName: String = ""
    var corePid: Int32? = nil
    var guiRunning: Bool = false
    var luluInstalled: Bool = false
    var luluAppRunning: Bool = false
    var luluAppPid: Int32? = nil
    var luluExtensionRunning: Bool = false
    var luluExtensionPid: Int32? = nil
    var currentProfileUID: String? = nil
    var currentProfileName: String? = nil
    var currentProfileHost: String? = nil
    var currentProfileURL: String? = nil
    var availableProfiles: [ClashProfileInfo] = []
    var mode: String? = nil
    var tunEnabled: Bool = false
    var coreIPv6: Bool? = nil
    var selectedNode: String? = nil
    var selectedNodeType: String? = nil
    var selectedNodeDialerProxy: String? = nil
    var effectiveRouteGroup: String = "GLOBAL"
    var ruleRouteWarning: String? = nil
    var businessRouteStatus: RouteResolutionStatus = .unverified(reason: "尚未完成路由解析")
    var destinationRoutes: [String: RouteResolutionStatus] = [:]
    var subscriptionProxyNames: [String] = []
    var proxyURL: String { "http://127.0.0.1:\(proxyPort)" }
}

// MARK: - Three-Layer Policy, PortReleaseLease, AuthorizedSubprocessRequest & GuardRuntime

enum NetworkAccessPolicy: Equatable {
    case live
    case localMetadataOnly
    case strictLoopbackAllowlist
}

enum NetworkTransportProto: String, Equatable, Hashable {
    case tcp
    case udp
    case unix
}

enum ConnectTargetKind: Equatable {
    case mockTestServer
    case gateListener
    case gateUpstream
    case controller
    case dnsServer
}

struct AuthorizedEndpoint: Equatable, Hashable {
    let host: String
    let port: Int
    let proto: NetworkTransportProto
}

struct PortReleaseLease: Equatable {
    let port: UInt16
    let ownerEpoch: UInt64
    let gateInstanceId: UUID
    var listenerReleased: Bool
    var probesDrained: Bool

    var isFullyReleased: Bool {
        listenerReleased && probesDrained
    }
}

enum SubprocessProbeKind: Equatable {
    case curlProxy
    case dig
}

enum SubprocessCategory: Equatable {
    case localReadOnlyMetadata
    case loopbackTestClient(gatePort: Int)
    case loopbackNetworkProbe(SubprocessProbeKind)
}

/// Immutable, factory-issued subprocess execution request validated before spawn.
struct AuthorizedSubprocessRequest: Equatable {
    let executable: String
    let arguments: [String]
    let category: SubprocessCategory
    let expectedEndpoint: AuthorizedEndpoint?

    private init(
        executable: String,
        arguments: [String],
        category: SubprocessCategory,
        expectedEndpoint: AuthorizedEndpoint?
    ) {
        self.executable = executable
        self.arguments = arguments
        self.category = category
        self.expectedEndpoint = expectedEndpoint
    }

    static let allowedReadOnlyMetadataCommands: [(executable: String, arguments: [String])] = [
        ("/bin/ps", ["-axww", "-o", "pid=,args="]),
        ("/bin/ps", ["-axo", "pid=,ppid="]),
        ("/bin/ps", ["-axo", "pid=,ppid=,args="]),
        ("/sbin/ifconfig", []),
        ("/usr/sbin/scutil", ["--proxy"]),
        ("/usr/bin/systemextensionsctl", ["list"])
    ]

    /// Category A: Fixed local read-only metadata whitelist (forbids all interpreters/wrappers).
    static func localMetadata(executable: String, arguments: [String]) -> AuthorizedSubprocessRequest? {
        guard allowedReadOnlyMetadataCommands.contains(where: { $0.executable == executable && $0.arguments == arguments }) else {
            return nil
        }
        return AuthorizedSubprocessRequest(
            executable: executable,
            arguments: arguments,
            category: .localReadOnlyMetadata,
            expectedEndpoint: nil
        )
    }

    /// Category B: Narrow loopback sandbox test client bound to an authorized gate port (!= 17897).
    static func loopbackTestClient(gatePort: Int, extraArgs: [String] = []) -> AuthorizedSubprocessRequest? {
        guard GuardRuntime.shared.policy == .strictLoopbackAllowlist,
              gatePort != Int(LocalGateProxy.defaultPort),
              (1024...65535).contains(gatePort) else {
            return nil
        }
        let exe = GuardRuntime.selfExecutablePath
        let args = ["--internal-sandbox-client", "127.0.0.1", "\(gatePort)"] + extraArgs
        return AuthorizedSubprocessRequest(
            executable: exe,
            arguments: args,
            category: .loopbackTestClient(gatePort: gatePort),
            expectedEndpoint: AuthorizedEndpoint(host: "127.0.0.1", port: gatePort, proto: .tcp)
        )
    }

    /// Category C1: Controlled curl-via-loopback-proxy request.
    static func curlProxy(
        url: String,
        proxyPort: Int,
        timeoutSeconds: Int = 12,
        allowHTTP: Bool = false,
        statusOnly: Bool = false
    ) -> AuthorizedSubprocessRequest? {
        guard (1...65535).contains(proxyPort) else { return nil }
        let proxy = "http://127.0.0.1:\(proxyPort)"
        let proto = allowHTTP ? "=http,https" : "=https"
        let connectTimeout = max(2, min(8, timeoutSeconds - 2))
        let args: [String]
        if statusOnly {
            args = [
                "--disable",
                "--silent",
                "--output", "/dev/null",
                "--write-out", "%{http_code}",
                "--proxy", proxy,
                "--noproxy", "",
                "--proto", proto,
                "--proto-redir", proto,
                "--max-redirs", "0",
                "--connect-timeout", "\(connectTimeout)",
                "--max-time", "\(timeoutSeconds)",
                url
            ]
        } else {
            args = [
                "--disable",
                "--silent",
                "--show-error",
                "--fail",
                "--proxy", proxy,
                "--noproxy", "",
                "--proto", proto,
                "--proto-redir", proto,
                "--max-redirs", "0",
                "--connect-timeout", "\(connectTimeout)",
                "--max-time", "\(timeoutSeconds)",
                "--max-filesize", "1048576",
                "--header", "Cache-Control: no-cache, no-store",
                "--header", "Pragma: no-cache",
                url
            ]
        }
        return AuthorizedSubprocessRequest(
            executable: "/usr/bin/curl",
            arguments: args,
            category: .loopbackNetworkProbe(.curlProxy),
            expectedEndpoint: AuthorizedEndpoint(host: "127.0.0.1", port: proxyPort, proto: .tcp)
        )
    }

    /// Category C2: Controlled dig request locked to host/port/proto.
    static func dig(
        host: String,
        port: Int,
        proto: NetworkTransportProto = .udp,
        recordType: String = "TXT",
        domain: String,
        timeoutSeconds: Int = 4
    ) -> AuthorizedSubprocessRequest? {
        guard (1...65535).contains(port),
              proto == .udp || proto == .tcp,
              !host.isEmpty,
              !domain.isEmpty else {
            return nil
        }
        var args = ["+short", "+time=\(max(1, timeoutSeconds))", "+tries=1"]
        if proto == .tcp {
            args.append("+tcp")
        }
        args += ["-p", "\(port)", "@\(host)", recordType, domain]
        return AuthorizedSubprocessRequest(
            executable: "/usr/bin/dig",
            arguments: args,
            category: .loopbackNetworkProbe(.dig),
            expectedEndpoint: AuthorizedEndpoint(host: host, port: port, proto: proto)
        )
    }

    /// Test-only constructor to verify ShellHelper's second-stage tamper/mismatch detection.
    static func unsafeForTamperTest(
        executable: String,
        arguments: [String],
        category: SubprocessCategory,
        expectedEndpoint: AuthorizedEndpoint?
    ) -> AuthorizedSubprocessRequest {
        AuthorizedSubprocessRequest(
            executable: executable,
            arguments: arguments,
            category: category,
            expectedEndpoint: expectedEndpoint
        )
    }
}

final class GuardRuntime {
    static let shared = GuardRuntime()

    static var selfExecutablePath: String {
        let arg0 = CommandLine.arguments.first ?? ""
        return URL(fileURLWithPath: arg0).standardizedFileURL.path
    }

    private let lock = NSLock()
    private var _policy: NetworkAccessPolicy = .live
    private var publishedMockTargets: Set<AuthorizedEndpoint> = []
    private var publishedControllers: Set<ControllerEndpoint> = []
    private var pendingGateBinds: [UInt16: (ownerEpoch: UInt64, gateInstanceId: UUID)] = [:]
    private var publishedGateListeners: [UInt16: (ownerEpoch: UInt64, gateInstanceId: UUID)] = [:]
    private var portReleaseLeases: [UInt16: PortReleaseLease] = [:]
    private var registeredTempDirs: Set<URL> = []
    private var registeredChildOwnerIds: Set<UUID> = []

    private init() {}

    var policy: NetworkAccessPolicy {
        get {
            lock.lock()
            defer { lock.unlock() }
            return _policy
        }
        set {
            lock.lock()
            _policy = newValue
            lock.unlock()
        }
    }

    func resetForTesting(policy: NetworkAccessPolicy = .strictLoopbackAllowlist) {
        lock.lock()
        _policy = policy
        publishedMockTargets.removeAll()
        publishedControllers.removeAll()
        pendingGateBinds.removeAll()
        publishedGateListeners.removeAll()
        portReleaseLeases.removeAll()
        lock.unlock()
    }

    func publishConnectTarget(host: String = "127.0.0.1", port: Int, proto: NetworkTransportProto) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if _policy == .localMetadataOnly { return false }
        if _policy == .strictLoopbackAllowlist {
            guard host == "127.0.0.1", port > 0, port != Int(LocalGateProxy.defaultPort) else {
                return false
            }
        }
        publishedMockTargets.insert(AuthorizedEndpoint(host: host, port: port, proto: proto))
        return true
    }

    func revokeConnectTarget(host: String = "127.0.0.1", port: Int, proto: NetworkTransportProto) {
        lock.lock()
        publishedMockTargets.remove(AuthorizedEndpoint(host: host, port: port, proto: proto))
        lock.unlock()
    }

    func publishController(_ endpoint: ControllerEndpoint) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if _policy == .localMetadataOnly { return false }
        if _policy == .strictLoopbackAllowlist {
            switch endpoint {
            case .tcp(let host, let port, _):
                guard host == "127.0.0.1", port > 0, port != Int(LocalGateProxy.defaultPort) else { return false }
            case .unixSocket(let path):
                guard !path.isEmpty else { return false }
            case .none:
                return false
            }
        }
        publishedControllers.insert(endpoint)
        return true
    }

    func revokeController(_ endpoint: ControllerEndpoint) {
        lock.lock()
        publishedControllers.remove(endpoint)
        lock.unlock()
    }

    func canBindPort(_ port: UInt16) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return canBindPortLocked(port)
    }

    private func canBindPortLocked(_ port: UInt16) -> Bool {
        if _policy == .localMetadataOnly { return false }
        if _policy == .strictLoopbackAllowlist && port == LocalGateProxy.defaultPort { return false }
        if pendingGateBinds[port] != nil { return false }
        if publishedGateListeners[port] != nil { return false }
        if let lease = portReleaseLeases[port], !lease.isFullyReleased { return false }
        return true
    }

    func acquireOneTimeGateBind(port: UInt16, ownerEpoch: UInt64, gateInstanceId: UUID) -> Result<Void, Error> {
        lock.lock()
        defer { lock.unlock() }
        if _policy == .localMetadataOnly {
            return .failure(NSError(domain: "GuardRuntime", code: 10, userInfo: [NSLocalizedDescriptionKey: "只读元数据模式禁止绑定监听端口"]))
        }
        if _policy == .strictLoopbackAllowlist && port == LocalGateProxy.defaultPort {
            return .failure(NSError(domain: "GuardRuntime", code: 11, userInfo: [NSLocalizedDescriptionKey: "隔离测试模式严禁绑定生产门禁端口 17897"]))
        }
        if let lease = portReleaseLeases[port], !lease.isFullyReleased {
            return .failure(NSError(
                domain: "GuardRuntime",
                code: 12,
                userInfo: [NSLocalizedDescriptionKey: "端口 \(port) 仍有未完成释放租约（epoch=\(lease.ownerEpoch), listenerReleased=\(lease.listenerReleased), probesDrained=\(lease.probesDrained)）"]
            ))
        }
        if let active = publishedGateListeners[port] {
            return .failure(NSError(
                domain: "GuardRuntime",
                code: 13,
                userInfo: [NSLocalizedDescriptionKey: "端口 \(port) 已被活跃门禁占用（epoch=\(active.ownerEpoch)）"]
            ))
        }
        if let pending = pendingGateBinds[port] {
            return .failure(NSError(
                domain: "GuardRuntime",
                code: 14,
                userInfo: [NSLocalizedDescriptionKey: "端口 \(port) 已有正在绑定的门禁实例（epoch=\(pending.ownerEpoch)）"]
            ))
        }
        pendingGateBinds[port] = (ownerEpoch, gateInstanceId)
        return .success(())
    }

    func releaseUnusedPendingBind(port: UInt16, ownerEpoch: UInt64, gateInstanceId: UUID) {
        lock.lock()
        if let pending = pendingGateBinds[port],
           pending.ownerEpoch == ownerEpoch && pending.gateInstanceId == gateInstanceId {
            pendingGateBinds.removeValue(forKey: port)
        }
        lock.unlock()
    }

    func publishGateListener(port: UInt16, ownerEpoch: UInt64, gateInstanceId: UUID) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard let pending = pendingGateBinds[port],
              pending.ownerEpoch == ownerEpoch,
              pending.gateInstanceId == gateInstanceId else {
            return false
        }
        if let lease = portReleaseLeases[port], !lease.isFullyReleased {
            return false
        }
        pendingGateBinds.removeValue(forKey: port)
        publishedGateListeners[port] = (ownerEpoch, gateInstanceId)
        return true
    }

    func registerPortReleaseLease(
        port: UInt16,
        ownerEpoch: UInt64,
        gateInstanceId: UUID,
        listenerReleased: Bool,
        probesDrained: Bool
    ) {
        lock.lock()
        defer { lock.unlock() }
        if let pending = pendingGateBinds[port],
           pending.ownerEpoch == ownerEpoch && pending.gateInstanceId == gateInstanceId {
            pendingGateBinds.removeValue(forKey: port)
        }
        if let active = publishedGateListeners[port],
           active.ownerEpoch == ownerEpoch && active.gateInstanceId == gateInstanceId {
            publishedGateListeners.removeValue(forKey: port)
        }
        let lease = PortReleaseLease(
            port: port,
            ownerEpoch: ownerEpoch,
            gateInstanceId: gateInstanceId,
            listenerReleased: listenerReleased,
            probesDrained: probesDrained
        )
        if lease.isFullyReleased {
            if let existing = portReleaseLeases[port],
               existing.ownerEpoch == ownerEpoch && existing.gateInstanceId == gateInstanceId {
                portReleaseLeases.removeValue(forKey: port)
            }
        } else {
            portReleaseLeases[port] = lease
        }
    }

    /// Updates listenerReleased ONLY when (ownerEpoch, gateInstanceId) matches the current lease owner.
    @discardableResult
    func completeListenerRelease(port: UInt16, ownerEpoch: UInt64, gateInstanceId: UUID) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard var lease = portReleaseLeases[port],
              lease.ownerEpoch == ownerEpoch,
              lease.gateInstanceId == gateInstanceId else {
            return false
        }
        lease.listenerReleased = true
        if lease.isFullyReleased {
            portReleaseLeases.removeValue(forKey: port)
        } else {
            portReleaseLeases[port] = lease
        }
        return true
    }

    /// Updates probesDrained ONLY when (ownerEpoch, gateInstanceId) matches the current lease owner.
    @discardableResult
    func completeProbesDrained(port: UInt16, ownerEpoch: UInt64, gateInstanceId: UUID) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard var lease = portReleaseLeases[port],
              lease.ownerEpoch == ownerEpoch,
              lease.gateInstanceId == gateInstanceId else {
            return false
        }
        lease.probesDrained = true
        if lease.isFullyReleased {
            portReleaseLeases.removeValue(forKey: port)
        } else {
            portReleaseLeases[port] = lease
        }
        return true
    }

    func activeLease(for port: UInt16) -> PortReleaseLease? {
        lock.lock()
        defer { lock.unlock() }
        return portReleaseLeases[port]
    }

    func isGateListenerAuthorized(port: Int) -> Bool {
        guard let p = UInt16(exactly: port) else { return false }
        lock.lock()
        defer { lock.unlock() }
        return publishedGateListeners[p] != nil
    }

    func validateConnect(host: String, port: Int, proto: NetworkTransportProto, kind: ConnectTargetKind) -> Result<Void, Error> {
        lock.lock()
        defer { lock.unlock() }
        switch _policy {
        case .live:
            return .success(())
        case .localMetadataOnly:
            return .failure(NSError(domain: "GuardRuntime", code: 20, userInfo: [NSLocalizedDescriptionKey: "只读元数据模式禁止建立任何网络连接 (\(host):\(port))"]))
        case .strictLoopbackAllowlist:
            guard host == "127.0.0.1" else {
                return .failure(NSError(domain: "GuardRuntime", code: 21, userInfo: [NSLocalizedDescriptionKey: "隔离模式仅允许回环地址 127.0.0.1，拒绝 \(host):\(port)"]))
            }
            guard port > 0, port != Int(LocalGateProxy.defaultPort) else {
                return .failure(NSError(domain: "GuardRuntime", code: 22, userInfo: [NSLocalizedDescriptionKey: "隔离模式严禁连接生产门禁端口 17897 或无效端口 \(port)"]))
            }
            let endpoint = AuthorizedEndpoint(host: host, port: port, proto: proto)
            switch kind {
            case .gateUpstream, .mockTestServer, .dnsServer:
                guard publishedMockTargets.contains(endpoint) else {
                    return .failure(NSError(domain: "GuardRuntime", code: 23, userInfo: [NSLocalizedDescriptionKey: "目标端点 \(host):\(port)/\(proto.rawValue) 未在当前测试白名单中授权"]))
                }
                return .success(())
            case .gateListener:
                guard let p = UInt16(exactly: port), publishedGateListeners[p] != nil else {
                    return .failure(NSError(domain: "GuardRuntime", code: 24, userInfo: [NSLocalizedDescriptionKey: "门禁端口 127.0.0.1:\(port) 未处于已提交活跃状态"]))
                }
                return .success(())
            case .controller:
                let matched = publishedControllers.contains { ep in
                    if case .tcp(let h, let p, _) = ep { return h == host && p == port }
                    return false
                }
                guard matched || publishedMockTargets.contains(endpoint) else {
                    return .failure(NSError(domain: "GuardRuntime", code: 25, userInfo: [NSLocalizedDescriptionKey: "控制器端点 \(host):\(port) 未在测试白名单中授权"]))
                }
                return .success(())
            }
        }
    }

    func validateControllerConnect(_ endpoint: ControllerEndpoint) -> Result<Void, Error> {
        lock.lock()
        defer { lock.unlock() }
        switch _policy {
        case .live:
            return .success(())
        case .localMetadataOnly:
            return .failure(NSError(domain: "GuardRuntime", code: 30, userInfo: [NSLocalizedDescriptionKey: "只读元数据模式禁止连接 Clash 控制器"]))
        case .strictLoopbackAllowlist:
            guard publishedControllers.contains(endpoint) else {
                return .failure(NSError(domain: "GuardRuntime", code: 31, userInfo: [NSLocalizedDescriptionKey: "控制器 \(endpoint.displayDescription) 未在隔离测试白名单中授权"]))
            }
            if case .tcp(let host, let port, _) = endpoint {
                guard host == "127.0.0.1", port != Int(LocalGateProxy.defaultPort) else {
                    return .failure(NSError(domain: "GuardRuntime", code: 32, userInfo: [NSLocalizedDescriptionKey: "控制器地址非法或触碰 17897"]))
                }
            }
            return .success(())
        }
    }

    func registerTempDir(_ url: URL) {
        lock.lock()
        registeredTempDirs.insert(url)
        lock.unlock()
    }

    func unregisterTempDir(_ url: URL) {
        lock.lock()
        registeredTempDirs.remove(url)
        lock.unlock()
    }

    func remainingTempDirs() -> [URL] {
        lock.lock()
        defer { lock.unlock() }
        return registeredTempDirs.filter { FileManager.default.fileExists(atPath: $0.path) }
    }

    func registerChildOwner(_ id: UUID) {
        lock.lock()
        registeredChildOwnerIds.insert(id)
        lock.unlock()
    }

    func unregisterChildOwner(_ id: UUID) {
        lock.lock()
        registeredChildOwnerIds.remove(id)
        lock.unlock()
    }

    func remainingChildOwnerCount() -> Int {
        lock.lock()
        defer { lock.unlock() }
        return registeredChildOwnerIds.count
    }
}

// MARK: - Atomic Spawn-Permit EpochCancellationToken (NSCondition)

enum ProbePermitState {
    case reservedPendingSpawn
    case cancelledBeforeSpawn
    case running(SandboxChildOwner)
    case exitedAndReaped
}

enum SpawnPermitError: Error {
    case revokedBeforeSpawn
    case launchFailed(Error)
}

final class EpochCancellationToken {
    let epoch: UInt64
    let gateInstanceId: UUID
    let gatePort: UInt16

    private let condition = NSCondition()
    private var _isRevoked: Bool = false
    private var permits: [UUID: ProbePermitState] = [:]

    init(epoch: UInt64, gateInstanceId: UUID, gatePort: UInt16) {
        self.epoch = epoch
        self.gateInstanceId = gateInstanceId
        self.gatePort = gatePort
    }

    var isRevoked: Bool {
        condition.lock()
        defer { condition.unlock() }
        return _isRevoked
    }

    func reserveSpawnPermit(gate: LocalGateProxy) -> UUID? {
        condition.lock()
        defer { condition.unlock() }
        guard !_isRevoked,
              gate.isCommittedAndActive(expectedEpoch: epoch, expectedInstanceId: gateInstanceId) else {
            return nil
        }
        let id = UUID()
        permits[id] = .reservedPendingSpawn
        return id
    }

    /// Atomically verifies (!isRevoked && .reservedPendingSpawn && gate active), executes `launch()` (Process.run),
    /// and transitions to `.running(owner)` ALL while holding the same `NSCondition` lock.
    func executeSpawnIfPermitted(
        permitId: UUID,
        gate: LocalGateProxy,
        beforeLockBarrier: (() -> Void)? = nil,
        launch: () throws -> SandboxChildOwner
    ) -> Result<SandboxChildOwner, SpawnPermitError> {
        // Optional deterministic test barrier right before acquiring the atomic spawn lock
        beforeLockBarrier?()

        condition.lock()
        defer { condition.unlock() }

        guard !_isRevoked,
              case .reservedPendingSpawn = permits[permitId],
              gate.isCommittedAndActive(expectedEpoch: epoch, expectedInstanceId: gateInstanceId) else {
            if case .reservedPendingSpawn = permits[permitId] {
                permits[permitId] = .cancelledBeforeSpawn
                condition.broadcast()
            }
            return .failure(.revokedBeforeSpawn)
        }

        do {
            let owner = try launch()
            permits[permitId] = .running(owner)
            return .success(owner)
        } catch {
            permits[permitId] = .cancelledBeforeSpawn
            condition.broadcast()
            return .failure(.launchFailed(error))
        }
    }

    func markPermitExitedAndReaped(_ permitId: UUID) {
        condition.lock()
        permits[permitId] = .exitedAndReaped
        condition.broadcast()
        condition.unlock()
    }

    /// Interruptible backoff wait backed by NSCondition; wakes immediately on `revoke()`.
    /// Returns `true` if the full interval elapsed without revocation, `false` if revoked.
    func interruptibleWait(milliseconds: Int) -> Bool {
        condition.lock()
        defer { condition.unlock() }
        if _isRevoked { return false }
        let deadline = Date().addingTimeInterval(Double(max(0, milliseconds)) / 1000.0)
        while !_isRevoked {
            if Date() >= deadline { return true }
            condition.wait(until: deadline)
        }
        return false
    }

    /// Non-blocking revocation on the state queue. Cancels all pending permits, wakes waiters,
    /// and returns all currently running probe child owners for off-queue termination & reaping.
    func revoke() -> [SandboxChildOwner] {
        condition.lock()
        defer { condition.unlock() }
        _isRevoked = true
        var runningOwners: [SandboxChildOwner] = []
        for (id, state) in permits {
            switch state {
            case .reservedPendingSpawn:
                permits[id] = .cancelledBeforeSpawn
            case .running(let owner):
                runningOwners.append(owner)
            case .cancelledBeforeSpawn, .exitedAndReaped:
                break
            }
        }
        condition.broadcast()
        return runningOwners
    }

    func currentRunningOwners() -> [SandboxChildOwner] {
        condition.lock()
        defer { condition.unlock() }
        return permits.values.compactMap { state in
            if case .running(let owner) = state { return owner }
            return nil
        }
    }

    func waitUntilAllPermitsDrained(timeoutMs: Int) -> Bool {
        condition.lock()
        defer { condition.unlock() }
        let deadline = Date().addingTimeInterval(Double(max(0, timeoutMs)) / 1000.0)
        while !allPermitsDrainedLocked() {
            if Date() >= deadline { return false }
            condition.wait(until: deadline)
        }
        return true
    }

    private func allPermitsDrainedLocked() -> Bool {
        for state in permits.values {
            switch state {
            case .cancelledBeforeSpawn, .exitedAndReaped:
                continue
            case .reservedPendingSpawn, .running:
                return false
            }
        }
        return true
    }
}

// MARK: - IPMasker (inet_pton verified IPv6 + RFC1918/loopback/timestamp safe)

/// Masks the first two octets of any public IPv4 (e.g. 203.0.113.209 -> ***.***.113.209)
/// and first two segments of real public IPv6 (verified via inet_pton after stripping /prefix and %zone),
/// while keeping loopback/private IPs (127.0.0.1, RFC1918, ::1, fe80::, fc00::/7) and timestamps (12:18:24) intact.
enum IPMasker {
    private static let ipv4Regex = try! NSRegularExpression(
        pattern: #"(?<![0-9.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![0-9.])"#
    )
    private static let ipv6CandidateRegex = try! NSRegularExpression(
        pattern: #"(?<![0-9a-fA-F:])([0-9a-fA-F:]{2,39})(%[A-Za-z0-9_.-]+)?(/\d{1,3})?(?![0-9a-fA-F:])"#
    )

    static func maskPublicIPs(_ text: String) -> String {
        var result = maskIPv4(text)
        result = maskIPv6(result)
        return result
    }

    private static func maskIPv4(_ text: String) -> String {
        let ns = text as NSString
        let matches = ipv4Regex.matches(in: text, range: NSRange(location: 0, length: ns.length))
        guard !matches.isEmpty else { return text }

        let mutable = NSMutableString(string: text)
        for match in matches.reversed() {
            guard match.numberOfRanges == 5,
                  let o1 = Int(ns.substring(with: match.range(at: 1))),
                  let o2 = Int(ns.substring(with: match.range(at: 2))),
                  let o3 = Int(ns.substring(with: match.range(at: 3))),
                  let o4 = Int(ns.substring(with: match.range(at: 4))),
                  (0...255).contains(o1), (0...255).contains(o2), (0...255).contains(o3), (0...255).contains(o4) else {
                continue
            }
            if isLocalOrPrivateIPv4(o1, o2) {
                continue
            }
            mutable.replaceCharacters(in: match.range, with: "***.***.\(o3).\(o4)")
        }
        return mutable as String
    }

    private static func maskIPv6(_ text: String) -> String {
        let ns = text as NSString
        let matches = ipv6CandidateRegex.matches(in: text, range: NSRange(location: 0, length: ns.length))
        guard !matches.isEmpty else { return text }

        let mutable = NSMutableString(string: text)
        for match in matches.reversed() {
            let coreRange = match.range(at: 1)
            guard coreRange.location != NSNotFound else { continue }
            let core = ns.substring(with: coreRange)
            guard core.contains(":") else { continue }

            let zone = match.range(at: 2).location != NSNotFound ? ns.substring(with: match.range(at: 2)) : ""
            let prefix = match.range(at: 3).location != NSNotFound ? ns.substring(with: match.range(at: 3)) : ""

            // Validate prefix range if present
            if !prefix.isEmpty {
                let pNum = Int(prefix.dropFirst()) ?? -1
                guard (0...128).contains(pNum) else { continue }
            }

            // Verify actual IPv6 address via inet_pton (automatically rejects timestamps like 12:18:24)
            var addr6 = in6_addr()
            guard core.withCString({ inet_pton(AF_INET6, $0, &addr6) == 1 }) else {
                continue
            }

            if isLocalOrPrivateIPv6(addr6) {
                continue
            }

            let maskedCore = maskValidatedIPv6Core(core, addr6: addr6)
            mutable.replaceCharacters(in: match.range, with: "\(maskedCore)\(zone)\(prefix)")
        }
        return mutable as String
    }

    private static func maskValidatedIPv6Core(_ core: String, addr6: in6_addr) -> String {
        if !core.hasPrefix("::"), let c1 = core.firstIndex(of: ":") {
            let afterC1 = core.index(after: c1)
            if afterC1 < core.endIndex && core[afterC1] == ":" {
                // e.g. 2001::1 -> ****:****::1
                return "****:****" + String(core[c1...])
            }
            if let c2 = core[afterC1...].firstIndex(of: ":") {
                // e.g. 2606:4700:4700::1111 -> ****:****:4700::1111
                // e.g. 2001:db8::1 -> ****:****::1
                return "****:****" + String(core[c2...])
            }
        }
        let bytes = withUnsafeBytes(of: addr6) { Array($0) }
        var groups: [String] = []
        for idx in stride(from: 4, to: 16, by: 2) {
            let val = (UInt16(bytes[idx]) << 8) | UInt16(bytes[idx + 1])
            groups.append(String(val, radix: 16))
        }
        return "****:****:" + groups.joined(separator: ":")
    }

    static func isLocalOrPrivateIPv6(_ addr6: in6_addr) -> Bool {
        let bytes = withUnsafeBytes(of: addr6) { Array($0) }
        guard bytes.count == 16 else { return false }
        // :: (unspecified) or ::1 (loopback)
        let first15Zero = bytes[0..<15].allSatisfy { $0 == 0 }
        if first15Zero && (bytes[15] == 0 || bytes[15] == 1) { return true }
        // fe80::/10 (link-local)
        if bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80 { return true }
        // fc00::/7 (ULA: fc00:: and fd00::)
        if (bytes[0] & 0xfe) == 0xfc { return true }
        return false
    }

    private static func isLocalOrPrivateIPv4(_ o1: Int, _ o2: Int) -> Bool {
        if o1 == 127 || o1 == 10 || o1 == 0 { return true }
        if o1 == 192 && o2 == 168 { return true }
        if o1 == 172 && (16...31).contains(o2) { return true }
        if o1 == 169 && o2 == 254 { return true }
        if o1 == 198 && o2 == 18 { return true }
        return false
    }
}

// MARK: - Checklist, LaunchGatePolicy, OutboundAttemptRecorder & CheckDependencies

enum CheckStatus: Equatable {
    case pending
    case running
    case passed
    case failed
}

struct CheckItem: Identifiable, Equatable {
    let id: Int
    let title: String
    var status: CheckStatus = .pending
    var measuredValue: String = ""
    var detail: String = "等待检测"
    var elapsedMs: Int? = nil
    var manualURL: URL? = nil
    var actionLabel: String? = nil
    var actionAppPath: String? = nil
    var allowsManualConfirm: Bool = false

    static func initialChecklist(config: GuardConfig) -> [CheckItem] {
        let ipLabel = config.expectedIP.isEmpty ? "（请先在设置中填写）" : IPMasker.maskPublicIPs(config.expectedIP)
        let subCount = config.effectiveAllowedProfiles.count
        let subTitle = subCount > 1 ? "Clash 当前订阅匹配允许订阅（\(subCount) 项）" : "Clash 当前订阅匹配指定订阅"
        var list = [
            CheckItem(id: 1, title: "Clash 代理核心进程运行中"),
            CheckItem(id: 2, title: subTitle),
            CheckItem(id: 3, title: "系统代理或 TUN 已开启（二选一即可）"),
            CheckItem(id: 4, title: "出口 IP 严格等于 \(ipLabel)"),
            CheckItem(id: 5, title: "ip.net.coffee 声誉参考分 ≥ \(Int(config.minScore))"),
            CheckItem(id: 6, title: "Clash DNS 出口抽检未见受限地区"),
            CheckItem(id: 7, title: "本机无公网 IPv6 地址且核心 IPv6 关闭"),
            CheckItem(id: 8, title: config.requireGlobalMode ? "Clash 全局模式与固定节点连通正常" : "Clash 实际路由节点连通正常")
        ]
        if config.requireLuLu {
            list.append(CheckItem(id: 9, title: config.requireLuLuStrictLocalhost ? "LuLu 防火墙激活与 17897 严格规则" : "LuLu 防火墙激活与出站规则"))
        }
        return list
    }
}

enum LaunchGatePolicy {
    static func canSafeLaunch(isChecking: Bool, items: [CheckItem]) -> Bool {
        !isChecking && !items.isEmpty && items.allSatisfy { $0.status == .passed }
    }

    @discardableResult
    static func applyManualScoreOverride(items: inout [CheckItem], itemId: Int) -> Bool {
        guard let idx = items.firstIndex(where: { $0.id == itemId && $0.allowsManualConfirm }) else {
            return false
        }
        items[idx].status = .passed
        items[idx].measuredValue = "人工核验放行（仅本次）"
        items[idx].detail = "用户已手动打开 ip.net.coffee 核实并确认本次单次放行（重新检测后自动重置）"
        items[idx].allowsManualConfirm = false
        return true
    }
}

final class OutboundAttemptRecorder {
    enum Category: String, Hashable {
        case exitIPTrace
        case exitIPSecondary
        case apiReachability
        case netCoffeeScore
        case dnsQuery
        case geoLookup
        case directIPv6
    }

    private let lock = NSLock()
    private var countsByCategoryHost: [String: Int] = [:]
    private var countsByCategory: [Category: Int] = [:]
    private var countsByHost: [String: Int] = [:]

    func record(category: Category, host: String) {
        lock.lock()
        let key = "\(category.rawValue)|\(host)"
        countsByCategoryHost[key, default: 0] += 1
        countsByCategory[category, default: 0] += 1
        countsByHost[host, default: 0] += 1
        lock.unlock()
    }

    func count(category: Category, host: String? = nil) -> Int {
        lock.lock()
        defer { lock.unlock() }
        if let host {
            return countsByCategoryHost["\(category.rawValue)|\(host)", default: 0]
        }
        return countsByCategory[category, default: 0]
    }

    func count(host: String) -> Int {
        lock.lock()
        defer { lock.unlock() }
        return countsByHost[host, default: 0]
    }

    func totalCount() -> Int {
        lock.lock()
        defer { lock.unlock() }
        return countsByCategory.values.reduce(0, +)
    }

    func reset() {
        lock.lock()
        countsByCategoryHost.removeAll()
        countsByCategory.removeAll()
        countsByHost.removeAll()
        lock.unlock()
    }
}

struct LuLuRuleSummary: Equatable {
    let groupKey: String
    let action: Int          // 0 = Block, 1 = Allow
    let endpointAddr: String // e.g. "127.0.0.1" or "*"
    let endpointPort: String // e.g. "17897" or "*"
    let isDisabled: Bool
    let path: String
}

struct LuLuAuditSnapshot: Equatable {
    var prefsReadable: Bool = false
    var disabled: Bool? = nil
    var passiveMode: Bool? = nil
    var allowLocalHost: Bool? = nil
    var rulesReadable: Bool = false
    var rules: [LuLuRuleSummary] = []
    var parseError: String? = nil

    static func healthyMock(
        disabled: Bool = false,
        passiveMode: Bool = false,
        allowLocalHost: Bool = false,
        extraRules: [LuLuRuleSummary] = [],
        omitGroup: String? = nil
    ) -> LuLuAuditSnapshot {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        var rules: [LuLuRuleSummary] = [
            LuLuRuleSummary(groupKey: "com.anthropic.claudefordesktop:Developer ID Application: Anthropic PBC (Q6L2SF6YDW)", action: 1, endpointAddr: "127.0.0.1", endpointPort: "17897", isDisabled: false, path: "/Applications/Claude.app/Contents/MacOS/Claude"),
            LuLuRuleSummary(groupKey: "com.anthropic.claudefordesktop:Developer ID Application: Anthropic PBC (Q6L2SF6YDW)", action: 0, endpointAddr: "*", endpointPort: "*", isDisabled: false, path: "/Applications/Claude.app/Contents/MacOS/Claude"),
            LuLuRuleSummary(groupKey: "com.anthropic.claudefordesktop.helper:Developer ID Application: Anthropic PBC (Q6L2SF6YDW)", action: 1, endpointAddr: "127.0.0.1", endpointPort: "17897", isDisabled: false, path: "/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper"),
            LuLuRuleSummary(groupKey: "com.anthropic.claudefordesktop.helper:Developer ID Application: Anthropic PBC (Q6L2SF6YDW)", action: 0, endpointAddr: "*", endpointPort: "*", isDisabled: false, path: "/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper"),
            LuLuRuleSummary(groupKey: "ShipIt:Developer ID Application: Anthropic PBC (Q6L2SF6YDW)", action: 0, endpointAddr: "*", endpointPort: "*", isDisabled: false, path: "/Applications/Claude.app/Contents/Frameworks/Squirrel.framework/Versions/A/Resources/ShipIt"),
            LuLuRuleSummary(groupKey: "com.anthropic.claude-code:Developer ID Application: Anthropic PBC (Q6L2SF6YDW)", action: 1, endpointAddr: "127.0.0.1", endpointPort: "17897", isDisabled: false, path: "\(home)/.local/share/claude/versions/2.1.336"),
            LuLuRuleSummary(groupKey: "com.anthropic.claude-code:Developer ID Application: Anthropic PBC (Q6L2SF6YDW)", action: 0, endpointAddr: "*", endpointPort: "*", isDisabled: false, path: "\(home)/.local/share/claude/versions/2.1.336"),
            LuLuRuleSummary(groupKey: "\(home)/.local/share/claude/versions", action: 1, endpointAddr: "127.0.0.1", endpointPort: "17897", isDisabled: false, path: "\(home)/.local/share/claude/versions"),
            LuLuRuleSummary(groupKey: "\(home)/.local/share/claude/versions", action: 0, endpointAddr: "*", endpointPort: "*", isDisabled: false, path: "\(home)/.local/share/claude/versions"),
            LuLuRuleSummary(groupKey: "\(home)/Library/Application Support/Claude/claude-code", action: 1, endpointAddr: "127.0.0.1", endpointPort: "17897", isDisabled: false, path: "\(home)/Library/Application Support/Claude/claude-code"),
            LuLuRuleSummary(groupKey: "\(home)/Library/Application Support/Claude/claude-code", action: 0, endpointAddr: "*", endpointPort: "*", isDisabled: false, path: "\(home)/Library/Application Support/Claude/claude-code")
        ]
        if let omitGroup {
            rules.removeAll { $0.groupKey.lowercased().contains(omitGroup.lowercased()) }
        }
        rules.append(contentsOf: extraRules)
        return LuLuAuditSnapshot(
            prefsReadable: true,
            disabled: disabled,
            passiveMode: passiveMode,
            allowLocalHost: allowLocalHost,
            rulesReadable: true,
            rules: rules,
            parseError: nil
        )
    }
}

struct CheckDependencies {
    var detectEnvironment: (_ overrides: TestOverrides) -> ClashEnvironment
    var isTCPPortOpen: (_ host: String, _ port: Int, _ deadline: MonotonicDeadline?) -> Bool
    var readScutilProxy: () -> CommandOutput
    var readIfconfig: () -> CommandOutput
    var readSystemExtensionsList: () -> CommandOutput
    var readLuLuAuditSnapshot: (_ includeRules: Bool) -> LuLuAuditSnapshot
    var curlViaProxy: (
        _ url: String,
        _ proxyPort: Int,
        _ timeoutSeconds: Int,
        _ allowHTTP: Bool,
        _ retries: Int,
        _ token: EpochCancellationToken?,
        _ gate: LocalGateProxy?,
        _ beforeLockBarrier: (() -> Void)?,
        _ onBetweenRetryBarrier: (() -> Void)?
    ) -> CommandOutput
    var probeHTTPStatusViaProxy: (_ url: String, _ proxyPort: Int, _ timeoutSeconds: Int) -> CommandOutput
    var digQuery: (
        _ host: String,
        _ port: Int,
        _ proto: NetworkTransportProto,
        _ recordType: String,
        _ domain: String,
        _ timeoutSeconds: Int
    ) -> CommandOutput
    var probeDirectIPv6Literal: (_ timeoutSeconds: Int) -> CommandOutput
    var isPidAlive: (_ pid: Int32) -> Bool
    var readSystemProxiesDict: () -> [String: Any]?
    var fastQueryController: (_ endpoint: ControllerEndpoint, _ path: String, _ deadline: MonotonicDeadline?) -> Data?
    var recorder: OutboundAttemptRecorder?
    var probeAllowHTTP: Bool = false

    static var live: CheckDependencies {
        CheckDependencies(
            detectEnvironment: { overrides in ClashDetector.detect(overrides: overrides) },
            isTCPPortOpen: { host, port, deadline in
                ShellHelper.isTCPPortOpen(host: host, port: port, deadline: deadline)
            },
            readScutilProxy: {
                ShellHelper.runMetadata(executable: "/usr/sbin/scutil", arguments: ["--proxy"], timeoutSeconds: 4)
            },
            readIfconfig: {
                ShellHelper.runMetadata(executable: "/sbin/ifconfig", arguments: [], timeoutSeconds: 4)
            },
            readSystemExtensionsList: {
                ShellHelper.runMetadata(executable: "/usr/bin/systemextensionsctl", arguments: ["list"], timeoutSeconds: 4)
            },
            readLuLuAuditSnapshot: { includeRules in
                CheckEngine.readLiveLuLuAuditSnapshot(includeRules: includeRules)
            },
            curlViaProxy: { url, proxyPort, timeoutSeconds, allowHTTP, retries, token, gate, beforeLock, betweenRetry in
                ShellHelper.curlViaProxy(
                    url: url,
                    proxyPort: proxyPort,
                    timeoutSeconds: timeoutSeconds,
                    allowHTTP: allowHTTP,
                    retries: retries,
                    token: token,
                    gate: gate,
                    beforeLockBarrier: beforeLock,
                    onBetweenRetryBarrier: betweenRetry
                )
            },
            probeHTTPStatusViaProxy: { url, proxyPort, timeoutSeconds in
                ShellHelper.probeHTTPStatusViaProxy(url: url, proxyPort: proxyPort, timeoutSeconds: timeoutSeconds)
            },
            digQuery: { host, port, proto, recordType, domain, timeoutSeconds in
                ShellHelper.digQuery(
                    host: host,
                    port: port,
                    proto: proto,
                    recordType: recordType,
                    domain: domain,
                    timeoutSeconds: timeoutSeconds
                )
            },
            probeDirectIPv6Literal: { timeoutSeconds in
                ShellHelper.probeDirectIPv6Literal(timeoutSeconds: timeoutSeconds)
            },
            isPidAlive: { pid in ShellHelper.isPidAlive(pid) },
            readSystemProxiesDict: {
                ShellHelper.copyLiveSystemProxiesDict()
            },
            fastQueryController: { endpoint, path, deadline in
                ShellHelper.fastQueryController(endpoint: endpoint, path: path, deadline: deadline)
            },
            recorder: nil,
            probeAllowHTTP: false
        )
    }
}

struct ManagedSession: Identifiable, Equatable {
    let id: UUID
    let target: LaunchTarget
    let pid: Int32
    let startedAt: Date
    let workdir: String?
}

enum GuardSessionState: Equatable {
    case idle
    case running(sessions: [ManagedSession], lastCheckAt: Date?, lastIP: String?)
    case stoppedWithAlert(reason: String, at: Date)
}

/// Optional test overrides used ONLY by automated verification
/// so fault injection never modifies the user's real Clash configuration.
struct TestOverrides {
    var forceClashStopped: Bool = false
    var forceLuLuStopped: Bool = false
    var overrideProfileUID: String? = nil
    var overrideProfileName: String? = nil
    var overrideExpectedIP: String? = nil
    var overrideExitIP: String? = nil
    var overrideSelectedNode: String? = nil
    var overrideScore: Double? = nil
    var forceScoreUnavailable: Bool = false
    var forceDNSLeakIP: String? = nil
    var forceIPv6Unverified: Bool = false
}
