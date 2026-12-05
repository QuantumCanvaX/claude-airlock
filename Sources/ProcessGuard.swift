import AppKit
import Darwin
import Foundation
import SystemConfiguration
import UserNotifications

enum ClaudeAppLock {
    static let executablePath = "/Applications/Claude.app/Contents/MacOS/Claude"
    static let shipItPath = "/Applications/Claude.app/Contents/Frameworks/Squirrel.framework/Versions/A/Resources/ShipIt"

    private static let transientMutex = NSLock()
    private static var transientUnlockedCounts: [String: Int] = [:]

    static func beginTransientUnlock(path: String) {
        let real = URL(fileURLWithPath: path).resolvingSymlinksInPath().path
        transientMutex.lock()
        transientUnlockedCounts[real, default: 0] += 1
        transientMutex.unlock()
    }

    static func endTransientUnlock(path: String) {
        let real = URL(fileURLWithPath: path).resolvingSymlinksInPath().path
        transientMutex.lock()
        if let cur = transientUnlockedCounts[real] {
            if cur <= 1 {
                transientUnlockedCounts.removeValue(forKey: real)
            } else {
                transientUnlockedCounts[real] = cur - 1
            }
        }
        transientMutex.unlock()
    }

    static func isTransientlyUnlocked(path: String) -> Bool {
        let real = URL(fileURLWithPath: path).resolvingSymlinksInPath().path
        transientMutex.lock()
        defer { transientMutex.unlock() }
        return (transientUnlockedCounts[real] ?? 0) > 0
    }

    static func shipItExists() -> Bool {
        FileManager.default.fileExists(atPath: shipItPath)
    }

    static func isShipItLocked() -> Bool {
        guard shipItExists() else { return true }
        return isFileLocked(path: shipItPath)
    }

    enum LockError: LocalizedError {
        case notFound
        case permissionDenied
        case posix(Int32)

        var errorDescription: String? {
            switch self {
            case .notFound:
                return "未找到 /Applications/Claude.app/Contents/MacOS/Claude 或终端 claude 可执行文件"
            case .permissionDenied:
                return "需要系统「App 管理」权限才能锁定/解锁原版 Claude.app（系统设置 → 隐私与安全性 → App 管理 → 勾选「Claude 安全启动」）"
            case .posix(let code):
                return "修改 Claude 执行权限失败（errno \(code): \(String(cString: strerror(code)))）"
            }
        }
    }

    static func exists() -> Bool {
        FileManager.default.fileExists(atPath: executablePath)
    }

    /// Collects all real (symlink-resolved) regular files for the `claude` CLI binary,
    /// including all installed versions under `~/.local/share/claude/versions/`.
    static func cliBinaryPaths() -> [String] {
        let fm = FileManager.default
        let home = fm.homeDirectoryForCurrentUser.path
        var resolvedSet = Set<String>()

        func addIfRegularFile(_ path: String) {
            guard fm.fileExists(atPath: path) else { return }
            let realPath = URL(fileURLWithPath: path).resolvingSymlinksInPath().path
            var st = stat()
            guard lstat(realPath, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else { return }
            resolvedSet.insert(realPath)
        }

        for candidate in [
            "\(home)/.local/bin/claude",
            "/opt/homebrew/bin/claude",
            "/usr/local/bin/claude"
        ] {
            addIfRegularFile(candidate)
        }

        let versionsDir = "\(home)/.local/share/claude/versions"
        if let entries = try? fm.contentsOfDirectory(atPath: versionsDir) {
            for name in entries where !name.hasPrefix(".") {
                addIfRegularFile("\(versionsDir)/\(name)")
            }
        }

        return resolvedSet.sorted()
    }

    static func isFileLocked(path: String) -> Bool {
        let realPath = URL(fileURLWithPath: path).resolvingSymlinksInPath().path
        var st = stat()
        guard lstat(realPath, &st) == 0 else { return false }
        return (st.st_mode & 0o111) == 0
    }

    /// Returns true if /Applications/Claude.app/Contents/MacOS/Claude (and ShipIt if present) has NO execute bits (0o111 == 0).
    static func isDesktopLocked() -> Bool {
        guard exists() else { return true }
        return isFileLocked(path: executablePath) && isShipItLocked()
    }

    /// Returns true if all discovered CLI `claude` binaries have NO execute bits (0o111 == 0).
    static func isCLILocked() -> Bool {
        let paths = cliBinaryPaths()
        guard !paths.isEmpty else { return true }
        return paths.allSatisfy { isFileLocked(path: $0) }
    }

    /// Returns true if every installed Claude entrypoint (Desktop app + CLI binaries) is locked.
    static func isLocked() -> Bool {
        let hasDesktop = exists()
        let hasCLI = !cliBinaryPaths().isEmpty
        guard hasDesktop || hasCLI else { return false }
        return isDesktopLocked() && isCLILocked()
    }

    private static func setFileLocked(_ lock: Bool, path: String) -> Result<Void, LockError> {
        let fd = open(path, O_RDONLY | O_NOFOLLOW)
        if fd < 0 {
            let err = errno
            if err == ENOENT { return .failure(.notFound) }
            if err == EPERM || err == EACCES { return .failure(.permissionDenied) }
            return .failure(.posix(err))
        }
        defer { close(fd) }

        var st = stat()
        guard fstat(fd, &st) == 0 else { return .failure(.posix(errno)) }
        let currentMode = st.st_mode & 0o777
        let targetMode: mode_t = lock ? (currentMode & ~0o111) : (currentMode | 0o755)
        if targetMode == currentMode { return .success(()) }

        if fchmod(fd, targetMode) != 0 {
            let err = errno
            if err == EPERM || err == EACCES { return .failure(.permissionDenied) }
            return .failure(.posix(err))
        }
        return .success(())
    }

    @discardableResult
    static func setDesktopLocked(_ lock: Bool, includeShipIt: Bool = true) -> Result<Void, LockError> {
        let result = setFileLocked(lock, path: executablePath)
        if case .success = result {
            GuardLogger.shared.info(lock ? "已锁定原版 Claude.app（去掉执行权限，防止直接双击误开）" : "已解锁原版 Claude.app（恢复执行权限）")
        }
        if includeShipIt && shipItExists() {
            let shipRes = setFileLocked(lock, path: shipItPath)
            if case .success = shipRes {
                GuardLogger.shared.info(lock ? "已锁定 Squirrel ShipIt 自动更新器（去掉执行权限，防止静默覆写与脱管重启）" : "已解锁 Squirrel ShipIt 自动更新器")
            }
        }
        return result
    }

    struct AutoLockReport: Equatable {
        var relockedDesktop: Bool = false
        var relockedShipIt: Bool = false
        var relockedCLIs: [String] = []
        var permissionDenied: Bool = false

        var didRelockAnything: Bool {
            relockedDesktop || relockedShipIt || !relockedCLIs.isEmpty
        }
    }

    /// Scans Desktop Claude, ShipIt, and all CLI versions under ~/.local/share/claude/versions;
    /// immediately re-locks any file that regained +x outside a transient launch window.
    static func ensureAllLockedQuietly() -> AutoLockReport {
        var report = AutoLockReport()

        for target in cliBinaryPaths() {
            if isTransientlyUnlocked(path: target) { continue }
            if !isFileLocked(path: target) {
                switch setFileLocked(true, path: target) {
                case .success:
                    report.relockedCLIs.append(target)
                case .failure(.permissionDenied):
                    report.permissionDenied = true
                case .failure:
                    break
                }
            }
        }

        if exists() && !isTransientlyUnlocked(path: executablePath) && !isFileLocked(path: executablePath) {
            switch setFileLocked(true, path: executablePath) {
            case .success:
                report.relockedDesktop = true
            case .failure(.permissionDenied):
                report.permissionDenied = true
            case .failure:
                break
            }
        }

        if shipItExists() && !isTransientlyUnlocked(path: shipItPath) && !isFileLocked(path: shipItPath) {
            switch setFileLocked(true, path: shipItPath) {
            case .success:
                report.relockedShipIt = true
            case .failure(.permissionDenied):
                report.permissionDenied = true
            case .failure:
                break
            }
        }

        return report
    }

    /// Pure testable helper for unit tests: locks any executable regular file inside a given directory.
    static func lockUnlockedRegularFiles(inDirectory dirPath: String) -> [String] {
        let fm = FileManager.default
        guard let entries = try? fm.contentsOfDirectory(atPath: dirPath) else { return [] }
        var locked: [String] = []
        for name in entries.sorted() where !name.hasPrefix(".") {
            let full = "\(dirPath)/\(name)"
            var st = stat()
            guard lstat(full, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else { continue }
            if !isFileLocked(path: full) {
                if case .success = setFileLocked(true, path: full) {
                    locked.append(full)
                }
            }
        }
        return locked
    }

    @discardableResult
    static func setCLILocked(_ lock: Bool, specificPath: String? = nil) -> Result<Void, LockError> {
        let targets: [String]
        if let specificPath {
            targets = [URL(fileURLWithPath: specificPath).resolvingSymlinksInPath().path]
        } else {
            targets = cliBinaryPaths()
        }
        guard !targets.isEmpty else { return .success(()) }

        var firstError: LockError?
        for target in targets {
            if case .failure(let err) = setFileLocked(lock, path: target), firstError == nil {
                firstError = err
            }
        }
        if let firstError { return .failure(firstError) }
        if specificPath == nil {
            GuardLogger.shared.info(lock ? "已锁定终端 claude CLI（共 \(targets.count) 个二进制去掉执行权限，禁止直接运行）" : "已解锁终端 claude CLI（共 \(targets.count) 个二进制恢复执行权限）")
        }
        return .success(())
    }

    @discardableResult
    static func setLocked(_ lock: Bool) -> Result<Void, LockError> {
        let hasDesktop = exists()
        let hasCLI = !cliBinaryPaths().isEmpty
        guard hasDesktop || hasCLI else { return .failure(.notFound) }

        // Always lock/unlock CLI binaries first (lives in user space, needs no App Management permission)
        let cliResult: Result<Void, LockError> = hasCLI ? setCLILocked(lock) : .success(())
        let desktopResult: Result<Void, LockError> = hasDesktop ? setDesktopLocked(lock) : .success(())

        if case .failure(let err) = desktopResult { return .failure(err) }
        if case .failure(let err) = cliResult { return .failure(err) }
        return .success(())
    }

    static func openAppManagementSettings() {
        if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AppBundles") {
            NSWorkspace.shared.open(url)
        }
    }
}

// MARK: - Single-Owner Bounded Child Reclamation

enum ReapResult: Equatable {
    case exited(Int32)
    case timedOutUnreaped
}

/// Single owner responsible for signaling, escalating, and reaping a direct child `Process`.
/// Re-checks `hasTerminated` under `ownerLock` before every signal/escalation, never uses raw-PID fallback
/// or negative PGID signaling, and never leaves zombies.
final class SandboxChildOwner {
    let id = UUID()
    let pid: Int32
    let label: String

    private let process: Process
    private let ownerLock = NSLock()
    private var hasTerminated: Bool = false
    private var terminationStatus: Int32 = 0
    private let exitSem = DispatchSemaphore(value: 0)
    private var _onNaturalExit: ((Int32) -> Void)?

    var onNaturalExit: ((Int32) -> Void)? {
        get {
            ownerLock.lock()
            defer { ownerLock.unlock() }
            return _onNaturalExit
        }
        set {
            ownerLock.lock()
            let already = hasTerminated
            let status = terminationStatus
            _onNaturalExit = newValue
            ownerLock.unlock()
            if already {
                newValue?(status)
            }
        }
    }

    var isTerminated: Bool {
        ownerLock.lock()
        defer { ownerLock.unlock() }
        return hasTerminated
    }

    init(process: Process, label: String) {
        self.process = process
        self.pid = process.processIdentifier
        self.label = label
        let ownerId = id
        GuardRuntime.shared.registerChildOwner(ownerId)

        process.terminationHandler = { [weak self] proc in
            if let self {
                self.markTerminated(status: proc.terminationStatus)
            } else {
                GuardRuntime.shared.unregisterChildOwner(ownerId)
            }
        }

        if !process.isRunning {
            markTerminated(status: process.terminationStatus)
        }
    }

    private func markTerminated(status: Int32) {
        ownerLock.lock()
        if hasTerminated {
            ownerLock.unlock()
            return
        }
        hasTerminated = true
        terminationStatus = status
        let cb = _onNaturalExit
        ownerLock.unlock()

        GuardRuntime.shared.unregisterChildOwner(id)
        exitSem.signal()
        cb?(status)
    }

    func waitForExit(timeoutMs: Int) -> ReapResult {
        ownerLock.lock()
        if hasTerminated {
            let status = terminationStatus
            ownerLock.unlock()
            return .exited(status)
        }
        ownerLock.unlock()

        let waitRes = exitSem.wait(timeout: .now() + .milliseconds(max(1, timeoutMs)))
        ownerLock.lock()
        if hasTerminated {
            let status = terminationStatus
            ownerLock.unlock()
            if waitRes == .success {
                exitSem.signal()
            }
            return .exited(status)
        }
        ownerLock.unlock()
        return .timedOutUnreaped
    }

    @discardableResult
    func terminateAndReap(freezeFirst: Bool, graceTimeoutMs: Int = 800, killTimeoutMs: Int = 1500) -> ReapResult {
        ownerLock.lock()
        if hasTerminated {
            let status = terminationStatus
            ownerLock.unlock()
            return .exited(status)
        }
        let targetPid = pid
        if freezeFirst {
            if targetPid > 0 && targetPid != getpid() {
                _ = kill(targetPid, SIGSTOP)
                _ = kill(targetPid, SIGKILL)
            }
            ownerLock.unlock()
        } else {
            if targetPid > 0 && targetPid != getpid() {
                _ = kill(targetPid, SIGTERM)
            }
            ownerLock.unlock()

            let graceRes = exitSem.wait(timeout: .now() + .milliseconds(max(1, graceTimeoutMs)))
            ownerLock.lock()
            if hasTerminated {
                let status = terminationStatus
                ownerLock.unlock()
                if graceRes == .success {
                    exitSem.signal()
                }
                return .exited(status)
            }
            // Re-checked hasTerminated == false under ownerLock before escalating to SIGKILL
            if targetPid > 0 && targetPid != getpid() {
                _ = kill(targetPid, SIGKILL)
            }
            ownerLock.unlock()
        }

        let killRes = exitSem.wait(timeout: .now() + .milliseconds(max(1, killTimeoutMs)))
        ownerLock.lock()
        if hasTerminated {
            let status = terminationStatus
            ownerLock.unlock()
            if killRes == .success {
                exitSem.signal()
            }
            return .exited(status)
        }
        ownerLock.unlock()
        return .timedOutUnreaped
    }
}

struct TeardownReport: Equatable {
    let epoch: UInt64
    let listenerCancelled: Bool
    let probesDrained: Bool
    let clientsReaped: Bool
    let elapsedMs: Int

    var allSucceeded: Bool {
        listenerCancelled && probesDrained && clientsReaped
    }
}

// MARK: - Production ProcessGuard State Machine

final class ProcessGuard {
    enum Phase: Equatable {
        case idle
        case opening(epoch: UInt64)
        case active(epoch: UInt64)
        case shuttingDown(epoch: UInt64)
    }

    private struct TrackedEntry {
        let session: ManagedSession
        let process: Process?
        let sandboxOwner: SandboxChildOwner?
        let tempFiles: [URL]
    }

    private struct GateOpenWaiter {
        let launchId: UUID
        let sem: DispatchSemaphore
        var result: Result<(LocalGateProxy, UInt64), Error>?
    }

    let sandboxMode: Bool
    let fixedGatePort: UInt16
    var dependencies: CheckDependencies = .live
    var fastWatchdogIntervalMs: Int = 250
    var staleThresholdMs: Int = 1500
    var fastCheckBudgetMs: Int = 800
    var networkProbeIntervalSeconds: Int = 15
    var listenerCancelTimeoutMs: Int = 2000
    var probeDrainTimeoutMs: Int = 2000

    // Instrumentation & sandbox hooks (nil in live production)
    var sandboxClientLauncher: ((_ gateURL: String, _ gatePort: UInt16, _ config: GuardConfig) -> Result<SandboxChildOwner, Error>)?
    var onGateCreatedForTest: ((LocalGateProxy, UInt64) -> Void)?
    var onGateSlammedHook: (() -> Void)?
    var onProcessKillStartedHook: (() -> Void)?
    var onTeardownCompleted: ((TeardownReport) -> Void)?
    var onBeforeProbeDrainInTeardown: ((UInt64) -> Void)?
    var probeBeforeLockBarrier: (() -> Void)?
    var probeBetweenRetryBarrier: (() -> Void)?
    var testBypassFastCheckInRemoteProbe: Bool = false

    // Strictly non-blocking state queue, dedicated teardown queue, concurrent watchdog I/O queue
    private let queue = DispatchQueue(label: "local.claude-guard.state")
    private let teardownQueue = DispatchQueue(label: "local.claude-guard.teardown")
    private let watchdogIOQueue = DispatchQueue(label: "local.claude-guard.watchdog-io", attributes: .concurrent)

    // State exclusively accessed on `self.queue`
    private var phase: Phase = .idle
    private var lifecycleEpoch: UInt64 = 0
    private var activeGate: LocalGateProxy?
    private var openingGate: LocalGateProxy?
    private var activeToken: EpochCancellationToken?
    private var entries: [UUID: TrackedEntry] = [:]
    private var pendingLaunches: Set<UUID> = []
    private var gateOpenWaiters: [(launchId: UUID, complete: (Result<(LocalGateProxy, UInt64), Error>) -> Void)] = []
    private var activeEpochLastVerifiedAtNs: UInt64 = 0
    private var inFlightFastCheck: Bool = false
    private var inFlightNetworkProbe: Bool = false
    private var pinnedNode: String?
    private var pinnedRouteGroup: String = "GLOBAL"
    private var pinnedEnv: ClashEnvironment?
    private var activeConfig: GuardConfig?

    // Teardown report storage (lock protected)
    private let reportLock = NSLock()
    private var reportsByEpoch: [UInt64: TeardownReport] = [:]
    private var latestReport: TeardownReport?

    // Event-driven watchers (accessed only on `self.queue`)
    private var proxyDynamicStore: SCDynamicStore?
    private var coreExitSource: DispatchSourceProcess?
    private var luluExtExitSource: DispatchSourceProcess?
    private var luluAppExitSource: DispatchSourceProcess?
    private var profileFileSource: DispatchSourceFileSystemObject?
    private var watchedProfilePath: String?
    private var fastWatchdogTimer: DispatchSourceTimer?
    private var networkWatchdogTimer: DispatchSourceTimer?
    private var livenessTimer: DispatchSourceTimer?

    // Always-on background protection (runs even when phase == .idle in live GUI mode)
    private var backgroundMonitorTimer: DispatchSourceTimer?
    private var cliVersionsDirSource: DispatchSourceFileSystemObject?
    private var backgroundProtectionEnabled: Bool = false
    private var userExplicitlyUnlocked: Bool = false

    var onSessionsChanged: (([ManagedSession]) -> Void)?
    var onWatchdogCheckPassed: ((Date, String) -> Void)?
    var onWatchdogAlertAndKilled: ((String) -> Void)?
    var onLockStateChanged: ((_ locked: Bool, _ permissionDenied: Bool) -> Void)?
    var onRogueProcessIntercepted: ((String) -> Void)?

    init(sandboxMode: Bool = false, fixedGatePort: UInt16 = LocalGateProxy.defaultPort) {
        self.sandboxMode = sandboxMode
        self.fixedGatePort = fixedGatePort
    }

    var activeGatePort: UInt16? {
        queue.sync { activeGate?.listenPort }
    }

    var currentEpochForTest: UInt64 {
        queue.sync { lifecycleEpoch }
    }

    var currentPhaseForTest: Phase {
        queue.sync { phase }
    }

    var currentActiveEpochLastVerifiedAtNsForTest: UInt64 {
        queue.sync { activeEpochLastVerifiedAtNs }
    }

    var activeTokenForTest: EpochCancellationToken? {
        queue.sync { activeToken }
    }

    var activeGateForTest: LocalGateProxy? {
        queue.sync { activeGate }
    }

    /// Launches a Desktop, CLI, or sandbox session under a per-epoch `LocalGateProxy`.
    /// Gate opening and child spawning occur strictly OFF `self.queue`.
    func launch(target: LaunchTarget, config: GuardConfig, env: ClashEnvironment) -> Result<ManagedSession, Error> {
        if sandboxMode {
            if fixedGatePort == LocalGateProxy.defaultPort {
                return .failure(NSError(domain: "ProcessGuard", code: 200, userInfo: [NSLocalizedDescriptionKey: "沙箱模式严禁绑定生产端口 17897"]))
            }
            guard sandboxClientLauncher != nil else {
                return .failure(NSError(domain: "ProcessGuard", code: 201, userInfo: [NSLocalizedDescriptionKey: "沙箱模式缺少 sandboxClientLauncher，禁止启动实机 Claude"]))
            }
        } else if target == .desktopApp {
            // If Desktop Claude.app is already running under our guard, just bring it to front
            if let existing = queue.sync(execute: {
                entries.values.first(where: { $0.session.target == .desktopApp })?.session
            }), dependencies.isPidAlive(existing.pid) {
                if let app = NSRunningApplication(processIdentifier: existing.pid) {
                    app.activate()
                }
                GuardLogger.shared.info("受守护的 Claude 桌面端 (PID \(existing.pid)) 已在运行，已切换到前台")
                return .success(existing)
            }
        }

        // Step 1: Acquire or open the gate off-queue
        let launchId = UUID()
        enum GateAcquirePlan {
            case useExisting(LocalGateProxy, UInt64)
            case openNew(LocalGateProxy, UInt64)
            case waitForOpening(DispatchSemaphore, () -> Result<(LocalGateProxy, UInt64), Error>)
        }

        let plan: GateAcquirePlan = queue.sync {
            if case .active(let ep) = self.phase, let gate = self.activeGate {
                self.pendingLaunches.insert(launchId)
                return .useExisting(gate, ep)
            }
            if case .opening = self.phase {
                let sem = DispatchSemaphore(value: 0)
                let boxLock = NSLock()
                var boxResult: Result<(LocalGateProxy, UInt64), Error> = .failure(
                    NSError(domain: "ProcessGuard", code: 202, userInfo: [NSLocalizedDescriptionKey: "等待门禁开启被中断"])
                )
                self.gateOpenWaiters.append((launchId: launchId, complete: { res in
                    boxLock.lock()
                    boxResult = res
                    boxLock.unlock()
                    sem.signal()
                }))
                return .waitForOpening(sem) {
                    boxLock.lock()
                    defer { boxLock.unlock() }
                    return boxResult
                }
            }

            // Transition .idle / .shuttingDown -> .opening(newEpoch)
            self.lifecycleEpoch += 1
            let newEpoch = self.lifecycleEpoch
            self.phase = .opening(epoch: newEpoch)
            self.pendingLaunches.insert(launchId)
            self.pinnedNode = env.selectedNode
            self.pinnedRouteGroup = env.effectiveRouteGroup
            self.pinnedEnv = env
            self.activeConfig = config

            let newGate = LocalGateProxy(listenPort: self.fixedGatePort, ownerEpoch: newEpoch)
            newGate.onSlamShutHook = self.onGateSlammedHook
            self.openingGate = newGate
            self.onGateCreatedForTest?(newGate, newEpoch)
            return .openNew(newGate, newEpoch)
        }

        let gate: LocalGateProxy
        let openEpoch: UInt64

        switch plan {
        case .useExisting(let existingGate, let ep):
            gate = existingGate
            openEpoch = ep

        case .waitForOpening(let sem, let readResult):
            sem.wait()
            switch readResult() {
            case .success(let pair):
                gate = pair.0
                openEpoch = pair.1
            case .failure(let err):
                return .failure(err)
            }

        case .openNew(let newGate, let newEpoch):
            // Open listener OFF `self.queue` (uncommitted until epoch re-verification inside `self.queue`)
            let openError: Error?
            if fixedGatePort == 0 {
                switch newGate.openEphemeralGate(upstreamPort: env.proxyPort, autoCommit: false) {
                case .success:
                    openError = nil
                case .failure(let err):
                    openError = err
                }
            } else {
                switch newGate.openGate(upstreamPort: env.proxyPort, autoCommit: false) {
                case .success:
                    openError = nil
                case .failure(let err):
                    openError = err
                }
            }

            let commitResult: Result<(LocalGateProxy, UInt64), Error> = queue.sync {
                if let openError {
                    self.pendingLaunches.remove(launchId)
                    if self.openingGate === newGate { self.openingGate = nil }
                    if self.lifecycleEpoch == newEpoch {
                        self.phase = .idle
                        self.clearPinnedStateLocked()
                    }
                    let cutoff = newGate.initiateImmediateCutoff(waitForProbes: false)
                    self.teardownQueue.async {
                        _ = cutoff.waitForListenerCancelled(timeoutMs: self.listenerCancelTimeoutMs)
                    }
                    let waiters = self.gateOpenWaiters
                    self.gateOpenWaiters.removeAll()
                    for w in waiters { w.complete(.failure(openError)) }
                    return .failure(openError)
                }

                // Atomically validate epoch still matches and commit acceptance
                guard self.lifecycleEpoch == newEpoch,
                      self.phase == .opening(epoch: newEpoch),
                      self.openingGate === newGate,
                      newGate.commitAcceptance(expectedEpoch: newEpoch) else {
                    self.pendingLaunches.remove(launchId)
                    if self.openingGate === newGate { self.openingGate = nil }
                    let err = NSError(domain: "ProcessGuard", code: 203, userInfo: [NSLocalizedDescriptionKey: "门禁开启提交前代次已失效"])
                    let cutoff = newGate.initiateImmediateCutoff(waitForProbes: false)
                    self.teardownQueue.async {
                        _ = cutoff.waitForListenerCancelled(timeoutMs: self.listenerCancelTimeoutMs)
                    }
                    let waiters = self.gateOpenWaiters
                    self.gateOpenWaiters.removeAll()
                    for w in waiters { w.complete(.failure(err)) }
                    return .failure(err)
                }

                self.openingGate = nil
                self.activeGate = newGate
                self.activeToken = EpochCancellationToken(
                    epoch: newEpoch,
                    gateInstanceId: newGate.gateInstanceId,
                    gatePort: newGate.listenPort
                )
                self.phase = .active(epoch: newEpoch)
                // Epoch-bound stale anchor: ALWAYS reset when entering .active(newEpoch)
                self.activeEpochLastVerifiedAtNs = DispatchTime.now().uptimeNanoseconds
                self.inFlightFastCheck = false
                self.inFlightNetworkProbe = false

                // Start watchers early (guarded by !entries.isEmpty || !pendingLaunches.isEmpty)
                self.startAllWatchersLocked(config: config, env: env, epoch: newEpoch)

                let waiters = self.gateOpenWaiters
                self.gateOpenWaiters.removeAll()
                for w in waiters {
                    self.pendingLaunches.insert(w.launchId)
                    w.complete(.success((newGate, newEpoch)))
                }
                return .success((newGate, newEpoch))
            }

            switch commitResult {
            case .success(let pair):
                gate = pair.0
                openEpoch = pair.1
            case .failure(let err):
                GuardLogger.shared.error("开启本地门禁中继失败：\(err.localizedDescription)")
                return .failure(err)
            }
        }

        // Step 2: Spawn child process OFF `self.queue`
        let gateURL = gate.proxyURL
        let spawnResult: Result<TrackedEntry, Error>
        if sandboxMode {
            if let launcher = sandboxClientLauncher {
                switch launcher(gateURL, gate.listenPort, config) {
                case .success(let owner):
                    let session = ManagedSession(id: UUID(), target: target, pid: owner.pid, startedAt: Date(), workdir: nil)
                    spawnResult = .success(TrackedEntry(session: session, process: nil, sandboxOwner: owner, tempFiles: []))
                case .failure(let err):
                    spawnResult = .failure(err)
                }
            } else {
                spawnResult = .failure(NSError(domain: "ProcessGuard", code: 201, userInfo: [NSLocalizedDescriptionKey: "沙箱模式缺少客户端启动器"]))
            }
        } else {
            switch target {
            case .desktopApp:
                spawnResult = spawnDesktopApp(proxyURL: gateURL, config: config, epoch: openEpoch)
            case .cliTerminal:
                spawnResult = spawnCLITerminal(proxyURL: gateURL, config: config)
            }
        }

        // Step 3: Commit spawned entry on `self.queue` (handling races & immediate exit)
        switch spawnResult {
        case .failure(let err):
            queue.sync {
                self.pendingLaunches.remove(launchId)
                if self.lifecycleEpoch == openEpoch && self.entries.isEmpty && self.pendingLaunches.isEmpty {
                    _ = self.invalidateEpochLocked(freezeFirst: false, reason: nil)
                }
            }
            return .failure(err)

        case .success(let entry):
            enum CommitOutcome {
                case committed([ManagedSession])
                case epochStale
                case exitedImmediately
            }

            let outcome: CommitOutcome = queue.sync {
                self.pendingLaunches.remove(launchId)

                guard self.lifecycleEpoch == openEpoch, case .active(let curEp) = self.phase, curEp == openEpoch else {
                    return .epochStale
                }

                if let owner = entry.sandboxOwner, owner.isTerminated {
                    if self.entries.isEmpty && self.pendingLaunches.isEmpty {
                        _ = self.invalidateEpochLocked(freezeFirst: false, reason: nil)
                    }
                    return .exitedImmediately
                }

                self.entries[entry.session.id] = entry
                return .committed(self.sortedSessionsLocked())
            }

            switch outcome {
            case .epochStale:
                // Spawn completed after epoch was invalidated: synchronously terminate & reap on teardownQueue
                // (we are already off `self.queue`, so waiting here guarantees zero dangling child on return).
                teardownQueue.sync {
                    if let owner = entry.sandboxOwner {
                        _ = owner.terminateAndReap(freezeFirst: true)
                    } else {
                        self.terminateProcessTree(rootPid: entry.session.pid, freezeFirst: true)
                    }
                    self.cleanupFiles(entry.tempFiles)
                }
                return .failure(NSError(domain: "ProcessGuard", code: 204, userInfo: [NSLocalizedDescriptionKey: "子进程派生期间守护代次已失效，已立即回收"]))

            case .exitedImmediately:
                cleanupFiles(entry.tempFiles)
                return .failure(NSError(domain: "ProcessGuard", code: 205, userInfo: [NSLocalizedDescriptionKey: "子进程启动后即刻退出，已关闭门禁"]))

            case .committed(let snapshot):
                if let owner = entry.sandboxOwner {
                    owner.onNaturalExit = { [weak self] _ in
                        self?.handleSessionExitedNaturally(sessionId: entry.session.id, pid: entry.session.pid, label: "沙箱会话", epoch: openEpoch)
                    }
                }
                DispatchQueue.main.async {
                    self.onSessionsChanged?(snapshot)
                }
                return .success(entry.session)
            }
        }
    }

    /// Safely closes a single managed session without disturbing other managed sessions or Clash.
    @discardableResult
    func closeSession(id: UUID, sync: Bool = false) -> TeardownReport? {
        enum ClosePlan {
            case notFound
            case lastSession(DispatchSemaphore, UInt64)
            case singleSession(TrackedEntry, [ManagedSession])
        }

        let plan: ClosePlan = queue.sync {
            guard let entry = self.entries.removeValue(forKey: id) else {
                return .notFound
            }
            let remaining = self.sortedSessionsLocked()
            if remaining.isEmpty && self.pendingLaunches.isEmpty {
                let closedEpoch = self.lifecycleEpoch
                let sem = self.invalidateEpochLocked(freezeFirst: false, reason: nil, extraEntriesToReap: [entry])
                return .lastSession(sem, closedEpoch)
            }
            return .singleSession(entry, remaining)
        }

        switch plan {
        case .notFound:
            return nil

        case .lastSession(let sem, let closedEpoch):
            if sync {
                sem.wait()
                return reportForEpoch(closedEpoch)
            }
            return nil

        case .singleSession(let entry, let remaining):
            let doneSem = DispatchSemaphore(value: 0)
            var reaped = true
            teardownQueue.async {
                GuardLogger.shared.info("用户关闭单个受管会话：\(entry.session.target.displayName) (PID \(entry.session.pid))")
                if let owner = entry.sandboxOwner {
                    if case .timedOutUnreaped = owner.terminateAndReap(freezeFirst: false) {
                        reaped = false
                    }
                } else {
                    self.terminateProcessTree(rootPid: entry.session.pid, freezeFirst: false)
                    if !self.sandboxMode && entry.session.target == .desktopApp {
                        self.terminateAllDesktopClaudeProcesses(freezeFirst: false)
                    }
                }
                self.cleanupFiles(entry.tempFiles)
                DispatchQueue.main.async {
                    self.onSessionsChanged?(remaining)
                }
                doneSem.signal()
            }
            if sync {
                doneSem.wait()
                return TeardownReport(
                    epoch: currentEpochForTest,
                    listenerCancelled: false,
                    probesDrained: true,
                    clientsReaped: reaped,
                    elapsedMs: 0
                )
            }
            return nil
        }
    }

    /// Safely shuts down ALL managed sessions and closes the gate. Leaves Clash untouched.
    /// Non-blocking on `self.queue`; when `sync == true`, waits OFF `self.queue` for full `TeardownReport`.
    @discardableResult
    func safeShutdown(sync: Bool = false) -> TeardownReport? {
        let (sem, closedEpoch): (DispatchSemaphore, UInt64) = queue.sync {
            let ep = self.lifecycleEpoch
            let s = self.invalidateEpochLocked(freezeFirst: false, reason: nil)
            return (s, ep)
        }
        if sync {
            sem.wait()
            return reportForEpoch(closedEpoch)
        }
        return nil
    }

    /// Triggers a watchdog violation directly (used in automated lifecycle tests).
    @discardableResult
    func triggerWatchdogViolationForTest(reason: String, waitForTeardown: Bool = true) -> TeardownReport? {
        let (sem, closedEpoch): (DispatchSemaphore?, UInt64) = queue.sync {
            let ep = self.lifecycleEpoch
            let s = self.handleWatchdogViolationLocked(reason: reason)
            return (s, ep)
        }
        if waitForTeardown, let sem {
            sem.wait()
            return reportForEpoch(closedEpoch)
        }
        return nil
    }

    /// Immediately dispatches a remote watchdog probe on `watchdogIOQueue` (for deterministic T5 testing).
    func triggerRemoteProbeNowForTest(completion: (() -> Void)? = nil) {
        queue.async { [weak self] in
            guard let self else { completion?(); return }
            self.dispatchRemoteProbeLocked(completion: completion)
        }
    }

    func latestTeardownReport() -> TeardownReport? {
        reportLock.lock()
        defer { reportLock.unlock() }
        return latestReport
    }

    private func reportForEpoch(_ epoch: UInt64) -> TeardownReport? {
        reportLock.lock()
        defer { reportLock.unlock() }
        return reportsByEpoch[epoch] ?? latestReport
    }

    private func storeTeardownReport(_ report: TeardownReport) {
        reportLock.lock()
        reportsByEpoch[report.epoch] = report
        latestReport = report
        reportLock.unlock()
    }

    /// Strictly NON-BLOCKING epoch invalidation on `self.queue`.
    /// Performs microsecond state transition + immediate cutoff + token revocation on `self.queue`,
    /// then dispatches ALL blocking teardown (listener cancel wait, probe drain, client reap) to `teardownQueue`.
    private func invalidateEpochLocked(
        freezeFirst: Bool,
        reason: String?,
        extraEntriesToReap: [TrackedEntry] = []
    ) -> DispatchSemaphore {
        let closedEpoch = self.lifecycleEpoch
        self.lifecycleEpoch += 1

        let gate = self.activeGate ?? self.openingGate
        self.activeGate = nil
        self.openingGate = nil

        let token = self.activeToken
        self.activeToken = nil

        var allEntries = Array(self.entries.values)
        allEntries.append(contentsOf: extraEntriesToReap)
        self.entries.removeAll()

        let waiters = self.gateOpenWaiters
        self.gateOpenWaiters.removeAll()
        let cancelErr = NSError(domain: "ProcessGuard", code: 206, userInfo: [NSLocalizedDescriptionKey: reason ?? "守护已关闭"])
        for w in waiters {
            w.complete(.failure(cancelErr))
        }

        self.stopAllWatchersLocked()
        self.clearPinnedStateLocked()
        self.inFlightFastCheck = false
        self.inFlightNetworkProbe = false
        self.phase = .idle

        // Phase 1 (microseconds, strictly non-blocking): revoke token & slam gate shut
        let runningProbes = token?.revoke() ?? []
        let cutoffHandle = gate?.initiateImmediateCutoff(waitForProbes: token != nil)

        let doneSem = DispatchSemaphore(value: 0)
        let isSandbox = self.sandboxMode
        let listenerTimeout = self.listenerCancelTimeoutMs
        let probeTimeout = self.probeDrainTimeoutMs

        // Phase 2 (off-queue full reclamation on teardownQueue)
        teardownQueue.async { [weak self] in
            guard let self else {
                doneSem.signal()
                return
            }
            let startNs = DispatchTime.now().uptimeNanoseconds

            // (a) Wait for old listener `.cancelled` confirmation
            let listenerCancelled = cutoffHandle?.waitForListenerCancelled(timeoutMs: listenerTimeout) ?? true

            // Optional test hook after listener cancelled & before probe drain finishes
            self.onBeforeProbeDrainInTeardown?(closedEpoch)

            // (b) Terminate & drain all probe child permits for the closed epoch
            var probesToKill = runningProbes
            if let token {
                let extraRunning = token.currentRunningOwners()
                let existingIds = Set(probesToKill.map(\.id))
                for extra in extraRunning where !existingIds.contains(extra.id) {
                    probesToKill.append(extra)
                }
            }
            for probeOwner in probesToKill {
                _ = probeOwner.terminateAndReap(freezeFirst: true)
            }
            let probesDrained = token?.waitUntilAllPermitsDrained(timeoutMs: probeTimeout) ?? true
            if probesDrained, let gate, gate.listenPort > 0 {
                _ = GuardRuntime.shared.completeProbesDrained(
                    port: gate.listenPort,
                    ownerEpoch: gate.ownerEpoch,
                    gateInstanceId: gate.gateInstanceId
                )
            }

            // (c) Terminate & reap all managed client sessions (strictly AFTER gate slam!)
            self.onProcessKillStartedHook?()
            var clientsReaped = true
            var hadDesktop = false
            for entry in allEntries {
                if entry.session.target == .desktopApp { hadDesktop = true }
                if let owner = entry.sandboxOwner {
                    if case .timedOutUnreaped = owner.terminateAndReap(freezeFirst: freezeFirst) {
                        clientsReaped = false
                    }
                } else {
                    self.terminateProcessTree(rootPid: entry.session.pid, freezeFirst: freezeFirst)
                }
                self.cleanupFiles(entry.tempFiles)
            }
            if !isSandbox && hadDesktop {
                self.terminateAllDesktopClaudeProcesses(freezeFirst: freezeFirst)
            }

            let elapsedMs = Int((DispatchTime.now().uptimeNanoseconds - startNs) / 1_000_000)
            let report = TeardownReport(
                epoch: closedEpoch,
                listenerCancelled: listenerCancelled,
                probesDrained: probesDrained,
                clientsReaped: clientsReaped,
                elapsedMs: elapsedMs
            )
            self.storeTeardownReport(report)
            self.onTeardownCompleted?(report)

            if let reason {
                GuardLogger.shared.error("守护异常拦截完成（回收耗时 \(elapsedMs)ms，listener=\(listenerCancelled) probes=\(probesDrained) clients=\(clientsReaped)）：\(reason)")
            }
            doneSem.signal()
        }

        if let reason {
            GuardLogger.shared.error("守护异常拦截已立即切断门禁（epoch=\(closedEpoch)，会话数=\(allEntries.count)）｜原因：\(reason)")
            if !isSandbox {
                DispatchQueue.global(qos: .userInitiated).async {
                    self.sendAlertNotification(reason: reason)
                }
            }
            DispatchQueue.main.async {
                self.onSessionsChanged?([])
                self.onWatchdogAlertAndKilled?(reason)
            }
        } else {
            DispatchQueue.main.async {
                self.onSessionsChanged?([])
            }
        }

        return doneSem
    }

    @discardableResult
    private func handleWatchdogViolationLocked(reason: String) -> DispatchSemaphore? {
        guard phase != .idle else { return nil }
        return invalidateEpochLocked(freezeFirst: true, reason: reason)
    }

    private func sortedSessionsLocked() -> [ManagedSession] {
        entries.values.map(\.session).sorted { $0.startedAt < $1.startedAt }
    }

    private func clearPinnedStateLocked() {
        pinnedNode = nil
        pinnedRouteGroup = "GLOBAL"
        pinnedEnv = nil
        activeConfig = nil
    }

    // MARK: - Live Desktop / CLI Launch (Strictly blocked when sandboxMode == true)

    private func spawnDesktopApp(proxyURL: String, config: GuardConfig, epoch: UInt64) -> Result<TrackedEntry, Error> {
        guard !sandboxMode else {
            return .failure(NSError(domain: "ClaudeGuard", code: 199, userInfo: [NSLocalizedDescriptionKey: "沙箱模式禁止启动实机 Claude.app"]))
        }
        let exePath = ClaudeAppLock.executablePath
        guard ClaudeAppLock.exists() else {
            let err = NSError(
                domain: "ClaudeGuard",
                code: 101,
                userInfo: [NSLocalizedDescriptionKey: "找不到 /Applications/Claude.app/Contents/MacOS/Claude，请确认已安装官方 Claude.app"]
            )
            GuardLogger.shared.error(err.localizedDescription)
            return .failure(err)
        }

        let existingDesktopPids = findDesktopClaudePids()
        if !existingDesktopPids.isEmpty {
            GuardLogger.shared.warn("启动前检测到已有未受守护的 Claude.app 进程 \(existingDesktopPids)，先清理以防 Electron 单实例脱管")
            terminateAllDesktopClaudeProcesses(freezeFirst: false)
        }

        let wasLocked = !ClaudeAppLock.isFileLocked(path: exePath) ? false : true
        ClaudeAppLock.beginTransientUnlock(path: exePath)
        if wasLocked {
            if case .failure(let lockErr) = ClaudeAppLock.setDesktopLocked(false, includeShipIt: false) {
                ClaudeAppLock.endTransientUnlock(path: exePath)
                GuardLogger.shared.error("瞬时解锁 Claude.app 失败: \(lockErr.localizedDescription)")
                return .failure(lockErr)
            }
        }
        defer {
            if wasLocked {
                _ = ClaudeAppLock.setDesktopLocked(true, includeShipIt: true)
            } else if ClaudeAppLock.shipItExists() && !ClaudeAppLock.isShipItLocked() {
                _ = ClaudeAppLock.setDesktopLocked(true, includeShipIt: true)
            }
            ClaudeAppLock.endTransientUnlock(path: exePath)
        }

        let process = Process()
        process.executableURL = URL(fileURLWithPath: exePath)
        process.arguments = ["--proxy-server=\(proxyURL)"]

        var mergedEnv = ProcessInfo.processInfo.environment
        for key in ["NO_PROXY", "no_proxy", "FTP_PROXY", "ftp_proxy", "HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"] {
            mergedEnv.removeValue(forKey: key)
        }
        mergedEnv["HTTP_PROXY"] = proxyURL
        mergedEnv["HTTPS_PROXY"] = proxyURL
        mergedEnv["ALL_PROXY"] = proxyURL
        mergedEnv["http_proxy"] = proxyURL
        mergedEnv["https_proxy"] = proxyURL
        mergedEnv["all_proxy"] = proxyURL
        mergedEnv["NODE_USE_ENV_PROXY"] = "1"
        mergedEnv["CLAUDE_AIRLOCK_GUARDED"] = "1"
        mergedEnv["CLAUDE_AIRLOCK_GATE_PORT"] = "\(Int(LocalGateProxy.defaultPort))"
        mergedEnv["DISABLE_AUTOUPDATER"] = "1"
        process.environment = mergedEnv

        do {
            try process.run()
        } catch {
            GuardLogger.shared.error("启动 Claude.app 失败: \(error.localizedDescription)")
            return .failure(error)
        }

        let pid = process.processIdentifier
        let session = ManagedSession(id: UUID(), target: .desktopApp, pid: pid, startedAt: Date(), workdir: nil)
        GuardLogger.shared.info("已通过门禁启动 Claude 桌面端 (PID \(pid))，代理=\(proxyURL)")

        process.terminationHandler = { [weak self] _ in
            self?.handleSessionExitedNaturally(sessionId: session.id, pid: pid, label: "Claude 桌面端", epoch: epoch)
        }

        return .success(TrackedEntry(session: session, process: process, sandboxOwner: nil, tempFiles: []))
    }

    private func spawnCLITerminal(proxyURL: String, config: GuardConfig) -> Result<TrackedEntry, Error> {
        guard !sandboxMode else {
            return .failure(NSError(domain: "ClaudeGuard", code: 199, userInfo: [NSLocalizedDescriptionKey: "沙箱模式禁止启动实机终端"]))
        }
        guard let claudeBin = resolveClaudeBinary() else {
            let err = NSError(
                domain: "ClaudeGuard",
                code: 102,
                userInfo: [NSLocalizedDescriptionKey: "未找到 claude 命令（已检查 ~/.local/bin/claude、/opt/homebrew/bin/claude、/usr/local/bin/claude）"]
            )
            GuardLogger.shared.error(err.localizedDescription)
            return .failure(err)
        }

        let cacheDir = GuardPaths.current.cachesDir
        try? FileManager.default.createDirectory(at: cacheDir, withIntermediateDirectories: true)

        let sessionID = UUID()
        let scriptURL = cacheDir.appendingPathComponent("run-\(sessionID.uuidString).command")
        let pidFileURL = cacheDir.appendingPathComponent("pid-\(sessionID.uuidString).txt")

        let workdir = FileManager.default.fileExists(atPath: config.cliWorkingDirectory)
            ? config.cliWorkingDirectory
            : FileManager.default.homeDirectoryForCurrentUser.path

        func shQuote(_ s: String) -> String {
            "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
        }

        let scriptContent = """
        #!/bin/zsh
        unset NO_PROXY no_proxy FTP_PROXY ftp_proxy HTTP_PROXY http_proxy HTTPS_PROXY https_proxy ALL_PROXY all_proxy
        export HTTP_PROXY=\(shQuote(proxyURL))
        export HTTPS_PROXY=\(shQuote(proxyURL))
        export ALL_PROXY=\(shQuote(proxyURL))
        export http_proxy=\(shQuote(proxyURL))
        export https_proxy=\(shQuote(proxyURL))
        export all_proxy=\(shQuote(proxyURL))
        export NODE_USE_ENV_PROXY='1'
        export CLAUDE_AIRLOCK_GUARDED='1'
        export CLAUDE_AIRLOCK_GATE_PORT='\(Int(LocalGateProxy.defaultPort))'
        export DISABLE_AUTOUPDATER='1'
        cd \(shQuote(workdir)) || cd "$HOME"
        echo $$ > \(shQuote(pidFileURL.path))
        exec \(shQuote(claudeBin))
        """

        do {
            try scriptContent.write(to: scriptURL, atomically: true, encoding: .utf8)
            try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: scriptURL.path)
        } catch {
            return .failure(error)
        }

        let realClaudeBin = URL(fileURLWithPath: claudeBin).resolvingSymlinksInPath().path
        let wasCLILocked = ClaudeAppLock.isFileLocked(path: realClaudeBin)
        ClaudeAppLock.beginTransientUnlock(path: realClaudeBin)
        if wasCLILocked {
            if case .failure(let lockErr) = ClaudeAppLock.setCLILocked(false, specificPath: realClaudeBin) {
                ClaudeAppLock.endTransientUnlock(path: realClaudeBin)
                GuardLogger.shared.error("瞬时解锁终端 claude 失败: \(lockErr.localizedDescription)")
                return .failure(lockErr)
            }
        }
        defer {
            if wasCLILocked {
                _ = ClaudeAppLock.setCLILocked(true, specificPath: realClaudeBin)
            }
            ClaudeAppLock.endTransientUnlock(path: realClaudeBin)
        }

        let terminal = chooseTerminal(preferred: config.terminalChoice)
        let launchRes: CommandOutput
        switch terminal {
        case .ghostty:
            launchRes = ShellHelper.run(
                executable: "/usr/bin/open",
                arguments: ["-na", "/Applications/Ghostty.app", "--args", "-e", scriptURL.path],
                timeoutSeconds: 6
            )
        case .iterm:
            launchRes = ShellHelper.run(
                executable: "/usr/bin/open",
                arguments: ["-a", "/Applications/iTerm.app", scriptURL.path],
                timeoutSeconds: 6
            )
        case .terminal, .auto:
            launchRes = ShellHelper.run(
                executable: "/usr/bin/open",
                arguments: ["-a", "/System/Applications/Utilities/Terminal.app", scriptURL.path],
                timeoutSeconds: 6
            )
        }

        guard launchRes.exitCode == 0 else {
            cleanupFiles([scriptURL, pidFileURL])
            let err = NSError(domain: "ClaudeGuard", code: 103, userInfo: [NSLocalizedDescriptionKey: "无法打开终端运行 claude: \(launchRes.stderr)"])
            GuardLogger.shared.error(err.localizedDescription)
            return .failure(err)
        }

        var acquiredPid: Int32? = nil
        let deadline = Date().addingTimeInterval(5.0)
        while Date() < deadline {
            if let text = try? String(contentsOf: pidFileURL, encoding: .utf8),
               let pid = Int32(text.trimmingCharacters(in: .whitespacesAndNewlines)),
               pid > 0 {
                acquiredPid = pid
                break
            }
            usleep(100_000)
        }

        guard let pid = acquiredPid else {
            cleanupFiles([scriptURL, pidFileURL])
            let err = NSError(domain: "ClaudeGuard", code: 104, userInfo: [NSLocalizedDescriptionKey: "终端已打开，但超时未能获取到 claude 子进程 PID"])
            GuardLogger.shared.error(err.localizedDescription)
            return .failure(err)
        }

        // Wait briefly for `exec claudeBin` to replace zsh image before re-locking the binary
        if wasCLILocked {
            let execDeadline = Date().addingTimeInterval(1.0)
            while Date() < execDeadline {
                let ps = ShellHelper.runMetadata(executable: "/bin/ps", arguments: ["-p", "\(pid)", "-o", "comm="], timeoutSeconds: 1)
                let comm = ps.stdout.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                if !comm.isEmpty && !comm.hasSuffix("zsh") {
                    break
                }
                usleep(50_000)
            }
        }

        let session = ManagedSession(id: sessionID, target: .cliTerminal, pid: pid, startedAt: Date(), workdir: workdir)
        GuardLogger.shared.info("已通过 \(terminal.displayName) 启动 Claude Code (PID \(pid))，目录=\(workdir)，代理=\(proxyURL)")
        return .success(TrackedEntry(session: session, process: nil, sandboxOwner: nil, tempFiles: [scriptURL, pidFileURL]))
    }

    private func handleSessionExitedNaturally(sessionId: UUID, pid: Int32, label: String, epoch: UInt64) {
        queue.async { [weak self] in
            guard let self else { return }
            guard self.lifecycleEpoch == epoch, case .active(let curEp) = self.phase, curEp == epoch else { return }
            guard let removed = self.entries.removeValue(forKey: sessionId) else { return }
            self.cleanupFiles(removed.tempFiles)
            let remaining = self.sortedSessionsLocked()
            if remaining.isEmpty && self.pendingLaunches.isEmpty {
                GuardLogger.shared.info("检测到 \(label) (PID \(pid)) 已自行退出，无剩余受管会话与在途启动，已关闭门禁并结束守护")
                _ = self.invalidateEpochLocked(freezeFirst: false, reason: nil)
                if !self.sandboxMode && removed.session.target == .desktopApp {
                    self.schedulePostDesktopExitShipItSweepLocked()
                }
            } else {
                GuardLogger.shared.info("检测到 \(label) (PID \(pid)) 已自行退出，继续守护其余 \(remaining.count) 个会话（在途启动 \(self.pendingLaunches.count)）")
                DispatchQueue.main.async {
                    self.onSessionsChanged?(remaining)
                }
            }
        }
    }

    private func resolveClaudeBinary() -> String? {
        let fm = FileManager.default
        let home = fm.homeDirectoryForCurrentUser.path
        let candidates = [
            "\(home)/.local/bin/claude",
            "/opt/homebrew/bin/claude",
            "/usr/local/bin/claude"
        ]
        for path in candidates {
            if fm.fileExists(atPath: path) {
                let realPath = URL(fileURLWithPath: path).resolvingSymlinksInPath().path
                var st = stat()
                if lstat(realPath, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG {
                    return path
                }
            }
        }
        let which = ShellHelper.run(executable: "/bin/zsh", arguments: ["-lc", "command -v claude"], timeoutSeconds: 3)
        let resolved = which.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        if !resolved.isEmpty && fm.fileExists(atPath: resolved) {
            return resolved
        }
        return nil
    }

    private func chooseTerminal(preferred: TerminalChoice) -> TerminalChoice {
        let fm = FileManager.default
        switch preferred {
        case .ghostty where fm.fileExists(atPath: "/Applications/Ghostty.app"):
            return .ghostty
        case .iterm where fm.fileExists(atPath: "/Applications/iTerm.app"):
            return .iterm
        case .terminal:
            return .terminal
        default:
            if fm.fileExists(atPath: "/Applications/Ghostty.app") { return .ghostty }
            if fm.fileExists(atPath: "/Applications/iTerm.app") { return .iterm }
            return .terminal
        }
    }

    // MARK: - Watchers, Off-Queue 250ms Fast Check & 15s Remote Probe

    private func startAllWatchersLocked(config: GuardConfig, env: ClashEnvironment, epoch: UInt64) {
        if !sandboxMode {
            // A) macOS SCDynamicStore watcher for System Proxy & IPv4 changes
            startSystemProxyWatcherLocked(epoch: epoch)

            // B) kqueue EVFILT_PROC NOTE_EXIT on Clash core & LuLu PIDs
            if let corePid = env.corePid {
                let procSource = DispatchSource.makeProcessSource(identifier: corePid, eventMask: .exit, queue: queue)
                procSource.setEventHandler { [weak self] in
                    guard let self, self.lifecycleEpoch == epoch, (!self.entries.isEmpty || !self.pendingLaunches.isEmpty) else { return }
                    self.handleWatchdogViolationLocked(reason: "Clash 核心进程 (PID \(corePid)) 已退出（事件监听触发）")
                }
                self.coreExitSource = procSource
                procSource.resume()
            }
            if config.requireLuLu {
                if let extPid = env.luluExtensionPid {
                    let s = DispatchSource.makeProcessSource(identifier: extPid, eventMask: .exit, queue: queue)
                    s.setEventHandler { [weak self] in
                        guard let self, self.lifecycleEpoch == epoch, (!self.entries.isEmpty || !self.pendingLaunches.isEmpty) else { return }
                        self.handleWatchdogViolationLocked(reason: "LuLu 网络扩展 (PID \(extPid)) 已退出（事件监听触发）")
                    }
                    self.luluExtExitSource = s
                    s.resume()
                }
                if let appPid = env.luluAppPid {
                    let s = DispatchSource.makeProcessSource(identifier: appPid, eventMask: .exit, queue: queue)
                    s.setEventHandler { [weak self] in
                        guard let self, self.lifecycleEpoch == epoch, (!self.entries.isEmpty || !self.pendingLaunches.isEmpty) else { return }
                        self.handleWatchdogViolationLocked(reason: "LuLu 主程序 (PID \(appPid)) 已关闭（事件监听触发）")
                    }
                    self.luluAppExitSource = s
                    s.resume()
                }
            }

            // C) kqueue EVFILT_VNODE on Clash profiles.yaml / profile.yaml
            let profileFile = env.clientType == .mihomoParty
                ? "\(env.configDir)/profile.yaml"
                : "\(env.configDir)/profiles.yaml"
            self.watchedProfilePath = profileFile
            bindProfileFileWatcherLocked(path: profileFile, config: config, epoch: epoch)

            // E) 1s session liveness check for CLI sessions
            let liveTimer = DispatchSource.makeTimerSource(queue: queue)
            liveTimer.schedule(deadline: .now() + 1, repeating: 1)
            liveTimer.setEventHandler { [weak self] in
                guard let self, self.lifecycleEpoch == epoch, case .active(let ep) = self.phase, ep == epoch else { return }
                let deadCLIs = self.entries.values.filter { entry in
                    entry.session.target == .cliTerminal && kill(entry.session.pid, 0) != 0 && errno == ESRCH
                }
                for dead in deadCLIs {
                    self.handleSessionExitedNaturally(sessionId: dead.session.id, pid: dead.session.pid, label: "终端 Claude Code", epoch: epoch)
                }
            }
            self.livenessTimer = liveTimer
            liveTimer.resume()
        }

        // D) 250ms zero-subprocess local watchdog on watchdogIOQueue with epoch-bound stale anchor
        let intervalMs = max(25, fastWatchdogIntervalMs)
        let fastTimer = DispatchSource.makeTimerSource(queue: queue)
        fastTimer.schedule(deadline: .now() + .milliseconds(intervalMs), repeating: .milliseconds(intervalMs))
        fastTimer.setEventHandler { [weak self] in
            guard let self else { return }
            self.onFastWatchdogTickLocked(expectedEpoch: epoch)
        }
        self.fastWatchdogTimer = fastTimer
        fastTimer.resume()

        // F) 15-second remote exit IP probe THROUGH THE LIVE GATE PROXY on watchdogIOQueue
        let probeSec = max(1, networkProbeIntervalSeconds)
        let netTimer = DispatchSource.makeTimerSource(queue: queue)
        netTimer.schedule(deadline: .now() + .seconds(probeSec), repeating: .seconds(probeSec))
        netTimer.setEventHandler { [weak self] in
            guard let self else { return }
            guard self.lifecycleEpoch == epoch else { return }
            self.dispatchRemoteProbeLocked(completion: nil)
        }
        self.networkWatchdogTimer = netTimer
        netTimer.resume()
    }

    private func onFastWatchdogTickLocked(expectedEpoch: UInt64) {
        guard self.lifecycleEpoch == expectedEpoch,
              case .active(let curEpoch) = self.phase,
              curEpoch == expectedEpoch,
              (!self.entries.isEmpty || !self.pendingLaunches.isEmpty),
              let curConfig = self.activeConfig,
              let curEnv = self.pinnedEnv else {
            return
        }

        // CRITICAL P1-2 ORDERING: Check epoch-bound stale budget BEFORE checking `inFlightFastCheck`!
        let nowNs = DispatchTime.now().uptimeNanoseconds
        let staleThresholdNs = UInt64(max(100, self.staleThresholdMs)) * 1_000_000
        if nowNs >= self.activeEpochLastVerifiedAtNs && (nowNs - self.activeEpochLastVerifiedAtNs) > staleThresholdNs {
            self.handleWatchdogViolationLocked(reason: "本地快速守护连续失联超过 \(self.staleThresholdMs)ms，按 fail-closed 立即断流")
            return
        }

        if self.inFlightFastCheck {
            return
        }
        self.inFlightFastCheck = true
        let expectedNode = self.pinnedNode
        let budgetMs = self.fastCheckBudgetMs
        let deps = self.dependencies

        watchdogIOQueue.async { [weak self] in
            guard let self else { return }
            let deadline = MonotonicDeadline(timeoutMs: budgetMs)
            let violation = self.runZeroSubprocessFastCheck(
                config: curConfig,
                env: curEnv,
                expectedNode: expectedNode,
                deadline: deadline,
                dependencies: deps
            )
            self.queue.async { [weak self] in
                guard let self else { return }
                guard self.lifecycleEpoch == expectedEpoch,
                      case .active(let nowEpoch) = self.phase,
                      nowEpoch == expectedEpoch else {
                    // Stale result from previous epoch: discard cleanly without touching new epoch!
                    return
                }
                self.inFlightFastCheck = false
                if let violation {
                    self.handleWatchdogViolationLocked(reason: violation)
                } else {
                    self.activeEpochLastVerifiedAtNs = DispatchTime.now().uptimeNanoseconds
                }
            }
        }
    }

    private func dispatchRemoteProbeLocked(completion: (() -> Void)?) {
        guard case .active(let probeEpoch) = self.phase,
              self.lifecycleEpoch == probeEpoch,
              (!self.entries.isEmpty || !self.pendingLaunches.isEmpty),
              let curConfig = self.activeConfig,
              let gate = self.activeGate,
              let token = self.activeToken else {
            completion?()
            return
        }
        if self.inFlightNetworkProbe {
            completion?()
            return
        }
        self.inFlightNetworkProbe = true
        let expectedNode = self.pinnedNode
        let deps = self.dependencies
        let beforeLock = self.probeBeforeLockBarrier
        let betweenRetry = self.probeBetweenRetryBarrier
        let skipLocal = self.testBypassFastCheckInRemoteProbe
        let gatePort = Int(gate.listenPort)

        watchdogIOQueue.async { [weak self] in
            guard let self else { completion?(); return }
            let probe = CheckEngine.runWatchdogProbe(
                config: curConfig,
                expectedNode: expectedNode,
                probeProxyPort: gatePort,
                token: token,
                gate: gate,
                dependencies: deps,
                beforeLockBarrier: beforeLock,
                onBetweenRetryBarrier: betweenRetry,
                skipLocalFastCheck: skipLocal
            )
            self.queue.async { [weak self] in
                guard let self else { completion?(); return }
                defer { completion?() }
                guard self.lifecycleEpoch == probeEpoch,
                      case .active(let nowEpoch) = self.phase,
                      nowEpoch == probeEpoch else {
                    return
                }
                self.inFlightNetworkProbe = false
                if probe.ok {
                    let ip = probe.ip ?? curConfig.expectedIP
                    GuardLogger.shared.info("守护 15s 同链路复查正常 | 会话数=\(self.entries.count) 门禁=127.0.0.1:\(gatePort) 出口=\(ip)")
                    DispatchQueue.main.async {
                        self.onWatchdogCheckPassed?(Date(), ip)
                    }
                } else if !token.isRevoked {
                    self.handleWatchdogViolationLocked(reason: probe.reason ?? "运行期间网络环境异常")
                }
            }
        }
    }

    private func bindProfileFileWatcherLocked(path: String, config: GuardConfig, epoch: UInt64) {
        profileFileSource?.cancel()
        profileFileSource = nil

        let fd = open(path, O_EVTONLY)
        guard fd >= 0 else { return }

        let vnodeSource = DispatchSource.makeFileSystemObjectSource(
            fileDescriptor: fd,
            eventMask: [.write, .rename, .delete, .attrib],
            queue: queue
        )
        vnodeSource.setEventHandler { [weak self, weak vnodeSource] in
            guard let self, self.lifecycleEpoch == epoch, (!self.entries.isEmpty || !self.pendingLaunches.isEmpty) else { return }
            let flags = vnodeSource?.data ?? []
            let expectedNode = self.pinnedNode
            let deps = self.dependencies
            self.watchdogIOQueue.async { [weak self] in
                guard let self else { return }
                let check = CheckEngine.runFastLocalWatchdog(config: config, expectedNode: expectedNode, dependencies: deps)
                self.queue.async { [weak self] in
                    guard let self, self.lifecycleEpoch == epoch, case .active(let ep) = self.phase, ep == epoch else { return }
                    if !check.ok {
                        self.handleWatchdogViolationLocked(reason: "\(check.reason ?? "订阅配置发生变更")（文件事件触发）")
                        return
                    }
                    if flags.contains(.rename) || flags.contains(.delete) {
                        self.queue.asyncAfter(deadline: .now() + .milliseconds(150)) { [weak self] in
                            guard let self, self.lifecycleEpoch == epoch, let p = self.watchedProfilePath else { return }
                            self.bindProfileFileWatcherLocked(path: p, config: config, epoch: epoch)
                        }
                    }
                }
            }
        }
        vnodeSource.setCancelHandler {
            close(fd)
        }
        self.profileFileSource = vnodeSource
        vnodeSource.resume()
    }

    private func startSystemProxyWatcherLocked(epoch: UInt64) {
        var context = SCDynamicStoreContext(
            version: 0,
            info: Unmanaged.passUnretained(self).toOpaque(),
            retain: nil,
            release: nil,
            copyDescription: nil
        )
        let callback: SCDynamicStoreCallBack = { _, _, info in
            guard let info else { return }
            let me = Unmanaged<ProcessGuard>.fromOpaque(info).takeUnretainedValue()
            me.onSystemProxyChangedLocked()
        }
        guard let store = SCDynamicStoreCreate(nil, "local.claude-guard.proxy-watcher" as CFString, callback, &context) else {
            return
        }
        let keys = ["State:/Network/Global/Proxies" as CFString, "State:/Network/Global/IPv4" as CFString] as CFArray
        SCDynamicStoreSetNotificationKeys(store, keys, nil)
        SCDynamicStoreSetDispatchQueue(store, queue)
        self.proxyDynamicStore = store
    }

    private func onSystemProxyChangedLocked() {
        guard case .active(let curEpoch) = phase,
              (!entries.isEmpty || !pendingLaunches.isEmpty),
              let config = activeConfig,
              let env = pinnedEnv else {
            return
        }
        if let dict = dependencies.readSystemProxiesDict() {
            let httpEn = (dict[kSCPropNetProxiesHTTPEnable as String] as? Int) == 1
            let httpsEn = (dict[kSCPropNetProxiesHTTPSEnable as String] as? Int) == 1
            let httpHost = (dict[kSCPropNetProxiesHTTPProxy as String] as? String) ?? ""
            let httpsHost = (dict[kSCPropNetProxiesHTTPSProxy as String] as? String) ?? ""
            let httpPort = (dict[kSCPropNetProxiesHTTPPort as String] as? Int) ?? 0
            let httpsPort = (dict[kSCPropNetProxiesHTTPSPort as String] as? Int) ?? 0
            let sysOK = httpEn && httpsEn && httpHost == "127.0.0.1" && httpsHost == "127.0.0.1"
                && httpPort == env.proxyPort && httpsPort == env.proxyPort
            if !sysOK {
                let expectedNode = pinnedNode
                let deps = dependencies
                watchdogIOQueue.async { [weak self] in
                    guard let self else { return }
                    let check = CheckEngine.runFastLocalWatchdog(config: config, expectedNode: expectedNode, dependencies: deps)
                    self.queue.async { [weak self] in
                        guard let self, self.lifecycleEpoch == curEpoch, case .active(let ep) = self.phase, ep == curEpoch else { return }
                        if !check.ok {
                            self.handleWatchdogViolationLocked(reason: "\(check.reason ?? "系统代理已关闭")（系统事件触发）")
                        }
                    }
                }
            }
        }
    }

    /// 250ms zero-subprocess local fast check running on `watchdogIOQueue` with a single shared `MonotonicDeadline`.
    /// Builds a brand-new `freshEnv` on every tick so failed/timed-out controller reads NEVER inherit stale `mode` or `selectedNode`.
    func runZeroSubprocessFastCheck(
        config: GuardConfig,
        env: ClashEnvironment,
        expectedNode: String? = nil,
        deadline: MonotonicDeadline? = nil,
        dependencies providedDeps: CheckDependencies? = nil
    ) -> String? {
        let deps = providedDeps ?? self.dependencies
        let effDeadline = deadline ?? MonotonicDeadline(timeoutMs: fastCheckBudgetMs)

        if let corePid = env.corePid, !deps.isPidAlive(corePid) {
            return "Clash 核心进程 (PID \(corePid)) 已停止"
        }
        if config.requireLuLu {
            if let extPid = env.luluExtensionPid {
                if !deps.isPidAlive(extPid) {
                    return "LuLu 网络扩展已停止运行"
                }
            } else if !env.luluExtensionRunning {
                return "LuLu 网络扩展未运行"
            }
            if let appPid = env.luluAppPid {
                if !deps.isPidAlive(appPid) {
                    return "LuLu 主程序已关闭"
                }
            } else if !env.luluAppRunning {
                return "LuLu 主程序未运行"
            }
            let luluPrefs = deps.readLuLuAuditSnapshot(false)
            let prefEval = CheckEngine.evaluateLuLuPreferences(luluPrefs, config: config)
            if !prefEval.ok {
                return "LuLu 配置异常：\(prefEval.reason)"
            }
        }

        if !deps.isTCPPortOpen("127.0.0.1", env.proxyPort, effDeadline) {
            return "Clash 代理端口 127.0.0.1:\(env.proxyPort) 已关闭或超时"
        }

        guard env.controller != .none else {
            return "Clash 外部控制器未就绪，无法核验路由与节点"
        }

        // Construct brand-new freshEnv with ZERO stale mode/node/tun carry-over
        var freshEnv = ClashEnvironment()
        freshEnv.clientType = env.clientType
        freshEnv.configDir = env.configDir
        freshEnv.proxyPort = env.proxyPort
        freshEnv.controller = env.controller
        freshEnv.controllerVerifiedLocal = env.controllerVerifiedLocal
        freshEnv.unsafeEndpointReason = env.unsafeEndpointReason
        freshEnv.coreRunning = true
        freshEnv.corePid = env.corePid
        freshEnv.subscriptionProxyNames = env.subscriptionProxyNames

        // 1) Fetch /configs within shared MonotonicDeadline
        guard let cfgData = deps.fastQueryController(freshEnv.controller, "/configs", effDeadline),
              let cfgJson = try? JSONSerialization.jsonObject(with: cfgData) as? [String: Any] else {
            return "读取 Clash /configs 超时或失败（fail-closed，禁止沿用旧状态）"
        }

        if let mode = (cfgJson["mode"] as? String)?.lowercased(), !mode.isEmpty {
            freshEnv.mode = mode
        } else {
            return "Clash /configs 未返回有效 mode（mode == nil），禁止放行"
        }

        let tunOn = ((cfgJson["tun"] as? [String: Any])?["enable"] as? Bool) == true
        freshEnv.tunEnabled = tunOn
        if !tunOn {
            guard let dict = deps.readSystemProxiesDict() else {
                return "无法读取系统代理状态且 TUN 未开启，按 fail-closed 断开"
            }
            let httpEn = (dict[kSCPropNetProxiesHTTPEnable as String] as? Int) == 1
            let httpsEn = (dict[kSCPropNetProxiesHTTPSEnable as String] as? Int) == 1
            let httpHost = (dict[kSCPropNetProxiesHTTPProxy as String] as? String) ?? ""
            let httpsHost = (dict[kSCPropNetProxiesHTTPSProxy as String] as? String) ?? ""
            let httpPort = (dict[kSCPropNetProxiesHTTPPort as String] as? Int) ?? 0
            let httpsPort = (dict[kSCPropNetProxiesHTTPSPort as String] as? Int) ?? 0
            if !(httpEn && httpsEn && httpHost == "127.0.0.1" && httpsHost == "127.0.0.1"
                 && httpPort == freshEnv.proxyPort && httpsPort == freshEnv.proxyPort) {
                return "检测到系统代理与 TUN 均已关闭，已立即断流并终止受保护会话"
            }
        }

        // 2) Resolve /proxies (+ /rules in rule mode) sharing the EXACT SAME MonotonicDeadline
        ClashDetector.resolveEffectiveRoute(
            env: &freshEnv,
            queryController: deps.fastQueryController,
            deadline: effDeadline
        )

        // 3) Apply unified route & node criteria shared with #8 and runFastLocalWatchdog
        switch OutboundGateEvaluator.evaluateBusinessRoute(env: freshEnv, config: config) {
        case .blocked(let reason):
            return reason
        case .allowed(let leafNode):
            if let expectedNode, !expectedNode.isEmpty, leafNode != expectedNode {
                return "检测到 Clash 命中节点已从「\(expectedNode)」切换为「\(leafNode)」"
            }
        }

        return nil
    }

    private func stopAllWatchersLocked() {
        if let store = proxyDynamicStore {
            SCDynamicStoreSetDispatchQueue(store, nil)
            proxyDynamicStore = nil
        }
        coreExitSource?.cancel()
        coreExitSource = nil
        luluExtExitSource?.cancel()
        luluExtExitSource = nil
        luluAppExitSource?.cancel()
        luluAppExitSource = nil
        profileFileSource?.cancel()
        profileFileSource = nil
        watchedProfilePath = nil

        fastWatchdogTimer?.cancel()
        fastWatchdogTimer = nil
        networkWatchdogTimer?.cancel()
        networkWatchdogTimer = nil
        livenessTimer?.cancel()
        livenessTimer = nil
    }

    private func cleanupFiles(_ urls: [URL]) {
        for url in urls { try? FileManager.default.removeItem(at: url) }
    }

    private func findDesktopClaudePids() -> [Int32] {
        guard !sandboxMode else { return [] }
        let ps = ShellHelper.runMetadata(executable: "/bin/ps", arguments: ["-axww", "-o", "pid=,args="], timeoutSeconds: 3)
        var pids: [Int32] = []
        let myPid = getpid()
        for line in ps.stdout.split(separator: "\n") {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            let parts = trimmed.split(maxSplits: 1, whereSeparator: { $0.isWhitespace })
            guard parts.count == 2, let pid = Int32(parts[0]), pid != myPid else { continue }
            let cmd = String(parts[1])
            if cmd.hasPrefix("/Applications/Claude.app/") {
                pids.append(pid)
            }
        }
        return pids
    }

    private func terminateAllDesktopClaudeProcesses(freezeFirst: Bool = false) {
        guard !sandboxMode else { return }
        let pids = findDesktopClaudePids()
        guard !pids.isEmpty else { return }
        if freezeFirst {
            for pid in pids { _ = kill(pid, SIGSTOP) }
            for pid in pids { _ = kill(pid, SIGKILL) }
            return
        }
        for pid in pids { _ = kill(pid, SIGTERM) }
        let deadline = Date().addingTimeInterval(1.5)
        while Date() < deadline {
            if findDesktopClaudePids().isEmpty { return }
            usleep(100_000)
        }
        for pid in findDesktopClaudePids() { _ = kill(pid, SIGKILL) }
    }

    private func terminateProcessTree(rootPid: Int32, freezeFirst: Bool = false) {
        if freezeFirst && rootPid != getpid() {
            _ = kill(rootPid, SIGSTOP)
        }

        let ps = ShellHelper.runMetadata(executable: "/bin/ps", arguments: ["-axo", "pid=,ppid="], timeoutSeconds: 2)
        var childrenMap: [Int32: [Int32]] = [:]
        for line in ps.stdout.split(separator: "\n") {
            let parts = line.split(whereSeparator: { $0.isWhitespace })
            if parts.count == 2, let pid = Int32(parts[0]), let ppid = Int32(parts[1]) {
                childrenMap[ppid, default: []].append(pid)
            }
        }

        var targets: [Int32] = []
        var stack: [Int32] = [rootPid]
        var seen: Set<Int32> = [rootPid]
        while let current = stack.popLast() {
            targets.append(current)
            for child in childrenMap[current] ?? [] where !seen.contains(child) {
                seen.insert(child)
                stack.append(child)
            }
        }

        if freezeFirst {
            for pid in targets.reversed() where pid != getpid() {
                _ = kill(pid, SIGSTOP)
            }
            for pid in targets.reversed() where pid != getpid() {
                _ = kill(pid, SIGKILL)
            }
            return
        }

        for pid in targets.reversed() where pid != getpid() {
            _ = kill(pid, SIGTERM)
        }

        let deadline = Date().addingTimeInterval(1.5)
        while Date() < deadline {
            let anyAlive = targets.contains { $0 != getpid() && kill($0, 0) == 0 }
            if !anyAlive { return }
            usleep(100_000)
        }
        for pid in targets.reversed() where pid != getpid() {
            if kill(pid, 0) == 0 {
                _ = kill(pid, SIGKILL)
            }
        }
    }

    private func sendAlertNotification(reason: String) {
        guard !sandboxMode else { return }
        let masked = IPMasker.maskPublicIPs(reason)
        let content = UNMutableNotificationContent()
        content.title = "Claude 安全启动 · 异常中断"
        content.body = "\(masked)（已断开门禁并终止受保护会话）"
        content.sound = .default
        let req = UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil)
        UNUserNotificationCenter.current().add(req, withCompletionHandler: nil)

        let escaped = masked
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        _ = ShellHelper.run(
            executable: "/usr/bin/osascript",
            arguments: ["-e", "display notification \"\(escaped)（已终止受保护会话）\" with title \"Claude 安全启动 · 异常警报\" sound name \"Basso\""],
            timeoutSeconds: 3
        )
    }

    // MARK: - Always-On Background Protection (CLI Auto-Lock + ShipIt / Rogue Process Killer)

    struct ProcessTableEntry: Equatable {
        let pid: Int32
        let ppid: Int32
        let args: String
    }

    struct RogueProcessMatch: Equatable {
        let pid: Int32
        let kind: String
        let args: String
    }

    static func parseProcessTable(_ stdout: String) -> [ProcessTableEntry] {
        var result: [ProcessTableEntry] = []
        for rawLine in stdout.split(separator: "\n", omittingEmptySubsequences: true) {
            var s = Substring(rawLine).drop(while: { $0 == " " || $0 == "\t" })
            guard let sp1 = s.firstIndex(where: { $0 == " " || $0 == "\t" }),
                  let pid = Int32(s[..<sp1]) else {
                continue
            }
            s = s[sp1...].drop(while: { $0 == " " || $0 == "\t" })
            guard let sp2 = s.firstIndex(where: { $0 == " " || $0 == "\t" }),
                  let ppid = Int32(s[..<sp2]) else {
                continue
            }
            let args = String(s[sp2...].drop(while: { $0 == " " || $0 == "\t" }))
            if !args.isEmpty {
                result.append(ProcessTableEntry(pid: pid, ppid: ppid, args: args))
            }
        }
        return result
    }

    private static func matchesExactExecutablePrefix(_ args: String, exactPath: String) -> Bool {
        args == exactPath || args.hasPrefix(exactPath + " ") || args.hasPrefix(exactPath + "\t")
    }

    /// Pure deterministic classifier for unguarded Claude Desktop / ShipIt / Claude Code CLI processes.
    static func detectRogueClaudeProcesses(
        table: [ProcessTableEntry],
        managedDesktopPids: Set<Int32>,
        managedCLIPids: Set<Int32>,
        myPid: Int32,
        homeDir: String,
        blockShipIt: Bool = true
    ) -> [RogueProcessMatch] {
        var childrenMap: [Int32: [Int32]] = [:]
        for entry in table {
            childrenMap[entry.ppid, default: []].append(entry.pid)
        }

        func expandDescendants(_ roots: Set<Int32>) -> Set<Int32> {
            var visited = roots
            var stack = Array(roots)
            while let cur = stack.popLast() {
                for child in childrenMap[cur] ?? [] where !visited.contains(child) {
                    visited.insert(child)
                    stack.append(child)
                }
            }
            return visited
        }

        let authorizedDesktopTree = expandDescendants(managedDesktopPids)
        let authorizedCLITree = expandDescendants(managedCLIPids)
        let hasManagedDesktop = !managedDesktopPids.isEmpty

        let shipItPrefix = "/Applications/Claude.app/Contents/Frameworks/Squirrel.framework/Versions/A/Resources/ShipIt"
        let desktopPrefix = "/Applications/Claude.app/"
        let cliVersionsPrefix = "\(homeDir)/.local/share/claude/versions/"
        let desktopEmbeddedCLIDir = "\(homeDir)/Library/Application Support/Claude/claude-code/"
        let exactCLICandidates = [
            "\(homeDir)/.local/bin/claude",
            "/opt/homebrew/bin/claude",
            "/usr/local/bin/claude"
        ]
        let ideExtensionPrefixes = [
            "\(homeDir)/.antigravity/extensions/anthropic.claude-code-",
            "\(homeDir)/.vscode/extensions/anthropic.claude-code-",
            "\(homeDir)/.cursor/extensions/anthropic.claude-code-"
        ]

        var rogues: [RogueProcessMatch] = []
        for entry in table {
            if entry.pid == myPid { continue }
            let args = entry.args

            // 1) ShipIt auto-updater is ALWAYS blocked when protection is enforced
            if blockShipIt && matchesExactExecutablePrefix(args, exactPath: shipItPrefix) {
                rogues.append(RogueProcessMatch(pid: entry.pid, kind: "ShipIt 静默更新器", args: args))
                continue
            }

            // 2) Claude Desktop app & Electron Helpers: rogue whenever no managed desktop session exists
            if args.hasPrefix(desktopPrefix) {
                if !hasManagedDesktop && !authorizedDesktopTree.contains(entry.pid) {
                    rogues.append(RogueProcessMatch(pid: entry.pid, kind: "脱管 Claude 桌面端", args: args))
                }
                continue
            }

            // 3) Desktop embedded Claude Code binary: allowed only under a managed desktop or CLI session
            if args.hasPrefix(desktopEmbeddedCLIDir) {
                if !hasManagedDesktop && !authorizedDesktopTree.contains(entry.pid) && !authorizedCLITree.contains(entry.pid) {
                    rogues.append(RogueProcessMatch(pid: entry.pid, kind: "脱管桌面内嵌 CLI", args: args))
                }
                continue
            }

            // 4) Standalone terminal Claude Code binaries (~/.local/share/claude/versions/* or symlinked claude)
            let isStandaloneCLI = args.hasPrefix(cliVersionsPrefix)
                || exactCLICandidates.contains(where: { matchesExactExecutablePrefix(args, exactPath: $0) })
            if isStandaloneCLI {
                if !authorizedCLITree.contains(entry.pid) && !authorizedDesktopTree.contains(entry.pid) {
                    rogues.append(RogueProcessMatch(pid: entry.pid, kind: "脱管终端 Claude Code", args: args))
                }
                continue
            }

            // 5) IDE extension native claude binary
            let isIDEClaude = ideExtensionPrefixes.contains(where: { args.hasPrefix($0) })
                && args.contains("/resources/native-binary/claude")
            if isIDEClaude {
                if !authorizedCLITree.contains(entry.pid) && !authorizedDesktopTree.contains(entry.pid) {
                    rogues.append(RogueProcessMatch(pid: entry.pid, kind: "脱管 IDE Claude Code", args: args))
                }
                continue
            }
        }
        return rogues
    }

    func setUserExplicitlyUnlocked(_ unlocked: Bool) {
        queue.async { [weak self] in
            self?.userExplicitlyUnlocked = unlocked
        }
    }

    /// Starts continuous background protection (CLI versions directory kqueue watcher + 1s lock/rogue-process reconciliation).
    /// Runs even while `phase == .idle` in live GUI mode so ShipIt relaunches and newly installed CLI binaries are caught immediately.
    func startBackgroundProtection() {
        guard !sandboxMode else { return }
        queue.async { [weak self] in
            guard let self, !self.backgroundProtectionEnabled else { return }
            self.backgroundProtectionEnabled = true

            self.bindCLIVersionsDirWatcherLocked()

            let timer = DispatchSource.makeTimerSource(queue: self.queue)
            timer.schedule(deadline: .now() + .milliseconds(800), repeating: .seconds(1))
            timer.setEventHandler { [weak self] in
                self?.runBackgroundProtectionPassLocked(trigger: "定时巡检")
            }
            self.backgroundMonitorTimer = timer
            timer.resume()

            GuardLogger.shared.info("已启动常驻后台防脱管保护（监听 ~/.local/share/claude/versions 新版本自动补锁 + ShipIt/脱管进程查杀）")
        }
    }

    func stopBackgroundProtection() {
        queue.sync {
            self.backgroundProtectionEnabled = false
            self.backgroundMonitorTimer?.cancel()
            self.backgroundMonitorTimer = nil
            self.cliVersionsDirSource?.cancel()
            self.cliVersionsDirSource = nil
        }
    }

    private func bindCLIVersionsDirWatcherLocked() {
        cliVersionsDirSource?.cancel()
        cliVersionsDirSource = nil
        guard backgroundProtectionEnabled else { return }

        let versionsDir = "\(FileManager.default.homeDirectoryForCurrentUser.path)/.local/share/claude/versions"
        let fd = open(versionsDir, O_EVTONLY)
        guard fd >= 0 else { return }

        let source = DispatchSource.makeFileSystemObjectSource(
            fileDescriptor: fd,
            eventMask: [.write, .rename, .delete, .extend, .attrib],
            queue: queue
        )
        source.setEventHandler { [weak self, weak source] in
            guard let self, self.backgroundProtectionEnabled else { return }
            let flags = source?.data ?? []
            self.runBackgroundProtectionPassLocked(trigger: "versions 目录变更事件")
            if flags.contains(.rename) || flags.contains(.delete) {
                self.queue.asyncAfter(deadline: .now() + .milliseconds(250)) { [weak self] in
                    self?.bindCLIVersionsDirWatcherLocked()
                }
            }
        }
        source.setCancelHandler {
            close(fd)
        }
        self.cliVersionsDirSource = source
        source.resume()
    }

    private func schedulePostDesktopExitShipItSweepLocked() {
        guard backgroundProtectionEnabled else { return }
        for delayMs in [400, 1200, 2500, 4500] {
            queue.asyncAfter(deadline: .now() + .milliseconds(delayMs)) { [weak self] in
                self?.runBackgroundProtectionPassLocked(trigger: "桌面端退出后 ShipIt 复检(+\(delayMs)ms)")
            }
        }
    }

    private func runBackgroundProtectionPassLocked(trigger: String) {
        guard !sandboxMode, backgroundProtectionEnabled, !userExplicitlyUnlocked else { return }
        // Never race with an in-flight managed launch
        guard pendingLaunches.isEmpty else { return }

        // If ~/.local/share/claude/versions appeared after launch, bind kqueue watcher now
        if cliVersionsDirSource == nil {
            let versionsDir = "\(FileManager.default.homeDirectoryForCurrentUser.path)/.local/share/claude/versions"
            if FileManager.default.fileExists(atPath: versionsDir) {
                bindCLIVersionsDirWatcherLocked()
            }
        }

        let managedDesktopPids = Set(entries.values.filter { $0.session.target == .desktopApp }.map(\.session.pid))
        let managedCLIPids = Set(entries.values.filter { $0.session.target == .cliTerminal }.map(\.session.pid))

        // Dispatch blocking ps/fchmod I/O off `self.queue`
        watchdogIOQueue.async { [weak self] in
            guard let self else { return }

            // 1) Auto-lock any newly installed CLI binary or ShipIt-overwritten Claude.app
            let lockReport = ClaudeAppLock.ensureAllLockedQuietly()
            if lockReport.didRelockAnything {
                var items: [String] = []
                if lockReport.relockedDesktop { items.append("Claude.app") }
                if lockReport.relockedShipIt { items.append("ShipIt") }
                if !lockReport.relockedCLIs.isEmpty {
                    let names = lockReport.relockedCLIs.map { URL(fileURLWithPath: $0).lastPathComponent }
                    items.append("CLI(\(names.joined(separator: ", ")))")
                }
                GuardLogger.shared.warn("[\(trigger)] 检测到未锁定的 Claude 可执行文件（新安装或静默更新覆写），已自动补锁：\(items.joined(separator: " + "))")
                let nowLocked = ClaudeAppLock.isLocked()
                DispatchQueue.main.async {
                    self.onLockStateChanged?(nowLocked, lockReport.permissionDenied)
                }
            } else if lockReport.permissionDenied {
                let nowLocked = ClaudeAppLock.isLocked()
                DispatchQueue.main.async {
                    self.onLockStateChanged?(nowLocked, true)
                }
            }

            // 2) Scan for rogue unguarded Claude processes (ShipIt stealth-relaunch or direct terminal `claude`)
            let ps = ShellHelper.runMetadata(executable: "/bin/ps", arguments: ["-axo", "pid=,ppid=,args="], timeoutSeconds: 2)
            guard ps.exitCode == 0 else { return }
            let table = ProcessGuard.parseProcessTable(ps.stdout)
            let homeDir = FileManager.default.homeDirectoryForCurrentUser.path
            let rogues = ProcessGuard.detectRogueClaudeProcesses(
                table: table,
                managedDesktopPids: managedDesktopPids,
                managedCLIPids: managedCLIPids,
                myPid: getpid(),
                homeDir: homeDir,
                blockShipIt: true
            )
            guard !rogues.isEmpty else { return }

            // Re-verify on state queue that no new launch started in the meantime
            let stillRogue: Bool = self.queue.sync {
                guard self.backgroundProtectionEnabled, !self.userExplicitlyUnlocked, self.pendingLaunches.isEmpty else {
                    return false
                }
                let latestDesktop = Set(self.entries.values.filter { $0.session.target == .desktopApp }.map(\.session.pid))
                let latestCLI = Set(self.entries.values.filter { $0.session.target == .cliTerminal }.map(\.session.pid))
                return latestDesktop == managedDesktopPids && latestCLI == managedCLIPids
            }
            guard stillRogue else { return }

            for r in rogues { _ = kill(r.pid, SIGSTOP) }
            for r in rogues { _ = kill(r.pid, SIGKILL) }
            _ = ClaudeAppLock.ensureAllLockedQuietly()

            let kinds = Array(Set(rogues.map(\.kind))).sorted().joined(separator: "、")
            let pidList = rogues.map { String($0.pid) }.joined(separator: ", ")
            let msg = "检测到未受 17897 门禁保护的\(kinds)（PID \(pidList)），已立即查杀并补锁！请仅通过「Claude 安全启动」打开"
            GuardLogger.shared.error("[\(trigger)] \(msg)")
            self.sendAlertNotification(reason: msg)
            let nowLocked = ClaudeAppLock.isLocked()
            DispatchQueue.main.async {
                self.onLockStateChanged?(nowLocked, false)
                self.onRogueProcessIntercepted?(msg)
            }
        }
    }
}
