import Foundation
import Network

struct GateCutoffHandle {
    let port: UInt16
    let ownerEpoch: UInt64
    let gateInstanceId: UUID
    private let waitBlock: (_ timeoutMs: Int) -> Bool

    init(
        port: UInt16,
        ownerEpoch: UInt64,
        gateInstanceId: UUID,
        waitBlock: @escaping (_ timeoutMs: Int) -> Bool
    ) {
        self.port = port
        self.ownerEpoch = ownerEpoch
        self.gateInstanceId = gateInstanceId
        self.waitBlock = waitBlock
    }

    func waitForListenerCancelled(timeoutMs: Int = 2000) -> Bool {
        waitBlock(timeoutMs)
    }
}

/// Dedicated lifecycle-independent state box shared between `NWListener`'s `.cancelled` callback
/// and `GateCutoffHandle` so ownership-verified `PortReleaseLease` release and timeout waiting
/// remain 100% deterministic even if `LocalGateProxy` is released by ARC under `-O`.
private final class ListenerReleaseBox {
    private let lock = NSLock()
    let ownerEpoch: UInt64
    let gateInstanceId: UUID
    private var port: UInt16
    private var listenerWasStarted: Bool = false
    private var listenerCancelledConfirmed: Bool = false
    private let cancelSem = DispatchSemaphore(value: 0)

    init(port: UInt16, ownerEpoch: UInt64, gateInstanceId: UUID) {
        self.port = port
        self.ownerEpoch = ownerEpoch
        self.gateInstanceId = gateInstanceId
    }

    func updatePort(_ newPort: UInt16) {
        lock.lock()
        port = newPort
        lock.unlock()
    }

    func markListenerStarted() {
        lock.lock()
        listenerWasStarted = true
        lock.unlock()
    }

    func currentPortAndAlreadyCancelled() -> (port: UInt16, alreadyCancelled: Bool) {
        lock.lock()
        defer { lock.unlock() }
        return (port, listenerCancelledConfirmed || !listenerWasStarted)
    }

    func confirmCancelledAndReleaseLease() {
        lock.lock()
        if listenerCancelledConfirmed {
            lock.unlock()
            return
        }
        listenerCancelledConfirmed = true
        let currentPort = port
        lock.unlock()

        if currentPort > 0 {
            _ = GuardRuntime.shared.completeListenerRelease(
                port: currentPort,
                ownerEpoch: ownerEpoch,
                gateInstanceId: gateInstanceId
            )
        }
        cancelSem.signal()
    }

    func waitForCancelled(timeoutMs: Int) -> Bool {
        lock.lock()
        if listenerCancelledConfirmed || !listenerWasStarted {
            lock.unlock()
            return true
        }
        lock.unlock()

        let res = cancelSem.wait(timeout: .now() + .milliseconds(max(1, timeoutMs)))
        if res == .success {
            cancelSem.signal()
            return true
        }
        lock.lock()
        let confirmed = listenerCancelledConfirmed
        lock.unlock()
        return confirmed
    }
}

/// Per-epoch deterministic local TCP gate proxy on loopback (default 127.0.0.1:17897 in live mode).
/// Claude ONLY connects to this gate; never directly to Clash.
/// On any anomaly, `initiateImmediateCutoff()` immediately stops accepting new connections,
/// force-cancels all active proxied pairs, cancels the listener, and registers a `PortReleaseLease`
/// so port rebinding waits for both listener `.cancelled` and probe drain confirmation.
final class LocalGateProxy {
    static let defaultPort: UInt16 = 17897

    let ownerEpoch: UInt64
    let gateInstanceId: UUID
    private(set) var listenPort: UInt16
    private var upstreamPort: UInt16 = 7897
    private var listener: NWListener?
    private let queue: DispatchQueue
    private let stateLock = NSLock()
    private let releaseBox: ListenerReleaseBox

    private var armedButNotCommitted: Bool = false
    private var committedAndActive: Bool = false
    private var isCancelled: Bool = false
    private var cutoffInitiated: Bool = false
    private var activePairs: [UUID: (client: NWConnection, upstream: NWConnection)] = [:]
    private var _handleIncomingDeniedCount: Int = 0

    // Test & lifecycle instrumentation hooks (nil in normal operation)
    var onBeforeBindBarrier: (() -> Void)?
    var onBeforeReadyCommitBarrier: (() -> Void)?
    var onSlamShutHook: (() -> Void)?
    var upstreamConnectorFactory: ((NWEndpoint.Port) -> NWConnection)?
    var testHoldListenerCancelSemaphore: DispatchSemaphore?
    var testSuppressListenerCancelRelease: Bool = false

    var proxyURL: String { "http://127.0.0.1:\(listenPort)" }

    var isOpen: Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return committedAndActive && !isCancelled
    }

    var handleIncomingDeniedCount: Int {
        stateLock.lock()
        defer { stateLock.unlock() }
        return _handleIncomingDeniedCount
    }

    init(
        listenPort: UInt16 = LocalGateProxy.defaultPort,
        ownerEpoch: UInt64 = 1,
        gateInstanceId: UUID = UUID()
    ) {
        self.listenPort = listenPort
        self.ownerEpoch = ownerEpoch
        self.gateInstanceId = gateInstanceId
        self.releaseBox = ListenerReleaseBox(port: listenPort, ownerEpoch: ownerEpoch, gateInstanceId: gateInstanceId)
        self.queue = DispatchQueue(label: "local.claude-guard.gate-proxy.\(ownerEpoch).\(gateInstanceId.uuidString.prefix(8))")
    }

    func isCommittedAndActive(expectedEpoch: UInt64, expectedInstanceId: UUID) -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return ownerEpoch == expectedEpoch
            && gateInstanceId == expectedInstanceId
            && committedAndActive
            && !isCancelled
    }

    /// Commits an armed listener into active accepting state and publishes it in GuardRuntime.
    func commitAcceptance(expectedEpoch: UInt64) -> Bool {
        stateLock.lock()
        guard ownerEpoch == expectedEpoch,
              armedButNotCommitted,
              !committedAndActive,
              !isCancelled,
              listenPort > 0 else {
            stateLock.unlock()
            return false
        }
        let port = listenPort
        let published = GuardRuntime.shared.publishGateListener(
            port: port,
            ownerEpoch: ownerEpoch,
            gateInstanceId: gateInstanceId
        )
        guard published else {
            stateLock.unlock()
            return false
        }
        armedButNotCommitted = false
        committedAndActive = true
        stateLock.unlock()
        GuardLogger.shared.info("本地门禁中继已提交开启（epoch=\(ownerEpoch)）：127.0.0.1:\(port) -> 127.0.0.1:\(upstreamPort)")
        return true
    }

    func openGate(upstreamPort: Int, autoCommit: Bool = true) -> Result<Void, Error> {
        guard listenPort > 0,
              let upPort = UInt16(exactly: upstreamPort),
              let nwListenPort = NWEndpoint.Port(rawValue: listenPort) else {
            return .failure(NSError(domain: "LocalGateProxy", code: 1, userInfo: [NSLocalizedDescriptionKey: "无效的代理端口"]))
        }

        // Layer 1 upstream authorization check
        if case .failure(let authErr) = GuardRuntime.shared.validateConnect(
            host: "127.0.0.1",
            port: upstreamPort,
            proto: .tcp,
            kind: .gateUpstream
        ) {
            return .failure(authErr)
        }

        // Acquire one-time bind reservation (enforces != 17897 in test mode and no pending PortReleaseLease)
        if case .failure(let bindErr) = GuardRuntime.shared.acquireOneTimeGateBind(
            port: listenPort,
            ownerEpoch: ownerEpoch,
            gateInstanceId: gateInstanceId
        ) {
            return .failure(bindErr)
        }

        onBeforeBindBarrier?()

        stateLock.lock()
        if isCancelled {
            stateLock.unlock()
            GuardRuntime.shared.releaseUnusedPendingBind(
                port: listenPort,
                ownerEpoch: ownerEpoch,
                gateInstanceId: gateInstanceId
            )
            return .failure(NSError(domain: "LocalGateProxy", code: 4, userInfo: [NSLocalizedDescriptionKey: "门禁在绑定前已被取消"]))
        }
        self.upstreamPort = upPort
        stateLock.unlock()

        return startListener(
            nwListenPort: nwListenPort,
            isEphemeral: false,
            autoCommit: autoCommit
        )
    }

    func openEphemeralGate(upstreamPort: Int, autoCommit: Bool = true) -> Result<UInt16, Error> {
        guard let upPort = UInt16(exactly: upstreamPort) else {
            return .failure(NSError(domain: "LocalGateProxy", code: 1, userInfo: [NSLocalizedDescriptionKey: "无效的上游代理端口"]))
        }

        if case .failure(let authErr) = GuardRuntime.shared.validateConnect(
            host: "127.0.0.1",
            port: upstreamPort,
            proto: .tcp,
            kind: .gateUpstream
        ) {
            return .failure(authErr)
        }

        onBeforeBindBarrier?()

        stateLock.lock()
        if isCancelled {
            stateLock.unlock()
            return .failure(NSError(domain: "LocalGateProxy", code: 4, userInfo: [NSLocalizedDescriptionKey: "临时门禁在绑定前已被取消"]))
        }
        self.upstreamPort = upPort
        self.listenPort = 0
        stateLock.unlock()

        let startRes = startListener(nwListenPort: .any, isEphemeral: true, autoCommit: autoCommit)
        switch startRes {
        case .success:
            return .success(self.listenPort)
        case .failure(let err):
            return .failure(err)
        }
    }

    private func startListener(nwListenPort: NWEndpoint.Port, isEphemeral: Bool, autoCommit: Bool) -> Result<Void, Error> {
        // Intentionally do NOT set allowLocalEndpointReuse = true (strict exclusive bind)
        let params = NWParameters.tcp
        params.requiredLocalEndpoint = NWEndpoint.hostPort(host: .ipv4(.loopback), port: nwListenPort)

        let newListener: NWListener
        do {
            newListener = try NWListener(using: params)
        } catch {
            if !isEphemeral && listenPort > 0 {
                GuardRuntime.shared.releaseUnusedPendingBind(
                    port: listenPort,
                    ownerEpoch: ownerEpoch,
                    gateInstanceId: gateInstanceId
                )
            }
            return .failure(error)
        }

        let readySem = DispatchSemaphore(value: 0)
        let signalLock = NSLock()
        var startError: Error?
        var signaled = false

        func signalReadyOnce(error: Error? = nil) {
            signalLock.lock()
            if !signaled {
                signaled = true
                startError = error
                signalLock.unlock()
                readySem.signal()
            } else {
                signalLock.unlock()
            }
        }

        let box = self.releaseBox
        let suppressCancel = self.testSuppressListenerCancelRelease
        let holdCancelSem = self.testHoldListenerCancelSemaphore

        newListener.stateUpdateHandler = { [weak self] state in
            switch state {
            case .ready:
                guard let self else {
                    newListener.cancel()
                    signalReadyOnce(error: NSError(domain: "LocalGateProxy", code: 5, userInfo: [NSLocalizedDescriptionKey: "门禁实例已释放"]))
                    return
                }
                // Optional test barrier right before committing/signalling readiness
                self.onBeforeReadyCommitBarrier?()

                self.stateLock.lock()
                if self.isCancelled {
                    self.armedButNotCommitted = false
                    self.committedAndActive = false
                    self.stateLock.unlock()
                    newListener.cancel()
                    signalReadyOnce(error: NSError(
                        domain: "LocalGateProxy",
                        code: 5,
                        userInfo: [NSLocalizedDescriptionKey: "门禁在 .ready 提交前已被取消"]
                    ))
                    return
                }

                if isEphemeral {
                    let assigned = newListener.port?.rawValue ?? 0
                    guard assigned > 0 else {
                        self.stateLock.unlock()
                        newListener.cancel()
                        signalReadyOnce(error: NSError(domain: "LocalGateProxy", code: 6, userInfo: [NSLocalizedDescriptionKey: "无法获取内核分配的临时门禁端口"]))
                        return
                    }
                    if case .failure(let bindErr) = GuardRuntime.shared.acquireOneTimeGateBind(
                        port: assigned,
                        ownerEpoch: self.ownerEpoch,
                        gateInstanceId: self.gateInstanceId
                    ) {
                        self.stateLock.unlock()
                        newListener.cancel()
                        signalReadyOnce(error: bindErr)
                        return
                    }
                    self.listenPort = assigned
                    box.updatePort(assigned)
                }

                self.armedButNotCommitted = true
                self.stateLock.unlock()
                signalReadyOnce(error: nil)

            case .failed(let err):
                if let self {
                    self.stateLock.lock()
                    self.armedButNotCommitted = false
                    self.committedAndActive = false
                    self.stateLock.unlock()
                }
                signalReadyOnce(error: err)

            case .cancelled:
                // Independent of LocalGateProxy lifetime: ALWAYS completes ownership-verified release via `box`
                if let self {
                    self.stateLock.lock()
                    self.armedButNotCommitted = false
                    self.committedAndActive = false
                    self.stateLock.unlock()
                }

                if suppressCancel {
                    // Test mode: simulate stuck listener that never reaches release
                } else if let holdCancelSem {
                    DispatchQueue.global(qos: .utility).async {
                        holdCancelSem.wait()
                        box.confirmCancelledAndReleaseLease()
                    }
                } else {
                    box.confirmCancelledAndReleaseLease()
                }

                signalReadyOnce(error: NSError(
                    domain: "LocalGateProxy",
                    code: 7,
                    userInfo: [NSLocalizedDescriptionKey: "本地门禁监听器已取消"]
                ))

            default:
                break
            }
        }

        newListener.newConnectionHandler = { [weak self] client in
            self?.handleIncoming(client)
        }

        stateLock.lock()
        if isCancelled {
            stateLock.unlock()
            if !isEphemeral && listenPort > 0 {
                GuardRuntime.shared.releaseUnusedPendingBind(
                    port: listenPort,
                    ownerEpoch: ownerEpoch,
                    gateInstanceId: gateInstanceId
                )
            }
            return .failure(NSError(domain: "LocalGateProxy", code: 4, userInfo: [NSLocalizedDescriptionKey: "门禁在启动前已被取消"]))
        }
        self.listener = newListener
        box.markListenerStarted()
        stateLock.unlock()

        newListener.start(queue: queue)

        let waitRes = readySem.wait(timeout: .now() + 2.5)
        if waitRes == .timedOut {
            let handle = initiateImmediateCutoff(waitForProbes: false)
            _ = handle.waitForListenerCancelled(timeoutMs: 1000)
            return .failure(NSError(domain: "LocalGateProxy", code: 2, userInfo: [NSLocalizedDescriptionKey: "本地门禁端口 127.0.0.1:\(listenPort) 启动超时"]))
        }
        if let startError {
            let handle = initiateImmediateCutoff(waitForProbes: false)
            _ = handle.waitForListenerCancelled(timeoutMs: 1000)
            return .failure(NSError(domain: "LocalGateProxy", code: 3, userInfo: [NSLocalizedDescriptionKey: "无法监听本地门禁端口 127.0.0.1:\(listenPort)：\(startError.localizedDescription)"]))
        }

        if autoCommit {
            guard commitAcceptance(expectedEpoch: ownerEpoch) else {
                let handle = initiateImmediateCutoff(waitForProbes: false)
                _ = handle.waitForListenerCancelled(timeoutMs: 1000)
                return .failure(NSError(domain: "LocalGateProxy", code: 8, userInfo: [NSLocalizedDescriptionKey: "门禁提交阶段代次已失效"]))
            }
        }

        return .success(())
    }

    /// Non-blocking Phase 1 immediate cutoff:
    /// Marks cancelled, registers PortReleaseLease, force-cancels all active pairs, cancels listener
    /// (preserving the `.cancelled` handler for ownership-verified release), and returns a handle
    /// for off-queue Phase 2 `.cancelled` confirmation.
    @discardableResult
    func initiateImmediateCutoff(waitForProbes: Bool = false) -> GateCutoffHandle {
        stateLock.lock()
        let firstCutoff = !cutoffInitiated
        cutoffInitiated = true
        let wasOpen = committedAndActive || armedButNotCommitted
        isCancelled = true
        committedAndActive = false
        armedButNotCommitted = false
        let pairs = activePairs
        activePairs.removeAll()
        let oldListener = listener
        listener = nil
        let box = self.releaseBox
        stateLock.unlock()

        let (port, alreadyCancelled) = box.currentPortAndAlreadyCancelled()

        if firstCutoff && port > 0 {
            GuardRuntime.shared.registerPortReleaseLease(
                port: port,
                ownerEpoch: ownerEpoch,
                gateInstanceId: gateInstanceId,
                listenerReleased: alreadyCancelled,
                probesDrained: !waitForProbes
            )
        }

        // 1) Force-cancel all active client/upstream streams immediately
        for (_, pair) in pairs {
            pair.client.forceCancel()
            pair.upstream.forceCancel()
        }

        // 2) Cancel listener while KEEPING its exclusive `.cancelled` stateUpdateHandler alive
        oldListener?.newConnectionHandler = nil
        oldListener?.cancel()

        if firstCutoff {
            onSlamShutHook?()
        }

        if wasOpen || !pairs.isEmpty {
            GuardLogger.shared.info("本地门禁中继已立即切断（epoch=\(ownerEpoch)，已强制断开 \(pairs.count) 条活跃连接）")
        }

        return GateCutoffHandle(
            port: port,
            ownerEpoch: ownerEpoch,
            gateInstanceId: gateInstanceId
        ) { timeoutMs in
            box.waitForCancelled(timeoutMs: timeoutMs)
        }
    }

    private func gateIsCommittedAndOpen() -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return committedAndActive && !isCancelled
    }

    private func handleIncoming(_ client: NWConnection) {
        guard gateIsCommittedAndOpen(),
              let upPort = NWEndpoint.Port(rawValue: upstreamPort) else {
            client.forceCancel()
            return
        }

        // Layer 2 upstream authorization check right before opening upstream connection
        if case .failure = GuardRuntime.shared.validateConnect(
            host: "127.0.0.1",
            port: Int(upstreamPort),
            proto: .tcp,
            kind: .gateUpstream
        ) {
            stateLock.lock()
            _handleIncomingDeniedCount += 1
            stateLock.unlock()
            client.forceCancel()
            return
        }

        let upstream = upstreamConnectorFactory?(upPort)
            ?? NWConnection(host: .ipv4(.loopback), port: upPort, using: .tcp)
        let pairId = UUID()

        stateLock.lock()
        guard committedAndActive && !isCancelled else {
            stateLock.unlock()
            client.forceCancel()
            upstream.forceCancel()
            return
        }
        activePairs[pairId] = (client, upstream)
        stateLock.unlock()

        let teardown: () -> Void = { [weak self] in
            self?.closePair(pairId)
        }

        client.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            switch state {
            case .ready:
                self.pump(from: client, to: upstream, onDone: teardown)
            case .failed, .cancelled:
                teardown()
            default:
                break
            }
        }

        upstream.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            switch state {
            case .ready:
                self.pump(from: upstream, to: client, onDone: teardown)
            case .failed, .cancelled:
                teardown()
            default:
                break
            }
        }

        client.start(queue: queue)
        upstream.start(queue: queue)
    }

    private func pump(from source: NWConnection, to dest: NWConnection, onDone: @escaping () -> Void) {
        guard gateIsCommittedAndOpen() else {
            onDone()
            return
        }
        source.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, isComplete, error in
            guard let self else { return }
            guard self.gateIsCommittedAndOpen() else {
                onDone()
                return
            }
            if let data, !data.isEmpty {
                dest.send(content: data, completion: .contentProcessed { sendErr in
                    if sendErr != nil || isComplete || error != nil {
                        onDone()
                    } else {
                        self.pump(from: source, to: dest, onDone: onDone)
                    }
                })
            } else {
                onDone()
            }
        }
    }

    private func closePair(_ id: UUID) {
        stateLock.lock()
        let pair = activePairs.removeValue(forKey: id)
        stateLock.unlock()
        pair?.client.cancel()
        pair?.upstream.cancel()
    }
}
