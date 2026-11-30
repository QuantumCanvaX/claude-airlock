import Darwin
import Foundation

final class GuardLogger {
    static let shared = GuardLogger()

    var logURL: URL { GuardPaths.current.logURL }

    private let queue = DispatchQueue(label: "local.claude-guard.logger")
    private let formatter: ISO8601DateFormatter

    private static let sanitizePatterns: [(NSRegularExpression, String)] = {
        let specs: [(String, String)] = [
            // 0. Redact embedded URL userinfo credentials (https://user:pass@host)
            (#"(https?://)[^\s"'<>/@]+@"#, "$1***REDACTED***@"),
            // 1. Redact query strings on any URL (tokens/subscriptions)
            (#"(https?://[^\s"'<>?]+)\?[^\s"'<>]+"#, "$1?***REDACTED***"),
            // 1b. Redact subscription token path segments (e.g. /sub-xxxx, /subscribe/xxxx)
            (#"(https?://[^/\s"'<>]+/(?:sub(?:scribe)?[-_/]))[A-Za-z0-9._-]{6,}"#, "$1***REDACTED***"),
            // 2. Redact Authorization: Bearer/Basic and standalone Bearer/Basic credentials
            (#"(?i)(?:(authorization\s*[:=]\s*)(?:bearer|basic)\s+|(\b(?:bearer|basic)\s+))[^\s,;\"'\}]{3,}"#, "$1$2***REDACTED***"),
            // 3. Redact sensitive key=value or key: value pairs
            (#"(?i)(token|secret|password|passwd|uuid|authorization|api[_-]?key|x-api-key|cookie|session[_-]?id)\s*[:=]\s*[^\s,;\"'\}]{3,}"#, "$1=***REDACTED***")
        ]
        return specs.compactMap { pattern, template in
            guard let regex = try? NSRegularExpression(pattern: pattern, options: []) else { return nil }
            return (regex, template)
        }
    }()

    private init() {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        f.timeZone = TimeZone.current
        self.formatter = f
    }

    /// Redacts sensitive URL userinfo/query strings, subscription token paths, Authorization Bearer/Basic headers,
    /// standalone Bearer/Basic tokens, passwords, API keys, cookies, secrets, public IPv4/IPv6 addresses,
    /// and the current user's home directory path.
    static func sanitize(_ text: String) -> String {
        var out = text
        for (regex, replacement) in sanitizePatterns {
            let range = NSRange(out.startIndex..<out.endIndex, in: out)
            out = regex.stringByReplacingMatches(in: out, options: [], range: range, withTemplate: replacement)
        }
        out = IPMasker.maskPublicIPs(out)
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        if !home.isEmpty && home != "/" && out.contains(home) {
            out = out.replacingOccurrences(of: home, with: "~")
        }
        return out
    }

    func log(_ level: String, _ message: String) {
        let safeMsg = Self.sanitize(message)
        let line = "[\(formatter.string(from: Date()))] [\(level)] \(safeMsg)\n"
        let targetURL = GuardPaths.current.logURL
        queue.async {
            guard !GuardPaths.isWriteProtected(url: targetURL) else { return }
            let dir = targetURL.deletingLastPathComponent()
            guard !GuardPaths.isWriteProtected(url: dir) else { return }
            try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)

            let fd = open(targetURL.path, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW, 0o600)
            guard fd >= 0 else { return }
            defer { _ = close(fd) }

            _ = fchmod(fd, 0o600)
            guard let data = line.data(using: .utf8) else { return }
            data.withUnsafeBytes { rawBuf in
                guard let base = rawBuf.baseAddress else { return }
                var written = 0
                while written < rawBuf.count {
                    let n = write(fd, base.advanced(by: written), rawBuf.count - written)
                    if n < 0 {
                        if errno == EINTR { continue }
                        break
                    }
                    written += n
                }
            }
        }
    }

    func flush() {
        queue.sync {}
    }

    func info(_ message: String) { log("INFO", message) }
    func warn(_ message: String) { log("WARN", message) }
    func error(_ message: String) { log("ERROR", message) }
}
