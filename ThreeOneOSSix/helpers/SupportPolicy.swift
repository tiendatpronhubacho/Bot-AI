import Foundation

enum ExploitSupportPolicy {
    // MARK: - Version Ranges
    static let verifiedIOS15Range = "15.0–15.8.x"
    static let verifiedIOS16Range = "16.0–16.7.x"
    static let verifiedIOS17Range = "17.0–17.7.x"
    static let verifiedIOS18Range = "18.0–18.7.1"
    static let ios18KernelPatchedAt = "18.7.2"

    static let verifiedIOS26BadQueryRange = "26.0–26.6.1"
    static let verifiedIOS26WorseQueryRange = "26.7–26.7.2"
    static let verifiedIOS27Range = "27.0–27.3 RC"

    // MARK: - hotd0g driver window
    //
    // hotd0g (sandbox escape, 15.0–27.3 RC) is vendored as the write driver for
    // the two containermanager-less ranges so that both backends keep working
    // on builds where the old queries were narrowed:
    //   bad_query   : 26.0–26.6.1
    //   worse_query : 26.7–27.3 (RC builds included, no build gate)
    static let hotd0gBadQueryRange = "26.0–26.6.1"
    static let hotd0gWorseQueryRange = "26.7–27.3 RC"

    /// YES when the hotd0g driver covers this OS version. Mirrors
    /// hd_bridge_in_range() so the Swift policy and the C bridge agree.
    static func supportsHotd0g(major: Int, minor: Int, patch: Int) -> Bool {
        guard minor >= 0, patch >= 0 else { return false }
        if major == 26 { return minor <= 7 }
        if major == 27 { return minor <= 3 }
        return false
    }

    // MARK: - Kernel Exploit (iOS 15 - 18.7.1)
    //
    // iOS 15: DarkSword physical-OOB chain + kernel base qua socket->so_proto->pr_input.
    //         (iOS 15 không có kalloc_type nên không dùng được đường ipi_zone->kt_zv.)
    // iOS 16: chia 2 nhánh 16.0–16.3 / 16.4+ vì proc.p_flag / p_textvp / p_fd đổi.
    static func supportsKernelExploit(
        major: Int,
        minor: Int,
        patch: Int,
        isA10: Bool = false
    ) -> Bool {
        guard minor >= 0, patch >= 0 else { return false }

        // iOS 15.x
        if major == 15 { return minor <= 8 }

        // iOS 16.x
        if major == 16 { return minor <= 7 }

        // A10 (iPhone 7/7 Plus) hangs on iOS 17 kernel chain.
        if isA10 && major == 17 { return false }

        if major == 17 { return minor <= 7 }

        if major == 18 {
            return minor < 7 || (minor == 7 && patch <= 1)
        }
        return false
    }

    // MARK: - bad_query (iOS 26.0 - 26.6.x)
    //
    // bad_query = containermanager copy_sandbox_token + sandbox_extension_consume.
    // Nó chỉ chết khi Apple vá daemon, không phải theo từng build nhỏ — vì vậy
    // mở hết dải 26.0–26.6.x (gồm 26.6.2). Việc thật sự chạy được hay không do
    // probe lúc runtime quyết định (SandboxAccess.probe), không đoán theo số build.
    static func supportsBadQuery(major: Int, minor: Int, patch: Int) -> Bool {
        guard major == 26, minor >= 0, patch >= 0 else { return false }

        // 26.7+ chuyển hẳn sang worse_query
        if minor >= 7 { return false }

        // 26.0 – 26.6.x: gồm 26.6.2
        return minor <= 6
    }

    // MARK: - worse_query (iOS 26.7 - 27.3 beta 1)
    /// Historical build gate for 27.3 (Apple patched mid-cycle). Kept for the
    /// diagnostics view; the hotd0g driver no longer depends on it because the
    /// bookmark/traversal routes survive the 27.3 RC rebuilds.
    static let verifiedIOS27Builds: [String] = [
        "24C5037i" // iOS 27.3 beta 1
    ]

    static func supportsWorseQuery(major: Int, minor: Int, patch: Int, build: String = "") -> Bool {
        guard minor >= 0, patch >= 0 else { return false }

        if major == 26 {
            return minor == 7 && patch <= 2
        }

        if major == 27 {
            if minor <= 2 { return true }
            if minor == 3 {
                // 27.3–27.3 RC: hotd0g carries the backend, so the old
                // single-build gate would strand every RC rebuild.
                return patch == 0
            }
        }
        return false
    }

    // MARK: - Backend Priority
    //
    // Một máy có thể thoả nhiều dải (ví dụ 26.6.2 nằm trong bad_query, không nằm
    // trong worse_query). Thứ tự ưu tiên: kernel > worse_query > bad_query.
    enum Backend: String {
        case kernel
        case worseQuery
        case badQuery
        case unsupported
    }

    static func preferredBackend(
        major: Int,
        minor: Int,
        patch: Int,
        build: String,
        isA10: Bool = false
    ) -> Backend {
        if supportsKernelExploit(major: major, minor: minor, patch: patch, isA10: isA10) {
            return .kernel
        }
        if supportsWorseQuery(major: major, minor: minor, patch: patch, build: build) {
            return .worseQuery
        }
        if supportsBadQuery(major: major, minor: minor, patch: patch) {
            return .badQuery
        }
        return .unsupported
    }

    // MARK: - Global Support Check
    static func isSupported(
        major: Int,
        minor: Int,
        patch: Int,
        build: String,
        isA10: Bool = false
    ) -> Bool {
        preferredBackend(
            major: major,
            minor: minor,
            patch: patch,
            build: build,
            isA10: isA10
        ) != .unsupported
    }

    static func isIOS18KernelPatched(major: Int, minor: Int, patch: Int) -> Bool {
        guard major == 18 else { return false }
        if minor > 7 { return true }
        return minor == 7 && patch >= 2
    }

    static func requiresExplicitUnlock(isKernelBackend: Bool, hasAccess: Bool) -> Bool {
        isKernelBackend && !hasAccess
    }
}

enum RejectionReason {
    struct Reason: Equatable {
        let key: String
        let arguments: [String]
    }

    static func make(
        major: Int,
        minor: Int,
        patch: Int,
        build: String,
        osVersion: String,
        isA10: Bool = false
    ) -> Reason? {
        if ExploitSupportPolicy.isSupported(major: major, minor: minor, patch: patch, build: build, isA10: isA10) {
            return nil
        }

        if isA10 && major == 17 {
            return Reason(key: "status.unsupported_a10_ios17", arguments: [])
        }

        if ExploitSupportPolicy.isIOS18KernelPatched(major: major, minor: minor, patch: patch) {
            return Reason(key: "status.unsupported_ios18_patched", arguments: [ExploitSupportPolicy.ios18KernelPatchedAt])
        }

        if major == 26 && minor == 4 && patch >= 2 {
            return Reason(key: "status.unsupported_ios26_badquery_patched", arguments: ["26.4.2"])
        }

        if major == 27 && minor == 3 {
            return Reason(key: "status.unsupported_ios27_build", arguments: [ExploitSupportPolicy.verifiedIOS27Builds.joined(separator: ", ")])
        }

        return Reason(key: "status.unsupported_reason", arguments: [osVersion])
    }
}
