import Darwin
import Foundation

public enum GuardTransportError: Error, Sendable {
    case frameTooLarge(Int)
    case eof
    case closed
    case timeout
    case posix(Int32, String)
    case invalidEnvelope(String)
    case remoteError(GuardErrorBody)
}

/// Decoded reply frame paired with an optional `SCM_RIGHTS` read-only file descriptor.
public struct GuardIpcReply: Sendable {
    public let envelope: GuardWireEnvelope
    public let attachedFD: Int32?

    public init(envelope: GuardWireEnvelope, attachedFD: Int32? = nil) {
        self.envelope = envelope
        self.attachedFD = attachedFD
    }
}

/// Length-prefixed 64 KiB `AF_UNIX` `SOCK_STREAM` transport with Darwin `SCM_RIGHTS`
/// read-only FD handoff and kernel `LOCAL_PEERPID`/`LOCAL_PEERCRED` inspection
/// (wire-identical to `crates/steery-guard-sandbox`).
public enum GuardIpcTransport {
    /// Darwin `__DARWIN_ALIGN32` aligns `cmsghdr` boundaries to 4 bytes on arm64 & x86_64.
    private static func cmsgAlign(_ len: Int) -> Int {
        (len + 3) & ~3
    }

    private static func cmsgSpace(_ dataLen: Int) -> Int {
        cmsgAlign(MemoryLayout<cmsghdr>.size) + cmsgAlign(dataLen)
    }

    private static func cmsgLen(_ dataLen: Int) -> Int {
        cmsgAlign(MemoryLayout<cmsghdr>.size) + dataLen
    }

    public static func createSocketPair() throws -> (Int32, Int32) {
        var fds: [Int32] = [-1, -1]
        if Darwin.socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) != 0 {
            throw GuardTransportError.posix(errno, "socketpair failed")
        }
        _ = Darwin.fcntl(fds[0], F_SETFD, FD_CLOEXEC)
        _ = Darwin.fcntl(fds[1], F_SETFD, FD_CLOEXEC)
        return (fds[0], fds[1])
    }

    /// Binds a `0600` `AF_UNIX` `SOCK_STREAM` listener at `path` inside a verified owner-only
    /// `0700` directory via a staged sibling path (`chmod 0600` -> `listen` -> atomic `rename`)
    /// so the published socket inode is `0600` from creation without mutating process-global `umask`.
    /// Refuses symlinks, non-sockets, and foreign-owned paths.
    public static func bindUnixSocket(path: String, backlog: Int32 = 16) throws -> Int32 {
        let dir = (path as NSString).deletingLastPathComponent
        let expectedUID = Darwin.geteuid()

        var dirStat = stat()
        let dirLstatRC = dir.withCString { Darwin.lstat($0, &dirStat) }
        if dirLstatRC != 0 {
            if errno != ENOENT {
                throw GuardTransportError.posix(errno, "lstat guard run directory failed")
            }
            try FileManager.default.createDirectory(
                atPath: dir,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
        } else {
            guard (dirStat.st_mode & S_IFMT) == S_IFDIR else {
                throw GuardTransportError.invalidEnvelope("guard run directory path is not a real directory")
            }
            guard dirStat.st_uid == expectedUID else {
                throw GuardTransportError.invalidEnvelope("guard run directory is not owned by current user")
            }
        }

        if dir.withCString({ Darwin.chmod($0, 0o700) }) != 0 {
            throw GuardTransportError.posix(errno, "chmod 0700 on guard run directory failed")
        }
        guard dir.withCString({ Darwin.lstat($0, &dirStat) }) == 0,
              (dirStat.st_mode & S_IFMT) == S_IFDIR,
              dirStat.st_uid == expectedUID,
              (dirStat.st_mode & 0o077) == 0 else {
            throw GuardTransportError.invalidEnvelope("guard run directory failed 0700 owner verification")
        }

        var existingStat = stat()
        if path.withCString({ Darwin.lstat($0, &existingStat) }) == 0 {
            guard (existingStat.st_mode & S_IFMT) == S_IFSOCK,
                  existingStat.st_uid == expectedUID else {
                throw GuardTransportError.invalidEnvelope("refusing to unlink non-socket or foreign path at \(path)")
            }
            if path.withCString({ Darwin.unlink($0) }) != 0 && errno != ENOENT {
                throw GuardTransportError.posix(errno, "unlink stale socket failed")
            }
        }

        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw GuardTransportError.posix(errno, "socket(AF_UNIX) failed")
        }
        _ = Darwin.fcntl(fd, F_SETFD, FD_CLOEXEC)

        let tempPath = "\(dir)/.g\(String(format: "%08x", UInt32.random(in: 0...UInt32.max)))"
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(tempPath.utf8)
        let maxLen = MemoryLayout.size(ofValue: addr.sun_path) - 1
        guard pathBytes.count <= maxLen else {
            Darwin.close(fd)
            throw GuardTransportError.invalidEnvelope("unix socket path exceeds sun_path")
        }
        withUnsafeMutableBytes(of: &addr.sun_path) { raw in
            raw.initializeMemory(as: UInt8.self, repeating: 0)
            for (i, b) in pathBytes.enumerated() {
                raw[i] = b
            }
        }

        let bindRC = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.bind(fd, sa, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        if bindRC != 0 {
            let bindErr = errno
            Darwin.close(fd)
            throw GuardTransportError.posix(bindErr, "bind staged \(path) failed")
        }

        if tempPath.withCString({ Darwin.chmod($0, 0o600) }) != 0 {
            let err = errno
            Darwin.close(fd)
            _ = tempPath.withCString { Darwin.unlink($0) }
            throw GuardTransportError.posix(err, "chmod 0600 staged \(path) failed")
        }

        var stagedStat = stat()
        guard tempPath.withCString({ Darwin.lstat($0, &stagedStat) }) == 0,
              (stagedStat.st_mode & S_IFMT) == S_IFSOCK,
              stagedStat.st_uid == expectedUID,
              (stagedStat.st_mode & 0o777) == 0o600 else {
            Darwin.close(fd)
            _ = tempPath.withCString { Darwin.unlink($0) }
            throw GuardTransportError.invalidEnvelope("staged socket failed 0600 owner verification")
        }

        if Darwin.listen(fd, backlog) != 0 {
            let err = errno
            Darwin.close(fd)
            _ = tempPath.withCString { Darwin.unlink($0) }
            throw GuardTransportError.posix(err, "listen \(path) failed")
        }

        let renameRC = tempPath.withCString { src in
            path.withCString { dst in
                Darwin.rename(src, dst)
            }
        }
        if renameRC != 0 {
            let err = errno
            Darwin.close(fd)
            _ = tempPath.withCString { Darwin.unlink($0) }
            throw GuardTransportError.posix(err, "atomic rename \(path) failed")
        }

        var sockStat = stat()
        guard path.withCString({ Darwin.lstat($0, &sockStat) }) == 0,
              (sockStat.st_mode & S_IFMT) == S_IFSOCK,
              sockStat.st_uid == expectedUID,
              (sockStat.st_mode & 0o777) == 0o600,
              sockStat.st_ino == stagedStat.st_ino else {
            Darwin.close(fd)
            _ = path.withCString { Darwin.unlink($0) }
            throw GuardTransportError.invalidEnvelope("bound socket failed 0600 owner verification")
        }

        return fd
    }

    /// Connects a `FD_CLOEXEC` `AF_UNIX` `SOCK_STREAM` client socket to `path`.
    public static func connectUnixSocket(path: String) throws -> Int32 {
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw GuardTransportError.posix(errno, "socket(AF_UNIX) failed")
        }
        _ = Darwin.fcntl(fd, F_SETFD, FD_CLOEXEC)

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(path.utf8)
        let maxLen = MemoryLayout.size(ofValue: addr.sun_path) - 1
        guard pathBytes.count <= maxLen else {
            Darwin.close(fd)
            throw GuardTransportError.invalidEnvelope("unix socket path exceeds sun_path")
        }
        withUnsafeMutableBytes(of: &addr.sun_path) { raw in
            raw.initializeMemory(as: UInt8.self, repeating: 0)
            for (i, b) in pathBytes.enumerated() {
                raw[i] = b
            }
        }

        let rc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.connect(fd, sa, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        if rc != 0 {
            let err = errno
            Darwin.close(fd)
            throw GuardTransportError.posix(err, "connect \(path) failed")
        }
        return fd
    }

    /// Configures `SO_RCVTIMEO` and `SO_SNDTIMEO` on a Unix domain socket FD.
    public static func setSocketTimeouts(fd: Int32, timeoutMs: Int) throws {
        let clampedMs = max(50, min(timeoutMs, 300_000))
        var tv = timeval(
            tv_sec: clampedMs / 1000,
            tv_usec: __darwin_suseconds_t((clampedMs % 1000) * 1000)
        )
        let len = socklen_t(MemoryLayout<timeval>.size)
        let r1 = withUnsafePointer(to: &tv) { ptr in
            Darwin.setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, ptr, len)
        }
        if r1 != 0 {
            throw GuardTransportError.posix(errno, "setsockopt SO_RCVTIMEO failed")
        }
        let r2 = withUnsafePointer(to: &tv) { ptr in
            Darwin.setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, ptr, len)
        }
        if r2 != 0 {
            throw GuardTransportError.posix(errno, "setsockopt SO_SNDTIMEO failed")
        }
    }

    /// Reads the kernel-verified peer PID of a connected `AF_UNIX` socket via `LOCAL_PEERPID`.
    public static func peerPID(of fd: Int32) throws -> UInt32 {
        let localPeerPIDOption: Int32 = 0x002 // LOCAL_PEERPID
        let solLocal: Int32 = 0               // SOL_LOCAL
        var pid: pid_t = 0
        var len = socklen_t(MemoryLayout<pid_t>.size)
        let rc = withUnsafeMutablePointer(to: &pid) { ptr in
            Darwin.getsockopt(fd, solLocal, localPeerPIDOption, ptr, &len)
        }
        if rc != 0 || pid <= 0 {
            throw GuardTransportError.posix(errno, "LOCAL_PEERPID failed")
        }
        return UInt32(pid)
    }

    /// Reads the kernel-verified peer effective UID of a connected `AF_UNIX` socket via `LOCAL_PEERCRED`.
    public static func peerEffectiveUID(of fd: Int32) throws -> uid_t {
        let localPeerCredOption: Int32 = 0x001 // LOCAL_PEERCRED
        let solLocal: Int32 = 0                // SOL_LOCAL
        var cred = xucred()
        var len = socklen_t(MemoryLayout<xucred>.size)
        let rc = withUnsafeMutablePointer(to: &cred) { ptr in
            Darwin.getsockopt(fd, solLocal, localPeerCredOption, ptr, &len)
        }
        if rc != 0 || len != socklen_t(MemoryLayout<xucred>.size) || cred.cr_version != UInt32(XUCRED_VERSION) {
            throw GuardTransportError.posix(rc != 0 ? errno : EINVAL, "LOCAL_PEERCRED failed")
        }
        return cred.cr_uid
    }

    /// Validates that a peer's kernel-attested effective UID matches this process's UID/EUID.
    public static func validatePeerUID(
        _ peerUID: uid_t,
        expectedUID: uid_t = Darwin.getuid(),
        expectedEUID: uid_t = Darwin.geteuid()
    ) throws {
        guard peerUID == expectedUID && peerUID == expectedEUID else {
            throw GuardTransportError.invalidEnvelope(
                "peer effective UID \(peerUID) does not match guard UID \(expectedUID)/\(expectedEUID)"
            )
        }
    }

    /// Returns a private per-user base directory for staging temporary files (never bare world-traversable `/tmp`).
    private static func privateTempBaseDirectory() throws -> String {
        let needed = Darwin.confstr(_CS_DARWIN_USER_TEMP_DIR, nil, 0)
        if needed > 1 {
            var buf = [CChar](repeating: 0, count: needed)
            let written = Darwin.confstr(_CS_DARWIN_USER_TEMP_DIR, &buf, buf.count)
            if written > 1 {
                let raw = buf.withUnsafeBufferPointer { ptr in
                    ptr.baseAddress.map { String(cString: $0) } ?? ""
                }
                let normalized = URL(fileURLWithPath: raw).standardizedFileURL.path
                if !normalized.isEmpty && normalized != "/" {
                    return normalized
                }
            }
        }
        #if os(macOS)
        let fallback = "\(FileManager.default.homeDirectoryForCurrentUser.path)/.config/steery/run"
        #else
        let fallback = FileManager.default.temporaryDirectory.appendingPathComponent("steery-guard-run", isDirectory: true).path
        #endif
        try FileManager.default.createDirectory(
            atPath: fallback,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        return fallback
    }

    /// Creates an unlinked strictly `O_RDONLY` file descriptor holding `data` for zero-copy
    /// `SCM_RIGHTS` delivery (images up to 12 MiB, pages up to 16 MiB, Retina web picture tiles).
    /// Stages exclusively inside a fresh `0700` per-call directory, opens with `O_NOFOLLOW | O_CLOEXEC`,
    /// verifies `fstat` `(st_dev, st_ino)` identity match before unlink, and writes bytes only after unlink.
    public static func makeReadOnlyMemoryFD(_ data: Data) throws -> Int32 {
        let baseDir = try privateTempBaseDirectory()
        var dirTemplate = Array("\(baseDir)/steery-guard-ro-XXXXXX".utf8CString)
        let dirOK = dirTemplate.withUnsafeMutableBufferPointer { buf -> Bool in
            guard let ptr = buf.baseAddress else { return false }
            return Darwin.mkdtemp(ptr) != nil
        }
        guard dirOK else {
            throw GuardTransportError.posix(errno, "mkdtemp for RO memory FD failed")
        }
        let dirPath = dirTemplate.withUnsafeBufferPointer { ptr in
            ptr.baseAddress.map { String(cString: $0) } ?? ""
        }
        defer {
            _ = dirPath.withCString { Darwin.rmdir($0) }
        }

        let expectedUID = Darwin.geteuid()
        var dirStat = stat()
        guard dirPath.withCString({ Darwin.lstat($0, &dirStat) }) == 0 else {
            throw GuardTransportError.posix(errno, "lstat staging dir failed")
        }
        guard (dirStat.st_mode & S_IFMT) == S_IFDIR,
              dirStat.st_uid == expectedUID,
              (dirStat.st_mode & 0o077) == 0 else {
            throw GuardTransportError.invalidEnvelope("RO staging directory failed 0700 owner verification")
        }

        let filePath = "\(dirPath)/tile"
        let rwFD = filePath.withCString {
            Darwin.open($0, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        }
        if rwFD < 0 {
            throw GuardTransportError.posix(errno, "open O_CREAT|O_EXCL|O_NOFOLLOW failed")
        }

        var unlinked = false
        defer {
            if !unlinked {
                _ = filePath.withCString { Darwin.unlink($0) }
            }
        }

        var rwStat = stat()
        guard Darwin.fstat(rwFD, &rwStat) == 0,
              (rwStat.st_mode & S_IFMT) == S_IFREG,
              rwStat.st_uid == expectedUID,
              (rwStat.st_mode & 0o077) == 0 else {
            let err = errno
            Darwin.close(rwFD)
            throw GuardTransportError.posix(err == 0 ? EACCES : err, "fstat rwFD verification failed")
        }

        let roFD = filePath.withCString {
            Darwin.open($0, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        }
        if roFD < 0 {
            let err = errno
            Darwin.close(rwFD)
            throw GuardTransportError.posix(err, "open O_RDONLY|O_NOFOLLOW failed")
        }

        var roStat = stat()
        guard Darwin.fstat(roFD, &roStat) == 0,
              (roStat.st_mode & S_IFMT) == S_IFREG,
              roStat.st_uid == expectedUID,
              roStat.st_dev == rwStat.st_dev,
              roStat.st_ino == rwStat.st_ino else {
            Darwin.close(rwFD)
            Darwin.close(roFD)
            throw GuardTransportError.invalidEnvelope("RO FD inode identity mismatch before unlink")
        }

        let unlinkRC = filePath.withCString { Darwin.unlink($0) }
        unlinked = true
        if unlinkRC != 0 {
            let err = errno
            Darwin.close(rwFD)
            Darwin.close(roFD)
            throw GuardTransportError.posix(err, "unlink RO staging tile failed")
        }

        do {
            try writeAll(fd: rwFD, data: data)
            Darwin.close(rwFD)
            return roFD
        } catch {
            Darwin.close(rwFD)
            Darwin.close(roFD)
            throw error
        }
    }

    public static func encodeFrame(_ envelope: GuardWireEnvelope) throws -> Data {
        let payload = try JSONEncoder().encode(envelope)
        if payload.count > guardMaxControlFrameBytes {
            throw GuardTransportError.frameTooLarge(payload.count)
        }
        var bigLen = UInt32(payload.count).bigEndian
        var frame = Data(capacity: 4 + payload.count)
        withUnsafeBytes(of: &bigLen) { frame.append(contentsOf: $0) }
        frame.append(payload)
        return frame
    }

    public static func sendEnvelope(
        fd: Int32,
        envelope: GuardWireEnvelope,
        attachFD: Int32? = nil
    ) throws {
        let wire = try encodeFrame(envelope)
        if let passedFD = attachFD {
            try sendWithFD(sock: fd, data: wire, passedFD: passedFD)
        } else {
            try writeAll(fd: fd, data: wire)
        }
    }

    public static func recvEnvelope(fd: Int32) throws -> (GuardWireEnvelope, Int32?) {
        let (header, attachedFD) = try recvExactMaybeFD(sock: fd, byteCount: 4)
        let len = header.withUnsafeBytes { ptr -> Int in
            Int(UInt32(bigEndian: ptr.load(as: UInt32.self)))
        }
        if len == 0 || len > guardMaxControlFrameBytes {
            if let attachedFD { Darwin.close(attachedFD) }
            throw GuardTransportError.frameTooLarge(len)
        }
        let bodyData = try readExact(fd: fd, byteCount: len)
        let env = try JSONDecoder().decode(GuardWireEnvelope.self, from: bodyData)
        return (env, attachedFD)
    }

    public static func readAllAndClose(fd: Int32, maxBytes: Int = 16 * 1024 * 1024) throws -> Data {
        defer { Darwin.close(fd) }
        var out = Data()
        var chunk = [UInt8](repeating: 0, count: 65_536)
        while true {
            let n = chunk.withUnsafeMutableBytes { buf in
                Darwin.read(fd, buf.baseAddress, buf.count)
            }
            if n < 0 {
                if errno == EINTR { continue }
                throw GuardTransportError.posix(errno, "read RO FD failed")
            }
            if n == 0 { break }
            if out.count + n > maxBytes {
                throw GuardTransportError.frameTooLarge(out.count + n)
            }
            out.append(contentsOf: chunk[0..<n])
        }
        return out
    }

    private static func writeAll(fd: Int32, data: Data) throws {
        try data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var offset = 0
            while offset < raw.count {
                let n = Darwin.write(fd, base.advanced(by: offset), raw.count - offset)
                if n < 0 {
                    if errno == EINTR { continue }
                    throw GuardTransportError.posix(errno, "write failed")
                }
                if n == 0 { throw GuardTransportError.eof }
                offset += n
            }
        }
    }

    private static func readExact(fd: Int32, byteCount: Int) throws -> Data {
        var buf = Data(count: byteCount)
        try buf.withUnsafeMutableBytes { raw in
            guard let base = raw.baseAddress else { return }
            var offset = 0
            while offset < byteCount {
                let n = Darwin.read(fd, base.advanced(by: offset), byteCount - offset)
                if n < 0 {
                    if errno == EINTR { continue }
                    throw GuardTransportError.posix(errno, "read failed")
                }
                if n == 0 { throw GuardTransportError.eof }
                offset += n
            }
        }
        return buf
    }

    private static func sendWithFD(sock: Int32, data: Data, passedFD: Int32) throws {
        let firstCount = min(4, data.count)
        var firstBytes = Array(data.prefix(firstCount))
        let ctrlLen = cmsgSpace(MemoryLayout<Int32>.size)
        var ctrl = [UInt8](repeating: 0, count: ctrlLen)

        let sentCount: Int = try firstBytes.withUnsafeMutableBytes { iovBuf in
            try ctrl.withUnsafeMutableBytes { ctrlBuf in
                var iov = iovec(iov_base: iovBuf.baseAddress, iov_len: firstCount)
                var hdr = cmsghdr(
                    cmsg_len: socklen_t(cmsgLen(MemoryLayout<Int32>.size)),
                    cmsg_level: SOL_SOCKET,
                    cmsg_type: SCM_RIGHTS
                )
                memcpy(ctrlBuf.baseAddress!, &hdr, MemoryLayout<cmsghdr>.size)
                var fdCopy = passedFD
                memcpy(
                    ctrlBuf.baseAddress!.advanced(by: cmsgAlign(MemoryLayout<cmsghdr>.size)),
                    &fdCopy,
                    MemoryLayout<Int32>.size
                )

                var msg = msghdr()
                msg.msg_iov = withUnsafeMutablePointer(to: &iov) { $0 }
                msg.msg_iovlen = 1
                msg.msg_control = ctrlBuf.baseAddress
                msg.msg_controllen = socklen_t(ctrlLen)

                while true {
                    let n = Darwin.sendmsg(sock, &msg, 0)
                    if n < 0 {
                        if errno == EINTR { continue }
                        throw GuardTransportError.posix(errno, "sendmsg SCM_RIGHTS failed")
                    }
                    return n
                }
            }
        }

        if sentCount < data.count {
            try writeAll(fd: sock, data: data.dropFirst(sentCount))
        }
    }

    private static func recvExactMaybeFD(sock: Int32, byteCount: Int) throws -> (Data, Int32?) {
        var out = [UInt8](repeating: 0, count: byteCount)
        var received = 0
        var gotFD: Int32?
        let ctrlLen = cmsgSpace(MemoryLayout<Int32>.size)
        var ctrl = [UInt8](repeating: 0, count: ctrlLen)

        while received < byteCount {
            let n: Int = try out.withUnsafeMutableBytes { outBuf in
                try ctrl.withUnsafeMutableBytes { ctrlBuf in
                    memset(ctrlBuf.baseAddress!, 0, ctrlLen)
                    var iov = iovec(
                        iov_base: outBuf.baseAddress!.advanced(by: received),
                        iov_len: byteCount - received
                    )
                    var msg = msghdr()
                    msg.msg_iov = withUnsafeMutablePointer(to: &iov) { $0 }
                    msg.msg_iovlen = 1
                    msg.msg_control = ctrlBuf.baseAddress
                    msg.msg_controllen = socklen_t(ctrlLen)

                    let r = Darwin.recvmsg(sock, &msg, 0)
                    if r < 0 {
                        if errno == EINTR { return -1 }
                        throw GuardTransportError.posix(errno, "recvmsg failed")
                    }
                    if r == 0 { throw GuardTransportError.eof }

                    if gotFD == nil && msg.msg_controllen >= socklen_t(MemoryLayout<cmsghdr>.size) {
                        var hdr = cmsghdr()
                        memcpy(&hdr, ctrlBuf.baseAddress!, MemoryLayout<cmsghdr>.size)
                        if hdr.cmsg_level == SOL_SOCKET && hdr.cmsg_type == SCM_RIGHTS {
                            var fdVal: Int32 = -1
                            memcpy(
                                &fdVal,
                                ctrlBuf.baseAddress!.advanced(by: cmsgAlign(MemoryLayout<cmsghdr>.size)),
                                MemoryLayout<Int32>.size
                            )
                            if fdVal >= 0 {
                                _ = Darwin.fcntl(fdVal, F_SETFD, FD_CLOEXEC)
                                gotFD = fdVal
                            }
                        }
                    }
                    return r
                }
            }
            if n < 0 { continue }
            received += n
        }

        return (Data(out), gotFD)
    }
}

/// Shared async multiplexed `GuardIpcTransport` client keyed by envelope `id`.
///
/// Runs one background reader thread over the `AF_UNIX` socket FD so `@MainActor` never blocks
/// on `Darwin.read`/`Darwin.write`, routes `res`/`err` replies to the exact caller matching `id`
/// (draining unmatched replies safely so fire-and-forget writes never desynchronize the stream),
/// and dispatches Guard-pushed `evt` frames (such as `sys.guard_ready` and `os.paste_push`) to
/// the registered event handler, buffering any events received before a handler is attached.
public final class GuardIpcClient: @unchecked Sendable {
    public typealias EventHandler = @Sendable (GuardWireEnvelope, Int32?) -> Void

    public let fd: Int32
    private let ownsFD: Bool

    private let stateLock = NSLock()
    private let writeQueue: DispatchQueue
    private var nextRequestID: UInt64
    private var pending: [UInt64: CheckedContinuation<GuardIpcReply, Error>] = [:]
    private var eventHandler: EventHandler?
    private var bufferedEvents: [(GuardWireEnvelope, Int32?)] = []
    private var closed = false
    private var closeError: Error = GuardTransportError.closed

    public init(
        fd: Int32,
        ownsFD: Bool = false,
        initialRequestID: UInt64 = 100,
        onEvent: EventHandler? = nil
    ) {
        self.fd = fd
        self.ownsFD = ownsFD
        self.nextRequestID = initialRequestID
        self.eventHandler = onEvent
        self.writeQueue = DispatchQueue(label: "dev.steery.guard.ipc.write.\(fd)")

        let reader = Thread { [weak self] in
            self?.runReaderLoop()
        }
        reader.name = "dev.steery.guard.ipc.read.\(fd)"
        reader.qualityOfService = .userInitiated
        reader.start()
    }

    deinit {
        close()
    }

    /// Installs or replaces the event handler and flushes any early `evt` frames
    /// (such as `sys.guard_ready`) buffered before the UI attached its handler.
    public func setEventHandler(_ handler: EventHandler?) {
        let queued: [(GuardWireEnvelope, Int32?)] = stateLock.withLock {
            eventHandler = handler
            guard handler != nil else { return [] }
            let items = bufferedEvents
            bufferedEvents.removeAll()
            return items
        }
        if let handler {
            for (env, attachedFD) in queued {
                handler(env, attachedFD)
            }
        }
    }

    /// Sends one typed request and awaits the exact matching `res`/`err` reply by envelope `id`.
    public func request(
        op: GuardIpcOp,
        body: [String: GuardJSONValue] = [:],
        deadlineMs: UInt32? = 15_000,
        attachFD: Int32? = nil
    ) async throws -> GuardIpcReply {
        let effectiveDeadline = GuardDebugMode.effectiveDeadlineMs(deadlineMs)
        let reqID: UInt64 = try stateLock.withLock {
            if closed { throw closeError }
            let id = nextRequestID
            nextRequestID &+= 1
            return id
        }

        let envelope = GuardWireEnvelope(
            id: reqID,
            kind: .req,
            op: op,
            deadlineMs: effectiveDeadline,
            body: body
        )

        let reply: GuardIpcReply = try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { cont in
                let alreadyClosed: Error? = stateLock.withLock {
                    if closed { return closeError }
                    pending[reqID] = cont
                    return nil
                }
                if let err = alreadyClosed {
                    cont.resume(throwing: err)
                    return
                }

                if let ms = effectiveDeadline, ms > 0 {
                    let delay = DispatchTimeInterval.milliseconds(Int(ms))
                    writeQueue.asyncAfter(deadline: .now() + delay) { [weak self] in
                        self?.failPending(id: reqID, error: GuardTransportError.timeout)
                    }
                }

                writeQueue.async { [weak self] in
                    guard let self else { return }
                    do {
                        try GuardIpcTransport.sendEnvelope(fd: self.fd, envelope: envelope, attachFD: attachFD)
                    } catch {
                        self.failPending(id: reqID, error: error)
                    }
                }
            }
        } onCancel: { [weak self] in
            self?.failPending(id: reqID, error: CancellationError())
        }

        if reply.envelope.kind == .err {
            if let fd = reply.attachedFD {
                Darwin.close(fd)
            }
            throw GuardTransportError.remoteError(GuardErrorBody.from(body: reply.envelope.body))
        }
        return reply
    }

    /// Sends one request asynchronously without blocking the caller; the background reader loop
    /// drains its matching `res`/`err` reply by envelope `id` so the socket never desynchronizes.
    public func sendAndDrain(
        op: GuardIpcOp,
        body: [String: GuardJSONValue] = [:],
        deadlineMs: UInt32? = 10_000,
        attachFD: Int32? = nil
    ) {
        let effectiveDeadline = GuardDebugMode.effectiveDeadlineMs(deadlineMs)
        let reqID: UInt64? = stateLock.withLock {
            guard !closed else { return nil }
            let id = nextRequestID
            nextRequestID &+= 1
            return id
        }
        guard let reqID else { return }
        let envelope = GuardWireEnvelope(
            id: reqID,
            kind: .req,
            op: op,
            deadlineMs: effectiveDeadline,
            body: body
        )
        writeQueue.async { [weak self] in
            guard let self else { return }
            _ = try? GuardIpcTransport.sendEnvelope(fd: self.fd, envelope: envelope, attachFD: attachFD)
        }
    }

    public func close() {
        let (waiters, droppedEvents, shouldCloseFD): (
            [CheckedContinuation<GuardIpcReply, Error>],
            [(GuardWireEnvelope, Int32?)],
            Bool
        ) = stateLock.withLock {
            if closed { return ([], [], false) }
            closed = true
            let w = Array(pending.values)
            pending.removeAll()
            let ev = bufferedEvents
            bufferedEvents.removeAll()
            return (w, ev, ownsFD)
        }
        _ = Darwin.shutdown(fd, SHUT_RDWR)
        if shouldCloseFD {
            Darwin.close(fd)
        }
        for (_, attached) in droppedEvents {
            if let attached { Darwin.close(attached) }
        }
        for cont in waiters {
            cont.resume(throwing: GuardTransportError.closed)
        }
    }

    private func failPending(id: UInt64, error: Error) {
        let cont: CheckedContinuation<GuardIpcReply, Error>? = stateLock.withLock {
            pending.removeValue(forKey: id)
        }
        cont?.resume(throwing: error)
    }

    private func runReaderLoop() {
        while true {
            let envelope: GuardWireEnvelope
            let attachedFD: Int32?
            do {
                (envelope, attachedFD) = try GuardIpcTransport.recvEnvelope(fd: fd)
            } catch {
                let (waiters, droppedEvents): (
                    [CheckedContinuation<GuardIpcReply, Error>],
                    [(GuardWireEnvelope, Int32?)]
                ) = stateLock.withLock {
                    closed = true
                    closeError = error
                    let w = Array(pending.values)
                    pending.removeAll()
                    let ev = bufferedEvents
                    bufferedEvents.removeAll()
                    return (w, ev)
                }
                for (_, a) in droppedEvents {
                    if let a { Darwin.close(a) }
                }
                for cont in waiters {
                    cont.resume(throwing: error)
                }
                return
            }

            switch envelope.kind {
            case .res, .err:
                let cont: CheckedContinuation<GuardIpcReply, Error>? = stateLock.withLock {
                    pending.removeValue(forKey: envelope.id)
                }
                if let cont {
                    cont.resume(returning: GuardIpcReply(envelope: envelope, attachedFD: attachedFD))
                } else if let attachedFD {
                    Darwin.close(attachedFD)
                }
            case .evt:
                let handler: EventHandler? = stateLock.withLock {
                    if let h = eventHandler {
                        return h
                    }
                    if bufferedEvents.count < 64 {
                        bufferedEvents.append((envelope, attachedFD))
                    } else if let attachedFD {
                        Darwin.close(attachedFD)
                    }
                    return nil
                }
                handler?(envelope, attachedFD)
            case .req, .chunk, .end, .cancel:
                // Close any unexpected attached FD so resources never leak.
                if let attachedFD {
                    Darwin.close(attachedFD)
                }
            }
        }
    }
}

/// Optional `#if DEBUG` in-process Guard switch for rapid local UI debugging with IPC deadlines off.
/// Compile-time `#if !DEBUG` makes in-process mode strictly unreachable in Release builds.
public enum GuardDebugMode {
    public static var isInProcessDebugAllowed: Bool {
        #if DEBUG
        ProcessInfo.processInfo.environment["STEERY_GUARD_DEBUG_IN_PROCESS"] == "1"
        #else
        false
        #endif
    }

    public static func effectiveDeadlineMs(_ requested: UInt32?) -> UInt32? {
        #if DEBUG
        if isInProcessDebugAllowed { return nil }
        #endif
        return requested
    }
}
