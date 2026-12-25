import Darwin
import Foundation

public enum GuardTransportError: Error, Sendable {
    case frameTooLarge(Int)
    case eof
    case posix(Int32, String)
    case invalidEnvelope(String)
}

/// Length-prefixed 64 KiB `AF_UNIX` `SOCK_STREAM` transport with Darwin `SCM_RIGHTS`
/// read-only FD handoff and kernel `LOCAL_PEERPID` inspection (wire-identical to `crates/steery-guard-sandbox`).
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

    /// Creates an unlinked strictly `O_RDONLY` file descriptor holding `data` for zero-copy
    /// `SCM_RIGHTS` delivery (images up to 12 MiB, pages up to 16 MiB, Retina web picture tiles).
    public static func makeReadOnlyMemoryFD(_ data: Data) throws -> Int32 {
        var template = Array("/tmp/steery-guard-ro-XXXXXX".utf8CString)
        let rwFD = template.withUnsafeMutableBufferPointer { buf -> Int32 in
            Darwin.mkstemp(buf.baseAddress)
        }
        if rwFD < 0 {
            throw GuardTransportError.posix(errno, "mkstemp failed")
        }
        let roFD = template.withUnsafeBufferPointer { buf -> Int32 in
            let fd = Darwin.open(buf.baseAddress!, O_RDONLY | O_CLOEXEC)
            Darwin.unlink(buf.baseAddress!)
            return fd
        }
        if roFD < 0 {
            let err = errno
            Darwin.close(rwFD)
            throw GuardTransportError.posix(err, "open O_RDONLY failed")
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
        if len > guardMaxControlFrameBytes {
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
