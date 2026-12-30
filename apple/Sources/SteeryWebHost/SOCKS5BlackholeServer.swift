#if os(macOS)
import Darwin
import Foundation

/// Non-failover loopback SOCKSv5 blackhole listener (`127.0.0.1:<ephemeral>`).
/// Paired with `WKWebsiteDataStore.proxyConfigurations` (`allowFailover = false`) as Barrier 5
/// of `SteeryWebHost`: any connection attempt increments `hitCount`, closes immediately, and
/// fires `onLeakAttempt` so the offending WebContent process is terminated.
public final class SOCKS5BlackholeServer: @unchecked Sendable {
    private let listenFD: Int32
    public let port: UInt16
    private let queue = DispatchQueue(label: "dev.steery.webhost.blackhole")
    private var acceptSource: DispatchSourceRead?
    private let lock = NSLock()
    private var _hitCount: Int = 0
    private let onLeakAttempt: @Sendable () -> Void

    public var hitCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return _hitCount
    }

    public init(onLeakAttempt: @escaping @Sendable () -> Void = {}) throws {
        self.onLeakAttempt = onLeakAttempt
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        var one: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0 // ephemeral loopback port
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))

        let bindRC = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.bind(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindRC == 0, Darwin.listen(fd, 16) == 0 else {
            let err = errno
            Darwin.close(fd)
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(err))
        }

        var bound = sockaddr_in()
        var boundLen = socklen_t(MemoryLayout<sockaddr_in>.size)
        let nameRC = withUnsafeMutablePointer(to: &bound) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.getsockname(fd, sa, &boundLen)
            }
        }
        guard nameRC == 0 else {
            let err = errno
            Darwin.close(fd)
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(err))
        }

        let boundPort = UInt16(bigEndian: bound.sin_port)
        guard boundPort != 0 else {
            Darwin.close(fd)
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(EINVAL))
        }
        self.listenFD = fd
        self.port = boundPort
        _ = Darwin.fcntl(fd, F_SETFL, O_NONBLOCK)
        _ = Darwin.fcntl(fd, F_SETFD, FD_CLOEXEC)
        startAccepting()
    }

    private func startAccepting() {
        let src = DispatchSource.makeReadSource(fileDescriptor: listenFD, queue: queue)
        src.setEventHandler { [weak self] in
            guard let self else { return }
            while true {
                let client = Darwin.accept(self.listenFD, nil, nil)
                if client < 0 { break }
                Darwin.close(client)
                self.lock.lock()
                self._hitCount += 1
                self.lock.unlock()
                self.onLeakAttempt()
            }
        }
        src.resume()
        self.acceptSource = src
    }

    public func stop() {
        acceptSource?.cancel()
        acceptSource = nil
        Darwin.close(listenFD)
    }

    deinit {
        acceptSource?.cancel()
        Darwin.close(listenFD)
    }
}
#endif
