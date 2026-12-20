import Foundation
import Network

/// Observes Wi-Fi / cellular / offline path transitions with 300ms debouncing.
public final class NetworkPathObserver: @unchecked Sendable {
    private let monitor = NWPathMonitor()
    private let queue = DispatchQueue(label: "xo.tunnel.nwpath", qos: .utility)
    private var pendingWork: DispatchWorkItem?
    private let onChange: @Sendable (UInt8, Bool, Bool) -> Void

    public init(onChange: @escaping @Sendable (UInt8, Bool, Bool) -> Void) {
        self.onChange = onChange
    }

    public func start() {
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            self.pendingWork?.cancel()
            let item = DispatchWorkItem { [weak self] in
                guard let self else { return }
                let netKind: UInt8
                if path.usesInterfaceType(.wifi) {
                    netKind = 1
                } else if path.usesInterfaceType(.cellular) {
                    netKind = 2
                } else if path.usesInterfaceType(.wiredEthernet) {
                    netKind = 3
                } else {
                    netKind = 0
                }
                let hasV4 = path.supportsIPv4 && path.status == .satisfied
                let hasV6 = path.supportsIPv6 && path.status == .satisfied
                self.onChange(netKind, hasV4, hasV6)
            }
            self.pendingWork = item
            self.queue.asyncAfter(deadline: .now() + .milliseconds(300), execute: item)
        }
        monitor.start(queue: queue)
    }

    public func stop() {
        pendingWork?.cancel()
        pendingWork = nil
        monitor.cancel()
    }

    deinit {
        stop()
    }
}
