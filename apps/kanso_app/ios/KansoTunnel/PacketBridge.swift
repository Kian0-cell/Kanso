import Foundation
import Darwin
import NetworkExtension
import os

/// Public-API-only `NEPacketTunnelFlow` bridge (zero private KVC `socket.fileDescriptor`!).
///
/// - Uplink: recursive `readPackets` callback typed `@Sendable ([Data], [NSNumber]) -> Void`.
/// - Downlink: bounded serial queue invoking `packetFlow.writePackets(_:withProtocols:) -> Bool`.
///   Because Apple's `writePackets` returns `Bool` (not throwing `ENOBUFS`), retry/drop
///   counters explicitly cover both `writePackets` returning `false` and queue-full drops.
public final class PacketBridge: @unchecked Sendable {
    private let packetFlow: NEPacketTunnelFlow
    private let pushToRust: @Sendable ([Data], [NSNumber]) -> Int
    private let state = OSAllocatedUnfairLock(initialState: State())
    private let maxQueuePackets = 256

    private struct State {
        var running: Bool = false
        var droppedPackets: UInt64 = 0
        var writeFalseRetries: UInt64 = 0
    }

    public init(
        packetFlow: NEPacketTunnelFlow,
        pushToRust: @escaping @Sendable ([Data], [NSNumber]) -> Int
    ) {
        self.packetFlow = packetFlow
        self.pushToRust = pushToRust
    }

    public func start() {
        let shouldStart = state.withLock { st -> Bool in
            if st.running { return false }
            st.running = true
            return true
        }
        guard shouldStart else { return }
        scheduleRead()
    }

    public func stop() {
        state.withLock { st in
            st.running = false
        }
    }

    private func scheduleRead() {
        guard state.withLock({ $0.running }) else { return }
        let handler: @Sendable ([Data], [NSNumber]) -> Void = { [weak self] packets, protocols in
            guard let self else { return }
            if !packets.isEmpty {
                _ = self.pushToRust(packets, protocols)
            }
            // Immediately re-arm recursive read loop without blocking callback thread.
            self.scheduleRead()
        }
        packetFlow.readPackets(completionHandler: handler)
    }

    /// Write a batch received from `XoFfiCallbacks.write_packets` using abstract family (`4`/`6`).
    /// Returns the number of packets accepted (partial/0 on `false` after bounded retries).
    public func writeBatch(_ items: [(UInt8, Data)]) -> Int {
        guard state.withLock({ $0.running }), !items.isEmpty else { return 0 }
        let capped = items.count > maxQueuePackets ? Array(items.prefix(maxQueuePackets)) : items
        if items.count > capped.count {
            let overflow = UInt64(items.count - capped.count)
            state.withLock { st in st.droppedPackets += overflow }
        }

        let datas = capped.map { $0.1 }
        // Map abstract ABI family (4/6) to Darwin AF_INET (2) / AF_INET6 (30).
        let protos = capped.map { NSNumber(value: $0.0 == 6 ? AF_INET6 : AF_INET) }

        for attempt in 0..<3 {
            if packetFlow.writePackets(datas, withProtocols: protos) {
                return capped.count
            }
            state.withLock { st in st.writeFalseRetries += 1 }
            // Short bounded microsecond backoff before retry; never spins unboundedly.
            usleep(useconds_t(50 * (attempt + 1)))
        }
        let dropped = UInt64(capped.count)
        state.withLock { st in st.droppedPackets += dropped }
        return 0
    }
}
