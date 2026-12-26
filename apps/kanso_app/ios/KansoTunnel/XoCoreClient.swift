import Foundation
import Darwin
import NetworkExtension
import XoCore
import os

/// Lock-free / non-blocking Swift 6.4 wrapper owning `XoFfiHandle` (`OpaquePointer`).
///
/// **Deadlock avoidance**: `OSAllocatedUnfairLock` guards ONLY the lightweight
/// `{ stopping, inFlight, destroyed }` state counters — it is **NEVER** held while
/// invoking any `xo_ffi_*` function (preventing re-entrant deadlocks from synchronous
/// `on_log`, `post_notify`, or `write_packets` callbacks).
public final class XoCoreClient: @unchecked Sendable {
    private struct GateState {
        var stopping: Bool = false
        var inFlight: Int = 0
        var destroyed: Bool = false
    }

    private let gate = OSAllocatedUnfairLock(initialState: GateState())
    private var handle: OpaquePointer?
    private var retainedSelf: Unmanaged<XoCoreClient>?
    private let onWritePackets: @Sendable ([(UInt8, Data)]) -> Int

    public init(onWritePackets: @escaping @Sendable ([(UInt8, Data)]) -> Int) {
        self.onWritePackets = onWritePackets
    }

    public static func abiVersion() -> UInt32 {
        xo_ffi_abi_version()
    }

    public func create() -> XoFfiStatus {
        guard Self.abiVersion() == UInt32(XO_FFI_ABI_VERSION) else {
            return XO_FFI_STATUS_ERR_INVALID_STATE
        }
        let retained = Unmanaged.passRetained(self)
        var cbs = XoFfiCallbacks(
            user_ctx: retained.toOpaque(),
            write_packets: xoWritePacketsBridge,
            query_memory: xoQueryMemoryBridge,
            post_notify: xoPostNotifyBridge,
            on_fatal_error: xoFatalErrorBridge,
            on_log: xoLogBridge
        )
        var outHandle: OpaquePointer?
        let status = xo_ffi_create(&cbs, &outHandle)
        if status == XO_FFI_STATUS_OK, let ptr = outHandle {
            self.handle = ptr
            self.retainedSelf = retained
        } else {
            retained.release()
        }
        return status
    }

    private func enterCall() -> OpaquePointer? {
        gate.withLock { st in
            guard !st.stopping, !st.destroyed, let ptr = handle else { return nil }
            st.inFlight += 1
            return ptr
        }
    }

    private func leaveCall() {
        gate.withLock { st in
            st.inFlight = max(0, st.inFlight - 1)
        }
    }

    public func start(
        sharedDir: String,
        socketName: String = "xo.sock",
        manifestPath: String,
        runMode: UInt8,
        mtu: UInt32,
        enableIPv6: Bool,
        tokioWorkers: UInt8 = 1
    ) -> XoFfiStatus {
        guard let ptr = enterCall() else { return XO_FFI_STATUS_ERR_INVALID_STATE }
        defer { leaveCall() }

        let dirBytes = Array(sharedDir.utf8)
        let sockBytes = Array(socketName.utf8)
        let manBytes = Array(manifestPath.utf8)

        return dirBytes.withUnsafeBufferPointer { dirBuf in
            sockBytes.withUnsafeBufferPointer { sockBuf in
                manBytes.withUnsafeBufferPointer { manBuf in
                    var cfg = XoFfiStartConfig(
                        shared_dir_ptr: dirBuf.baseAddress,
                        shared_dir_len: UInt(dirBuf.count),
                        socket_name_ptr: sockBuf.baseAddress,
                        socket_name_len: UInt(sockBuf.count),
                        manifest_path_ptr: manBuf.baseAddress,
                        manifest_path_len: UInt(manBuf.count),
                        run_mode: runMode,
                        mtu: mtu,
                        enable_ipv6: enableIPv6,
                        tokio_workers: tokioWorkers,
                        warn_mem_bytes: 34 * 1024 * 1024,
                        critical_mem_bytes: 39 * 1024 * 1024,
                        min_reload_headroom_bytes: 10 * 1024 * 1024
                    )
                    return xo_ffi_start(ptr, &cfg)
                }
            }
        }
    }

    public func pushPackets(_ packets: [Data], protocols: [NSNumber]) -> Int {
        guard let ptr = enterCall() else { return 0 }
        defer { leaveCall() }

        let count = min(packets.count, protocols.count)
        guard count > 0 else { return 0 }

        var accepted: UInt = 0
        // Keep backing Data pointers pinned strictly inside this synchronous call frame.
        var views = [XoFfiPacketView]()
        views.reserveCapacity(count)

        func pushRange(_ index: Int) {
            if index == count {
                views.withUnsafeBufferPointer { buf in
                    _ = xo_ffi_push_packets(ptr, buf.baseAddress, UInt(buf.count), &accepted)
                }
                return
            }
            let proto: UInt8 = (protocols[index].int32Value == AF_INET6) ? 6 : 4
            packets[index].withUnsafeBytes { raw in
                let dataPtr = raw.bindMemory(to: UInt8.self).baseAddress
                views.append(XoFfiPacketView(proto_family: proto, data: dataPtr, len: UInt(raw.count)))
                pushRange(index + 1)
            }
        }
        pushRange(0)
        return Int(accepted)
    }

    public func onMemoryPressure(level: UInt32, physFootprint: UInt64, available: UInt64) {
        guard let ptr = enterCall() else { return }
        defer { leaveCall() }
        _ = xo_ffi_on_memory_pressure(ptr, level, physFootprint, available)
    }

    public func onNetworkChange(netKind: UInt8, hasIPv4: Bool, hasIPv6: Bool) {
        guard let ptr = enterCall() else { return }
        defer { leaveCall() }
        _ = xo_ffi_on_network_change(ptr, netKind, hasIPv4, hasIPv6)
    }

    public func handleAppMessage(_ req: Data) -> Data? {
        guard let ptr = enterCall() else { return nil }
        defer { leaveCall() }
        var out = XoFfiOwnedBytes(ptr: nil, len: 0, cap: 0)
        let st = req.withUnsafeBytes { raw -> XoFfiStatus in
            xo_ffi_handle_app_message(ptr, raw.bindMemory(to: UInt8.self).baseAddress, UInt(raw.count), &out)
        }
        defer { xo_ffi_free_bytes(out) }
        guard st == XO_FFI_STATUS_OK, let outPtr = out.ptr, out.len > 0 else { return nil }
        return Data(bytes: outPtr, count: Int(out.len))
    }

    public func flushStats() {
        guard let ptr = enterCall() else { return }
        defer { leaveCall() }
        _ = xo_ffi_flush_stats(ptr)
    }

    public func stopAndDestroy(reasonCode: UInt32, timeoutMs: UInt32 = 2500) {
        let shouldDestroy: OpaquePointer? = gate.withLock { st in
            guard !st.destroyed else { return nil }
            st.stopping = true
            return handle
        }
        guard let ptr = shouldDestroy else { return }

        // Wait outside the lock until every active push_packets / RPC exits cleanly.
        while gate.withLock({ $0.inFlight > 0 }) {
            usleep(1000)
        }

        _ = xo_ffi_stop(ptr, reasonCode, timeoutMs)
        xo_ffi_destroy(ptr)

        let toRelease = gate.withLock { st -> Unmanaged<XoCoreClient>? in
            st.destroyed = true
            handle = nil
            let r = retainedSelf
            retainedSelf = nil
            return r
        }
        toRelease?.release()
    }

    fileprivate func forwardWritePackets(_ views: UnsafeBufferPointer<XoFfiPacketView>) -> Int {
        var batch = [(UInt8, Data)]()
        batch.reserveCapacity(views.count)
        for v in views {
            guard let dataPtr = v.data, v.len > 0 else { continue }
            batch.append((v.proto_family, Data(bytes: dataPtr, count: Int(v.len))))
        }
        return onWritePackets(batch)
    }
}

private let xoWritePacketsBridge: @convention(c) (
    UnsafeMutableRawPointer?,
    UnsafePointer<XoFfiPacketView>?,
    UInt
) -> UInt = { ctx, packets, count in
    guard let ctx, let packets, count > 0 else { return 0 }
    let client = Unmanaged<XoCoreClient>.fromOpaque(ctx).takeUnretainedValue()
    let buf = UnsafeBufferPointer(start: packets, count: Int(count))
    return UInt(max(0, client.forwardWritePackets(buf)))
}

private let xoQueryMemoryBridge: @convention(c) (
    UnsafeMutableRawPointer?,
    UnsafeMutablePointer<XoFfiMemInfo>?
) -> Bool = { _, out in
    guard let out else { return false }
    let snap = MemoryWatchdog.currentMemory()
    out.pointee = XoFfiMemInfo(
        phys_footprint_bytes: snap.physFootprint,
        available_bytes: snap.available
    )
    return true
}

private let xoPostNotifyBridge: @convention(c) (
    UnsafeMutableRawPointer?,
    UInt32
) -> Void = { _, eventKind in
    DarwinNotifyBridge.post(eventKind: eventKind)
}

private let xoFatalErrorBridge: @convention(c) (
    UnsafeMutableRawPointer?,
    Int32,
    XoFfiBytes
) -> Void = { _, status, msg in
    let text: String
    if let p = msg.ptr, msg.len > 0 {
        text = String(decoding: UnsafeBufferPointer(start: p, count: Int(msg.len)), as: UTF8.self)
    } else {
        text = "unknown"
    }
    ExtensionLogger.error("fatal xo-ffi status=\(status): \(text)")
}

private let xoLogBridge: @convention(c) (
    UnsafeMutableRawPointer?,
    UInt8,
    XoFfiBytes,
    XoFfiBytes
) -> Void = { _, level, target, msg in
    let t = (target.ptr != nil && target.len > 0)
        ? String(decoding: UnsafeBufferPointer(start: target.ptr!, count: Int(target.len)), as: UTF8.self)
        : "xo::ffi"
    let m = (msg.ptr != nil && msg.len > 0)
        ? String(decoding: UnsafeBufferPointer(start: msg.ptr!, count: Int(msg.len)), as: UTF8.self)
        : ""
    ExtensionLogger.fromRust(level: level, target: t, message: m)
}
