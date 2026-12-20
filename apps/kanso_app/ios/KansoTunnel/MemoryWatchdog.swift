import Foundation
import Darwin
import os

/// Samples `os_proc_available_memory()` and Mach `task_vm_info.phys_footprint`,
/// and listens to system memory-pressure warnings.
public final class MemoryWatchdog: @unchecked Sendable {
    private var source: DispatchSourceMemoryPressure?
    private let queue = DispatchQueue(label: "xo.tunnel.memory-watchdog", qos: .utility)
    private let onPressure: @Sendable (UInt32, UInt64, UInt64) -> Void

    public init(onPressure: @escaping @Sendable (UInt32, UInt64, UInt64) -> Void) {
        self.onPressure = onPressure
    }

    public static func currentMemory() -> (physFootprint: UInt64, available: UInt64) {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(
            MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<natural_t>.size
        )
        let kr = withUnsafeMutablePointer(to: &info) { ptr -> kern_return_t in
            ptr.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { intPtr in
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), intPtr, &count)
            }
        }
        let footprint: UInt64 = (kr == KERN_SUCCESS) ? UInt64(info.phys_footprint) : 0
        let available: UInt64 = UInt64(os_proc_available_memory())
        return (footprint, available)
    }

    public func start() {
        let src = DispatchSource.makeMemoryPressureSource(
            eventMask: [.warning, .critical],
            queue: queue
        )
        src.setEventHandler { [weak self] in
            guard let self else { return }
            let event = src.data
            let level: UInt32 = event.contains(.critical) ? 2 : 1
            let snap = Self.currentMemory()
            self.onPressure(level, snap.physFootprint, snap.available)
        }
        src.resume()
        self.source = src
    }

    public func stop() {
        source?.cancel()
        source = nil
    }

    deinit {
        stop()
    }
}
