import Foundation
import NetworkExtension
import XoCore
import os

/// Minimal Swift 6.4 strict-concurrency `NEPacketTunnelProvider` thin host for **Xo**.
public final class PacketTunnelProvider: NEPacketTunnelProvider, @unchecked Sendable {
    private var core: XoCoreClient?
    private var packetBridge: PacketBridge?
    private var watchdog: MemoryWatchdog?
    private var pathObserver: NetworkPathObserver?
    private var activeNodePath: String?

    public override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        let cfgDict = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration ?? [:]
        let configuredDir = (cfgDict["shared_dir"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
        let appGroupDir = FileManager.default
            .containerURL(forSecurityApplicationGroupIdentifier: "group.com.kanso.app")?
            .path
        // Always prefer an extension-writable directory: App Group container first,
        // then configuredDir if writable, else extension's own NSTemporaryDirectory.
        let candidateDir = appGroupDir ?? ((configuredDir != nil && !configuredDir!.isEmpty) ? configuredDir! : NSTemporaryDirectory())
        var sharedDir = candidateDir
        do {
            try FileManager.default.createDirectory(atPath: sharedDir, withIntermediateDirectories: true)
        } catch {
            sharedDir = NSTemporaryDirectory()
            try? FileManager.default.createDirectory(atPath: sharedDir, withIntermediateDirectories: true)
        }

        // Persist the active proxy node JSON passed via providerConfiguration so
        // `xo_ffi_start` constructs the real encrypted outbound (works even without App Group),
        // protected at rest with iOS Data Protection.
        let nodePath = (sharedDir as NSString).appendingPathComponent("xo-active-node.json")
        if let nodeJson = cfgDict["node_json"] as? String, !nodeJson.isEmpty,
           let nodeData = nodeJson.data(using: .utf8) {
            try? nodeData.write(
                to: URL(fileURLWithPath: nodePath),
                options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication]
            )
            self.activeNodePath = nodePath
        }

        let manifestPath = (cfgDict["manifest_path"] as? String) ?? ""
        let runMode = (cfgDict["run_mode"] as? NSNumber)?.uint8Value ?? 1
        let mtu = (cfgDict["mtu"] as? NSNumber)?.intValue ?? 1400
        let enableIPv6 = (cfgDict["enable_ipv6"] as? NSNumber)?.boolValue ?? true
        let includeAllNetworks = (cfgDict["include_all_networks"] as? NSNumber)?.boolValue ?? false

        // 1) Set up packet bridge & XoCoreClient (zero SQLite, zero YAML parsing here!).
        let bridgeSlot = OSAllocatedUnfairLock<PacketBridge?>(initialState: nil)
        let client = XoCoreClient { batch in
            bridgeSlot.withLock { $0 }?.writeBatch(batch) ?? 0
        }
        let createStatus = client.create()
        guard createStatus == XO_FFI_STATUS_OK else {
            completionHandler(NSError(domain: "XoTunnel", code: Int(createStatus.rawValue), userInfo: [NSLocalizedDescriptionKey: "xo_ffi_create failed"]))
            return
        }

        let bridge = PacketBridge(packetFlow: packetFlow) { datas, protos in
            client.pushPackets(datas, protocols: protos)
        }
        bridgeSlot.withLock { $0 = bridge }

        let settings = TunnelSettingsBuilder.build(
            mtu: mtu,
            ipv6Strategy: enableIPv6 ? .capture : .blockPhysicalV6,
            includeAllNetworks: includeAllNetworks
        )

        setTunnelNetworkSettings(settings) { [weak self] error in
            if let error {
                client.stopAndDestroy(reasonCode: 99, timeoutMs: 500)
                completionHandler(error)
                return
            }

            let startStatus = client.start(
                sharedDir: sharedDir,
                socketName: "xo.sock",
                manifestPath: manifestPath,
                runMode: runMode,
                mtu: UInt32(mtu),
                enableIPv6: enableIPv6,
                tokioWorkers: 1
            )
            guard startStatus == XO_FFI_STATUS_OK else {
                client.stopAndDestroy(reasonCode: 98, timeoutMs: 500)
                completionHandler(NSError(domain: "XoTunnel", code: Int(startStatus.rawValue), userInfo: [NSLocalizedDescriptionKey: "xo_ffi_start failed"]))
                return
            }

            let wd = MemoryWatchdog { level, phys, avail in
                client.onMemoryPressure(level: level, physFootprint: phys, available: avail)
            }
            wd.start()

            let observer = NetworkPathObserver { [weak self] netKind, hasV4, hasV6 in
                client.onNetworkChange(netKind: netKind, hasIPv4: hasV4, hasIPv6: hasV6)
                if !hasV4 && !hasV6 {
                    self?.reasserting = true
                } else if self?.reasserting == true {
                    self?.reasserting = false
                }
            }
            observer.start()

            bridge.start()
            self?.core = client
            self?.packetBridge = bridge
            self?.watchdog = wd
            self?.pathObserver = observer
            ExtensionLogger.info("KansoTunnel started")
            completionHandler(nil)
        }
    }

    public override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        ExtensionLogger.info("KansoTunnel stopping reason=\(reason.rawValue)")
        pathObserver?.stop()
        watchdog?.stop()
        packetBridge?.stop()
        core?.stopAndDestroy(reasonCode: UInt32(reason.rawValue), timeoutMs: 2500)
        if let path = activeNodePath {
            try? FileManager.default.removeItem(atPath: path)
            activeNodePath = nil
        }
        core = nil
        packetBridge = nil
        watchdog = nil
        pathObserver = nil
        completionHandler()
    }

    public override func handleAppMessage(
        _ messageData: Data,
        completionHandler: ((Data?) -> Void)?
    ) {
        guard let core else {
            completionHandler?(nil)
            return
        }
        AppMessageBridge.handle(client: core, messageData: messageData, completionHandler: completionHandler)
    }

    public override func sleep(completionHandler: @escaping () -> Void) {
        core?.flushStats()
        completionHandler()
    }

    public override func wake() {
        ExtensionLogger.info("KansoTunnel woke from sleep")
    }
}
