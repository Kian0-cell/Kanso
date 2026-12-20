/* Auto-checked by scripts/build_ios_xcframework.sh against cbindgen 0.29.4. */
/* Do not include internal Rust types; all symbols prefixed xo_ffi_* / XoFfi*. */

#ifndef XO_FFI_H
#define XO_FFI_H

#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>

/*
 Current C ABI version checked by Swift immediately before `xo_ffi_create`.
 */
#define XO_FFI_ABI_VERSION 1

/*
 Bounded uplink channel capacity tuned for iOS ~50 MiB footprint.
 */
#define XO_FFI_RX_QUEUE_CAP 256

/*
 Maximum packets packed into a single `write_packets` callback invocation.
 */
#define XO_FFI_TX_BATCH_MAX 32

/*
 Maximum response payload returned over `handleAppMessage` (`16 KiB`).
 */
#define XO_APP_MESSAGE_MAX_RESP (16 * 1024)

/*
 Status code returned across every `xo_ffi_*` entry point.
 */
typedef enum XoFfiStatus {
    XO_FFI_STATUS_OK = 0,
    XO_FFI_STATUS_ERR_NULL_PTR = 1,
    XO_FFI_STATUS_ERR_INVALID_UTF8 = 2,
    XO_FFI_STATUS_ERR_INVALID_ARG = 3,
    XO_FFI_STATUS_ERR_INVALID_STATE = 4,
    XO_FFI_STATUS_ERR_ALREADY_RUNNING = 5,
    XO_FFI_STATUS_ERR_NOT_RUNNING = 6,
    XO_FFI_STATUS_ERR_SOCKET_PATH_TOO_LONG = 7,
    XO_FFI_STATUS_ERR_MEM_BUDGET_LOW = 8,
    XO_FFI_STATUS_ERR_RUNTIME_CORRUPT = 9,
    XO_FFI_STATUS_ERR_IO = 10,
    XO_FFI_STATUS_ERR_INTERNAL = 11,
    XO_FFI_STATUS_ERR_PANIC = 12,
} XoFfiStatus;

/*
 Memory pressure level exchanged with `MemoryWatchdog.swift`.
 */
typedef enum XoFfiPressureLevel {
    XO_FFI_PRESSURE_LEVEL_NORMAL = 0,
    XO_FFI_PRESSURE_LEVEL_WARN = 1,
    XO_FFI_PRESSURE_LEVEL_CRITICAL = 2,
} XoFfiPressureLevel;

/*
 Payload-free Darwin notification kinds forwarded to `CFNotificationCenterGetDarwinNotifyCenter`.
 */
typedef enum XoFfiNotifyKind {
    XO_FFI_NOTIFY_KIND_STATE_CHANGED = 1,
    XO_FFI_NOTIFY_KIND_STATS_READY = 2,
    XO_FFI_NOTIFY_KIND_RELOAD_DONE = 3,
    XO_FFI_NOTIFY_KIND_WARNING = 4,
} XoFfiNotifyKind;

/*
 Opaque C handle type (`XoFfiHandle*`).
 */
typedef struct XoFfiHandle XoFfiHandle;

/*
 Single L3 IP packet view crossing the FFI boundary.

 `proto_family` uses abstract values `4` (IPv4) or `6` (IPv6) so Darwin's
 `AF_INET6 == 30` vs Linux `10` mismatch can never leak across the ABI.
 */
typedef struct XoFfiPacketView {
    uint8_t proto_family;
    const uint8_t *data;
    uintptr_t len;
} XoFfiPacketView;

/*
 Memory telemetry snapshot reported by Swift (`os_proc_available_memory` + `phys_footprint`).
 */
typedef struct XoFfiMemInfo {
    uint64_t phys_footprint_bytes;
    uint64_t available_bytes;
} XoFfiMemInfo;

/*
 Borrowed byte view valid **only** until the invoking C callback returns.
 */
typedef struct XoFfiBytes {
    const uint8_t *ptr;
    uintptr_t len;
} XoFfiBytes;

/*
 Host callback table supplied by Swift `XoCoreClient`.

 Caller guarantees `user_ctx` remains alive until `xo_ffi_destroy` returns and
 every callback is thread-safe and non-blocking.
 */
typedef struct XoFfiCallbacks {
    void *user_ctx;
    uintptr_t (*write_packets)(void *ctx, const struct XoFfiPacketView *packets, uintptr_t count);
    bool (*query_memory)(void *ctx, struct XoFfiMemInfo *out);
    void (*post_notify)(void *ctx, uint32_t event_kind);
    void (*on_fatal_error)(void *ctx, int32_t status, struct XoFfiBytes msg);
    void (*on_log)(void *ctx, uint8_t level, struct XoFfiBytes target, struct XoFfiBytes msg);
} XoFfiCallbacks;

/*
 Launch configuration passed into `xo_ffi_start`.
 */
typedef struct XoFfiStartConfig {
    const uint8_t *shared_dir_ptr;
    uintptr_t shared_dir_len;
    const uint8_t *socket_name_ptr;
    uintptr_t socket_name_len;
    const uint8_t *manifest_path_ptr;
    uintptr_t manifest_path_len;
    uint8_t run_mode;
    uint32_t mtu;
    bool enable_ipv6;
    uint8_t tokio_workers;
    uint64_t warn_mem_bytes;
    uint64_t critical_mem_bytes;
    uint64_t min_reload_headroom_bytes;
} XoFfiStartConfig;

/*
 Owned byte buffer allocated by Rust and **must** be released via `xo_ffi_free_bytes`.
 */
typedef struct XoFfiOwnedBytes {
    uint8_t *ptr;
    uintptr_t len;
    uintptr_t cap;
} XoFfiOwnedBytes;

/*
 Runtime counters returned by `xo_ffi_get_mem_stats`.
 */
typedef struct XoFfiRuntimeStats {
    uint64_t active_gen;
    uint32_t active_conns;
    uint32_t udp_sessions;
    uint64_t rx_packets;
    uint64_t tx_packets;
    uint64_t rx_dropped_backpressure;
    uint64_t tx_dropped_enobufs;
    uint32_t pressure_level;
} XoFfiRuntimeStats;

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

/*
 Return compiled C ABI version (`XO_FFI_ABI_VERSION`).
 */
uint32_t xo_ffi_abi_version(void);

/*
 Allocate a new stopped `XoFfiHandle`.

 # Safety
 `cbs` and `out_handle` must be valid, properly aligned, non-null pointers.
 */
enum XoFfiStatus xo_ffi_create(const struct XoFfiCallbacks *cbs, struct XoFfiHandle **out_handle);

/*
 Start the embedded `Xo` tunnel runtime (`ios-low-mem` defaults).

 # Safety
 `handle` and `cfg` must be valid non-null pointers; slice pointers inside `cfg`
 must remain readable for the duration of this call.
 */
enum XoFfiStatus xo_ffi_start(struct XoFfiHandle *handle, const struct XoFfiStartConfig *cfg);

/*
 Push a batch of raw IPv4/IPv6 packets from Swift `readPackets` without blocking.

 # Safety
 `handle` and `out_accepted` must be valid non-null pointers; `pkts` (when `count > 0`)
 must point to `count` initialized `XoFfiPacketView` elements.
 */
enum XoFfiStatus xo_ffi_push_packets(struct XoFfiHandle *handle,
                                     const struct XoFfiPacketView *pkts,
                                     uintptr_t count,
                                     uintptr_t *out_accepted);

/*
 Forward memory pressure reading or OS warning into the Watchdog state machine.

 # Safety
 `handle` must be a valid non-null pointer.
 */
enum XoFfiStatus xo_ffi_on_memory_pressure(struct XoFfiHandle *handle,
                                           uint32_t level,
                                           uint64_t phys_footprint,
                                           uint64_t available_bytes);

/*
 Notify the runtime of a Wi-Fi/cellular/offline interface transition.

 # Safety
 `handle` must be a valid non-null pointer.
 */
enum XoFfiStatus xo_ffi_on_network_change(struct XoFfiHandle *handle,
                                          uint8_t net_kind,
                                          bool has_ipv4,
                                          bool has_ipv6);

/*
 Handle a lightweight `postcard` command arriving via `handleAppMessage`.

 # Safety
 `handle` and `out_resp` must be non-null; caller must release `out_resp` via `xo_ffi_free_bytes`.
 */
enum XoFfiStatus xo_ffi_handle_app_message(struct XoFfiHandle *handle,
                                           const uint8_t *req,
                                           uintptr_t req_len,
                                           struct XoFfiOwnedBytes *out_resp);

/*
 Flush pending traffic delta counters atomically to `shared_dir/xo-stat-*.bin`.

 # Safety
 `handle` must be a valid non-null pointer.
 */
enum XoFfiStatus xo_ffi_flush_stats(struct XoFfiHandle *handle);

/*
 Read runtime counters and memory pressure state.

 # Safety
 `handle` and `out_stats` must be valid non-null pointers.
 */
enum XoFfiStatus xo_ffi_get_mem_stats(struct XoFfiHandle *handle,
                                      struct XoFfiRuntimeStats *out_stats);

/*
 Idempotently stop the runtime with a bounded shutdown timeout.

 # Safety
 `handle` must be a valid non-null pointer.
 */
enum XoFfiStatus xo_ffi_stop(struct XoFfiHandle *handle, uint32_t reason_code, uint32_t timeout_ms);

/*
 Release a buffer previously returned by `xo_ffi_handle_app_message`.

 # Safety
 `buf` must have come from `XoFfiOwnedBytes::from_vec` and be freed at most once.
 */
void xo_ffi_free_bytes(struct XoFfiOwnedBytes buf);

/*
 Stop (if still running) and destroy an `XoFfiHandle`.

 # Safety
 `handle` must have been returned by `xo_ffi_create` and must not be used after return.
 */
void xo_ffi_destroy(struct XoFfiHandle *handle);

#ifdef __cplusplus
} // extern "C"
#endif // __cplusplus

#endif /* XO_FFI_H */
