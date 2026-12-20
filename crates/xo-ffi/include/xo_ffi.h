/* Auto-checked by scripts/build_ios_xcframework.sh against cbindgen 0.29.4. */
/* Do not include internal Rust types; all symbols prefixed xo_ffi_* / XoFfi*. */

#ifndef XO_FFI_H
#define XO_FFI_H

#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

#define XO_FFI_ABI_VERSION 1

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

typedef enum XoFfiPressureLevel {
    XO_FFI_PRESSURE_LEVEL_NORMAL = 0,
    XO_FFI_PRESSURE_LEVEL_WARN = 1,
    XO_FFI_PRESSURE_LEVEL_CRITICAL = 2,
} XoFfiPressureLevel;

typedef enum XoFfiNotifyKind {
    XO_FFI_NOTIFY_KIND_STATE_CHANGED = 1,
    XO_FFI_NOTIFY_KIND_STATS_READY = 2,
    XO_FFI_NOTIFY_KIND_RELOAD_DONE = 3,
    XO_FFI_NOTIFY_KIND_WARNING = 4,
} XoFfiNotifyKind;

typedef struct XoFfiHandle XoFfiHandle;

typedef struct XoFfiBytes {
    const uint8_t *ptr;
    size_t len;
} XoFfiBytes;

typedef struct XoFfiOwnedBytes {
    uint8_t *ptr;
    size_t len;
    size_t cap;
} XoFfiOwnedBytes;

typedef struct XoFfiPacketView {
    uint8_t proto_family;
    const uint8_t *data;
    size_t len;
} XoFfiPacketView;

typedef struct XoFfiMemInfo {
    uint64_t phys_footprint_bytes;
    uint64_t available_bytes;
} XoFfiMemInfo;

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

typedef struct XoFfiStartConfig {
    const uint8_t *shared_dir_ptr;
    size_t shared_dir_len;
    const uint8_t *socket_name_ptr;
    size_t socket_name_len;
    const uint8_t *manifest_path_ptr;
    size_t manifest_path_len;
    uint8_t run_mode;
    uint32_t mtu;
    bool enable_ipv6;
    uint8_t tokio_workers;
    uint64_t warn_mem_bytes;
    uint64_t critical_mem_bytes;
    uint64_t min_reload_headroom_bytes;
} XoFfiStartConfig;

typedef struct XoFfiCallbacks {
    void *user_ctx;
    size_t (*write_packets)(void *ctx, const struct XoFfiPacketView *packets, size_t count);
    bool (*query_memory)(void *ctx, struct XoFfiMemInfo *out);
    void (*post_notify)(void *ctx, uint32_t event_kind);
    void (*on_fatal_error)(void *ctx, int32_t status, struct XoFfiBytes msg);
    void (*on_log)(void *ctx, uint8_t level, struct XoFfiBytes target, struct XoFfiBytes msg);
} XoFfiCallbacks;

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

uint32_t xo_ffi_abi_version(void);

enum XoFfiStatus xo_ffi_create(const struct XoFfiCallbacks *cbs,
                               struct XoFfiHandle **out_handle);

enum XoFfiStatus xo_ffi_start(struct XoFfiHandle *handle,
                              const struct XoFfiStartConfig *cfg);

enum XoFfiStatus xo_ffi_push_packets(struct XoFfiHandle *handle,
                                     const struct XoFfiPacketView *pkts,
                                     size_t count,
                                     size_t *out_accepted);

enum XoFfiStatus xo_ffi_on_memory_pressure(struct XoFfiHandle *handle,
                                           uint32_t level,
                                           uint64_t phys_footprint,
                                           uint64_t available_bytes);

enum XoFfiStatus xo_ffi_on_network_change(struct XoFfiHandle *handle,
                                          uint8_t net_kind,
                                          bool has_ipv4,
                                          bool has_ipv6);

enum XoFfiStatus xo_ffi_handle_app_message(struct XoFfiHandle *handle,
                                           const uint8_t *req,
                                           size_t req_len,
                                           struct XoFfiOwnedBytes *out_resp);

enum XoFfiStatus xo_ffi_flush_stats(struct XoFfiHandle *handle);

enum XoFfiStatus xo_ffi_get_mem_stats(struct XoFfiHandle *handle,
                                      struct XoFfiRuntimeStats *out_stats);

enum XoFfiStatus xo_ffi_stop(struct XoFfiHandle *handle,
                             uint32_t reason_code,
                             uint32_t timeout_ms);

void xo_ffi_free_bytes(struct XoFfiOwnedBytes buf);

void xo_ffi_destroy(struct XoFfiHandle *handle);

#ifdef __cplusplus
} /* extern "C" */
#endif /* __cplusplus */

#endif /* XO_FFI_H */
