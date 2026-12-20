//! `xo-ipc` provides the ultra-lean cross-process IPC framing protocol (`postcard 1.2.0`
//! without `heapless` v0.7), prioritized single-writer scheduling with `DropOldest`
//! telemetry backpressure, atomic exchange files (`xo-stat-*.bin`, `xo-active-gen.ptr`,
//! `xo-crash-marker.json`), Darwin-safe UDS validation, and hardened Windows Named Pipes.

pub mod client;
pub mod frame;
pub mod manifest;
pub mod named_pipe;
pub mod protocol;
pub mod stat_batch;
pub mod uds;
pub mod writer;

pub use client::XoIpcClient;
pub use frame::{
    XO_IPC_HEADER_LEN, XO_IPC_MAX_CONTROL_FRAME, XO_IPC_SUBHEADER_LEN, XoIpcRawFrame, read_frame,
    write_frame,
};
pub use manifest::{
    XO_ACTIVE_GEN_PTR_FILE, XO_CRASH_MARKER_FILE, XoActiveGenPtr, XoCrashMarker,
    read_active_gen_ptr, read_crash_marker, write_active_gen_ptr, write_atomic_file,
    write_crash_marker,
};
pub use named_pipe::build_pipe_sddl;
pub use protocol::{
    XO_IOS_UDS_FILENAME, XO_IPC_PROTOCOL_VERSION, XO_WINDOWS_PIPE_DEFAULT, XoClientKind,
    XoDaemonStateSnapshot, XoIpcMessage, XoIpcReloadClosePolicy, XoIpcTimelineEvent,
    XoSystemCheckReport, XoTimelineFilter, XoTunLaunchParams,
};
pub use stat_batch::{
    XO_STAT_FORMAT_VERSION, XO_STAT_HEADER_LEN, XO_STAT_MAGIC, XoStatBatch, XoStatDeltaRow,
};
pub use uds::{XO_DARWIN_MAX_SUN_PATH_BYTES, validate_sun_path};
pub use writer::{XO_IPC_CTRL_QUEUE_CAP, XO_IPC_RT_QUEUE_CAP, XoIpcWriter};
