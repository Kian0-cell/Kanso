//! Windows SCM lifecycle management (`--install`, `--uninstall`, `--service`)
//! using `windows-service 0.8.1` with immediate `StopPending` transitions.

use xo_core::XoError;

#[cfg(windows)]
pub fn install_service() -> Result<(), XoError> {
    use std::ffi::OsString;
    use windows_service::service::{
        ServiceAccess, ServiceErrorControl, ServiceInfo, ServiceStartType, ServiceType,
    };
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

    use crate::config::{XO_SERVICE_DISPLAY_NAME, XO_SERVICE_NAME};

    let exe_path = std::env::current_exe()?;
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .map_err(|e| XoError::HelperService(format!("open SCM: {e}")))?;

    let info = ServiceInfo {
        name: OsString::from(XO_SERVICE_NAME),
        display_name: OsString::from(XO_SERVICE_DISPLAY_NAME),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::OnDemand,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe_path,
        launch_arguments: vec![OsString::from("--service")],
        dependencies: Vec::new(),
        account_name: None, // LocalSystem
        account_password: None,
    };
    let _svc = manager
        .create_service(&info, ServiceAccess::CHANGE_CONFIG | ServiceAccess::START)
        .map_err(|e| XoError::HelperService(format!("create service: {e}")))?;
    Ok(())
}

#[cfg(windows)]
pub fn uninstall_service() -> Result<(), XoError> {
    use windows_service::service::ServiceAccess;
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

    use crate::config::XO_SERVICE_NAME;

    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| XoError::HelperService(format!("open SCM: {e}")))?;
    let svc = manager
        .open_service(
            XO_SERVICE_NAME,
            ServiceAccess::STOP | ServiceAccess::DELETE | ServiceAccess::QUERY_STATUS,
        )
        .map_err(|e| XoError::HelperService(format!("open service: {e}")))?;
    let _ = svc.stop();
    svc.delete()
        .map_err(|e| XoError::HelperService(format!("delete service: {e}")))?;
    Ok(())
}

#[cfg(windows)]
pub fn run_service_dispatcher() -> Result<(), XoError> {
    use windows_service::{define_windows_service, service_dispatcher};
    use crate::config::XO_SERVICE_NAME;

    define_windows_service!(ffi_service_main, service_main);

    fn service_main(_args: Vec<std::ffi::OsString>) {
        use std::time::Duration;
        use tokio_util::sync::CancellationToken;
        use windows_service::service::{
            ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
            ServiceType,
        };
        use windows_service::service_control_handler::{self, ServiceControlHandlerResult};

        let shutdown = CancellationToken::new();
        let shut_cb = shutdown.clone();
        let status_handle = match service_control_handler::register(XO_SERVICE_NAME, move |ev| match ev {
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            ServiceControl::Stop | ServiceControl::Preshutdown => {
                shut_cb.cancel();
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::PowerEvent(_) => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }) {
            Ok(h) => h,
            Err(_) => return,
        };

        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Running,
            controls_accepted: ServiceControlAccept::STOP
                | ServiceControlAccept::PRESHUTDOWN
                | ServiceControlAccept::POWER_EVENT,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        });

        if let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
        {
            let cfg = crate::config::XoHelperConfig::default();
            let _ = rt.block_on(crate::daemon::run_daemon_loop(cfg, shutdown.clone()));
        }

        // Report StopPending immediately during teardown so SCM never flags hang.
        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::StopPending,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 1,
            wait_hint: Duration::from_secs(10),
            process_id: None,
        });

        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Stopped,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        });
    }

    service_dispatcher::start(XO_SERVICE_NAME, ffi_service_main)
        .map_err(|e| XoError::HelperService(format!("service dispatcher failed: {e}")))
}

#[cfg(not(windows))]
pub fn install_service() -> Result<(), XoError> {
    crate::platform_stub::run_windows_only_notice("SCM install")
}

#[cfg(not(windows))]
pub fn uninstall_service() -> Result<(), XoError> {
    crate::platform_stub::run_windows_only_notice("SCM uninstall")
}

#[cfg(not(windows))]
pub fn run_service_dispatcher() -> Result<(), XoError> {
    crate::platform_stub::run_windows_only_notice("SCM service")
}
