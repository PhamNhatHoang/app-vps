//! Nối chương trình vào Service Control Manager của Windows.
//!
//! Phần này chỉ làm đúng một việc: dịch các lệnh của Windows (chạy, dừng,
//! máy đang tắt) thành một lá cờ cho [`crate::worker`]. Mọi logic nằm ở đó.
//!
//! Windows đòi dịch vụ báo trạng thái đều đặn, và giết tiến trình nếu nó im
//! quá lâu khi được bảo dừng — nên lá cờ dừng phải được kiểm tra thường
//! xuyên, và vòng lặp chính ngủ theo nhịp ngắn.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::sync::OnceLock;

use windows::core::PCWSTR;
use windows::Win32::System::Services::{
    RegisterServiceCtrlHandlerW, SetServiceStatus, StartServiceCtrlDispatcherW, SERVICE_ACCEPT_STOP,
    SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING,
    SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE, SERVICE_STATUS_HANDLE, SERVICE_STOPPED,
    SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
};

/// Tên phải trùng với tên lúc cài — xem `vpsm_core::ops::agent_service`.
const NAME: &str = "VPSManagerAgent";

/// Cờ dừng, dùng chung giữa bộ nhận lệnh của Windows và vòng lặp chính.
static STOP: OnceLock<Arc<AtomicBool>> = OnceLock::new();

/// Handle trạng thái, giữ dưới dạng số vì con trỏ Win32 không `Send`.
static HANDLE: AtomicUsize = AtomicUsize::new(0);

/// Giao tiến trình cho Windows điều khiển. Chỉ trả về khi dịch vụ đã dừng.
pub fn run() {
    let mut name = to_wide(NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: windows::core::PWSTR(name.as_mut_ptr()),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];

    if let Err(e) = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } {
        vpsm_core::log::error(&format!(
            "Không nối được vào Service Control Manager: {e}. \
             Chạy vpsm-agent.exe không kèm --service nếu muốn chạy thử."
        ));
    }
}

/// Windows gọi hàm này trong một luồng riêng khi dịch vụ khởi động.
extern "system" fn service_main(_argc: u32, _argv: *mut windows::core::PWSTR) {
    let name = to_wide(NAME);
    let handle = match unsafe { RegisterServiceCtrlHandlerW(PCWSTR(name.as_ptr()), Some(on_control)) }
    {
        Ok(h) => h,
        Err(e) => {
            vpsm_core::log::error(&format!("Không đăng ký được bộ nhận lệnh dịch vụ: {e}"));
            return;
        }
    };
    HANDLE.store(handle.0 as usize, Ordering::Relaxed);

    report(SERVICE_START_PENDING, 3_000);

    let stop = STOP.get_or_init(|| Arc::new(AtomicBool::new(false))).clone();
    stop.store(false, Ordering::Relaxed);

    report(SERVICE_RUNNING, 0);
    crate::worker::run(stop);

    report(SERVICE_STOPPED, 0);
}

/// Windows gọi khi có lệnh cho dịch vụ.
///
/// Hàm này phải trả về nhanh: mọi việc dài hơi đều để vòng lặp chính làm sau
/// khi thấy cờ dừng.
extern "system" fn on_control(control: u32) {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            // Tắt máy cũng phải trả tường lửa về trạng thái giao diện hiểu
            // được, nếu không thì lần bật máy sau cổng vẫn đóng mà chưa có
            // ai canh.
            report(SERVICE_STOP_PENDING, 20_000);
            if let Some(stop) = STOP.get() {
                stop.store(true, Ordering::Relaxed);
            }
        }
        _ => {}
    }
}

/// Báo trạng thái hiện tại cho Windows.
fn report(state: SERVICE_STATUS_CURRENT_STATE, hint_ms: u32) {
    let handle = HANDLE.load(Ordering::Relaxed);
    if handle == 0 {
        return;
    }

    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        // Nhận lệnh dừng kể cả khi đang khởi động, để không bao giờ kẹt lại
        // ở trạng thái không tắt được.
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP
        } else {
            0
        },
        dwWin32ExitCode: 0,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: hint_ms,
    };

    let _ = unsafe {
        SetServiceStatus(
            SERVICE_STATUS_HANDLE(handle as *mut core::ffi::c_void),
            &status,
        )
    };
}

fn to_wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}
