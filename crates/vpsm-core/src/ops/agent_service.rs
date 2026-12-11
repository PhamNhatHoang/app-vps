//! Cài và gỡ dịch vụ nền của chính chương trình này.
//!
//! Tách khỏi [`crate::ops::service`] vì hai việc khác hẳn nhau: module kia
//! điều khiển dịch vụ có sẵn của Windows (bật/tắt SysMain…), còn ở đây là
//! tạo mới và xoá một dịch vụ của riêng chương trình.
//!
//! # Vì sao phải là dịch vụ
//!
//! Giao diện chạy trong phiên đăng nhập, nên nó biến mất đúng lúc cần canh
//! nhất: khi chưa ai đăng nhập. Duyệt đăng nhập phải gác được một máy vừa khởi
//! động lại và chưa có ai vào — việc đó chỉ dịch vụ chạy dưới SYSTEM mới
//! làm được.
//!
//! # Tự chạy lại khi chết
//!
//! Dịch vụ chết mà cổng RDP đang khoá thì không còn ai mở được. Vì vậy dịch
//! vụ được đặt sẵn hành động khôi phục: Windows tự khởi động lại nó sau 10
//! giây, cho cả ba lần hỏng đầu tiên.

use crate::error::{CoreError, Result};
use crate::privilege;
use crate::winstr::wide;
use windows::core::PCWSTR;
use windows::Win32::System::Services::{
    ChangeServiceConfig2W, CloseServiceHandle, CreateServiceW, DeleteService, OpenSCManagerW,
    SC_ACTION, SC_ACTION_RESTART, SC_HANDLE, SC_MANAGER_CREATE_SERVICE, SERVICE_ALL_ACCESS,
    SERVICE_AUTO_START, SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_ERROR_NORMAL,
    SERVICE_FAILURE_ACTIONSW, SERVICE_WIN32_OWN_PROCESS,
};

/// Tên kỹ thuật của dịch vụ trong Service Control Manager.
pub const NAME: &str = "VPSManagerAgent";

/// Tên hiển thị trong services.msc.
pub const DISPLAY: &str = "VPS Manager Agent";

/// Tên tệp của chương trình nền, nằm cạnh tệp giao diện.
pub const EXE: &str = "vpsm-agent.exe";

struct ScHandle(SC_HANDLE);

impl Drop for ScHandle {
    fn drop(&mut self) {
        if !self.0 .0.is_null() {
            unsafe {
                let _ = CloseServiceHandle(self.0);
            }
        }
    }
}

/// Đường dẫn chương trình nền, suy ra từ chỗ tệp đang chạy.
///
/// Không tra `PATH` và không đoán thư mục cài đặt: dịch vụ chạy một tệp sai
/// là một lỗ hổng, không phải một bất tiện.
pub fn exe_path() -> Result<std::path::PathBuf> {
    let current = std::env::current_exe()
        .map_err(|e| CoreError::other(format!("không biết chương trình đang chạy ở đâu: {e}")))?;
    let dir = current
        .parent()
        .ok_or_else(|| CoreError::other("không tìm được thư mục chương trình"))?;
    let exe = dir.join(EXE);
    if !exe.exists() {
        return Err(CoreError::other(format!(
            "thiếu tệp {} trong {}",
            EXE,
            dir.display()
        )));
    }
    Ok(exe)
}

/// Dịch vụ đã được cài chưa.
pub fn installed() -> bool {
    super::service::query_optional(NAME).is_some()
}

/// Dịch vụ có đang chạy không.
pub fn running() -> bool {
    super::service::query_optional(NAME).is_some_and(|s| s.running)
}

/// Cài dịch vụ và bật chạy cùng Windows.
///
/// Gọi lại khi đã cài rồi thì không coi là lỗi: người dùng bấm hai lần, hoặc
/// bản cũ còn sót, đều nên dẫn tới cùng một kết quả.
pub fn install() -> Result<String> {
    privilege::require_admin()?;

    if installed() {
        return Ok(format!("dịch vụ {DISPLAY} vốn đã được cài"));
    }

    let exe = exe_path()?;
    // Dấu nháy kép quanh đường dẫn: thiếu nó thì một thư mục có khoảng
    // trắng sẽ biến phần sau thành tham số, và Windows chạy nhầm tệp.
    let command = format!("\"{}\" --service", exe.display());

    let manager = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CREATE_SERVICE) }
        .map(ScHandle)
        .map_err(|_| CoreError::other("không mở được Service Control Manager để cài dịch vụ"))?;

    let w_name = wide(NAME);
    let w_display = wide(DISPLAY);
    let w_command = wide(&command);

    let service = unsafe {
        CreateServiceW(
            manager.0,
            PCWSTR(w_name.as_ptr()),
            PCWSTR(w_display.as_ptr()),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            PCWSTR(w_command.as_ptr()),
            PCWSTR::null(),
            None,
            PCWSTR::null(),
            // Tài khoản rỗng nghĩa là LocalSystem: cần quyền đó để sửa
            // tường lửa và đọc Security log.
            PCWSTR::null(),
            PCWSTR::null(),
        )
    }
    .map(ScHandle)
    .map_err(|e| CoreError::other(format!("không tạo được dịch vụ {DISPLAY}: {e}")))?;

    set_restart_on_failure(&service);

    super::service::start(NAME)?;
    Ok(format!("đã cài và chạy dịch vụ {DISPLAY}"))
}

/// Dừng và gỡ dịch vụ.
///
/// Dừng trước khi xoá: dịch vụ đang chạy mà bị xoá thì Windows chỉ đánh dấu
/// "sẽ xoá" và nó vẫn sống tới lần khởi động sau — trạng thái nửa vời khó
/// hiểu nhất với người dùng.
pub fn uninstall() -> Result<String> {
    privilege::require_admin()?;

    if !installed() {
        return Ok(format!("dịch vụ {DISPLAY} vốn chưa được cài"));
    }

    if running() {
        // Dừng thất bại vẫn đi tiếp: xoá được vẫn hơn là kẹt lại.
        let _ = super::service::stop(NAME);
    }

    let manager = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CREATE_SERVICE) }
        .map(ScHandle)
        .map_err(|_| CoreError::other("không mở được Service Control Manager để gỡ dịch vụ"))?;

    let w_name = wide(NAME);
    let service = unsafe {
        windows::Win32::System::Services::OpenServiceW(
            manager.0,
            PCWSTR(w_name.as_ptr()),
            // DELETE của Win32: quyền duy nhất cần để xoá một dịch vụ.
            0x0001_0000,
        )
    }
    .map(ScHandle)
    .map_err(|e| CoreError::other(format!("không mở được dịch vụ để gỡ: {e}")))?;

    unsafe { DeleteService(service.0) }
        .map_err(|e| CoreError::other(format!("không gỡ được dịch vụ {DISPLAY}: {e}")))?;

    Ok(format!("đã gỡ dịch vụ {DISPLAY}"))
}

/// Đặt Windows tự khởi động lại dịch vụ khi nó hỏng.
///
/// Thất bại ở đây không hủy việc cài: dịch vụ vẫn chạy, chỉ là không tự hồi
/// phục. Báo lỗi và bắt người dùng cài lại từ đầu vì một tuỳ chọn phụ thì
/// thiệt hơn.
fn set_restart_on_failure(service: &ScHandle) {
    let mut actions = [
        SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: 10_000,
        },
        SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: 10_000,
        },
        SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: 10_000,
        },
    ];
    let failure = SERVICE_FAILURE_ACTIONSW {
        // Một ngày không hỏng thì quên các lần hỏng cũ đi.
        dwResetPeriod: 86_400,
        lpRebootMsg: windows::core::PWSTR::null(),
        lpCommand: windows::core::PWSTR::null(),
        cActions: actions.len() as u32,
        lpsaActions: actions.as_mut_ptr(),
    };

    let _ = unsafe {
        ChangeServiceConfig2W(
            service.0,
            SERVICE_CONFIG_FAILURE_ACTIONS,
            Some(&failure as *const _ as *const core::ffi::c_void),
        )
    };
}
