//! Đồng bộ đồng hồ hệ thống.
//!
//! Đồng hồ máy ảo trôi nhanh hơn máy thật vì CPU bị chia sẻ. Lệch giờ làm
//! hỏng xác thực TLS và khiến nhật ký bảo mật không còn đối chiếu được, nên
//! đây là thao tác đáng có ở nút bấm.
//!
//! Trình tự bắt buộc: dịch vụ `W32Time` trên nhiều bản Windows đặt ở chế độ
//! thủ công và đang dừng. Gọi `w32tm /resync` khi dịch vụ chưa chạy luôn trả
//! về lỗi 0x80070426 — bật dịch vụ trước là phần việc không thể bỏ.

use crate::error::{CoreError, Result};
use crate::privilege;
use crate::proc;
use crate::winstr::wide;
use std::time::{Duration, Instant};
use windows::core::PCWSTR;
use windows::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, StartServiceW, SC_HANDLE,
    SC_MANAGER_CONNECT, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START, SERVICE_STATUS,
};

const SERVICE_NAME: &str = "W32Time";
const START_TIMEOUT: Duration = Duration::from_secs(15);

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

/// Bật dịch vụ Windows Time nếu đang dừng, rồi chờ tới khi chạy.
fn ensure_time_service() -> Result<()> {
    let manager = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }
        .map(ScHandle)
        .map_err(|_| CoreError::NeedAdmin)?;

    let name = wide(SERVICE_NAME);
    let service = unsafe {
        OpenServiceW(
            manager.0,
            PCWSTR(name.as_ptr()),
            SERVICE_START | SERVICE_QUERY_STATUS,
        )
    }
    .map(ScHandle)
    .map_err(|_| CoreError::other("Không mở được dịch vụ Windows Time"))?;

    if service_running(&service)? {
        return Ok(());
    }

    unsafe { StartServiceW(service.0, None) }.map_err(|e| {
        // 1056 = dịch vụ đã đang khởi động do tiến trình khác yêu cầu.
        if e.code().0 as u32 & 0xFFFF == 1056 {
            CoreError::other("")
        } else {
            CoreError::other("Không khởi động được dịch vụ Windows Time")
        }
    })?;

    let deadline = Instant::now() + START_TIMEOUT;
    while Instant::now() < deadline {
        if service_running(&service)? {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    Err(CoreError::other("Dịch vụ Windows Time không khởi động kịp"))
}

fn service_running(service: &ScHandle) -> Result<bool> {
    let mut status = SERVICE_STATUS::default();
    unsafe { QueryServiceStatus(service.0, &mut status) }
        .map_err(|_| CoreError::other("Không đọc được trạng thái dịch vụ Windows Time"))?;
    Ok(status.dwCurrentState == SERVICE_RUNNING)
}

/// Đồng bộ lại đồng hồ với nguồn thời gian đã cấu hình.
///
/// Trả về câu mô tả độ lệch nếu đo được, để người dùng thấy thao tác có tác
/// dụng thật chứ không chỉ "thành công".
pub fn resync() -> Result<String> {
    privilege::require_admin()?;
    ensure_time_service()?;

    let before = offset_text();
    proc::run_system32("w32tm.exe", &["/resync", "/force"])?;

    match before {
        Some(offset) => Ok(format!("đồng hồ đã khớp lại (lệch trước đó {offset})")),
        None => Ok("đồng hồ đã khớp lại".to_string()),
    }
}

/// Độ lệch so với nguồn thời gian, đọc trước khi đồng bộ.
///
/// Chỉ dùng để hiển thị nên thất bại không phải lỗi — trả về `None`.
fn offset_text() -> Option<String> {
    let out = proc::run_system32(
        "w32tm.exe",
        &[
            "/stripchart",
            "/computer:time.windows.com",
            "/samples:1",
            "/dataonly",
        ],
    )
    .ok()?;
    // Dòng dữ liệu có dạng `09:48:26, +00.0123456s`
    let line = out.lines().find(|l| l.contains('s') && l.contains(','))?;
    let offset = line.split(',').nth(1)?.trim();
    if offset.is_empty() || offset.starts_with("error") {
        return None;
    }
    Some(offset.to_string())
}
