//! Khởi động lại máy chủ.
//!
//! Gọi thẳng `InitiateSystemShutdownExW` thay vì chạy `shutdown.exe`: không
//! có tiến trình con, lỗi trả về ngay tại chỗ, và mã lý do được ghi đúng vào
//! Event Log để lần khởi động lại này không bị xem là sự cố ngoài ý muốn.

use crate::error::{CoreError, Result};
use crate::privilege;
use crate::winstr::wide;
use windows::core::PCWSTR;
use windows::Win32::Security::SE_SHUTDOWN_NAME;
use windows::Win32::System::Shutdown::{
    InitiateSystemShutdownExW, SHTDN_REASON_FLAG_PLANNED, SHTDN_REASON_MAJOR_OPERATINGSYSTEM,
    SHTDN_REASON_MINOR_MAINTENANCE,
};

/// Khoảng chờ trước khi máy thật sự khởi động lại.
///
/// Khác 0 có chủ đích: người dùng còn kịp hủy bằng `shutdown /a`, và các dịch
/// vụ có thời gian ghi dữ liệu xuống đĩa.
const DELAY_SECS: u32 = 15;

/// Hẹn khởi động lại máy. Trả về câu mô tả để hiển thị.
pub fn reboot() -> Result<String> {
    privilege::require_admin()?;
    // Administrator có sẵn đặc quyền này nhưng Windows để ở trạng thái tắt.
    privilege::enable(SE_SHUTDOWN_NAME)?;

    let message = wide("VPS Manager: máy chủ sẽ khởi động lại theo yêu cầu quản trị.");

    unsafe {
        InitiateSystemShutdownExW(
            PCWSTR::null(),
            PCWSTR(message.as_ptr()),
            DELAY_SECS,
            false, // không ép đóng ứng dụng đang có dữ liệu chưa lưu
            true,  // khởi động lại, không tắt hẳn
            SHTDN_REASON_MAJOR_OPERATINGSYSTEM
                | SHTDN_REASON_MINOR_MAINTENANCE
                | SHTDN_REASON_FLAG_PLANNED,
        )
    }
    .map_err(|e| CoreError::other(format!("không hẹn được lệnh khởi động lại ({e})")))?;

    Ok(format!("máy chủ sẽ khởi động lại sau {DELAY_SECS} giây"))
}

/// Hủy lệnh khởi động lại đang chờ.
pub fn cancel() -> Result<String> {
    privilege::require_admin()?;
    privilege::enable(SE_SHUTDOWN_NAME)?;
    unsafe { windows::Win32::System::Shutdown::AbortSystemShutdownW(PCWSTR::null()) }
        .map_err(|_| CoreError::other("không có lệnh khởi động lại nào đang chờ"))?;
    Ok("đã hủy lệnh khởi động lại".to_string())
}
