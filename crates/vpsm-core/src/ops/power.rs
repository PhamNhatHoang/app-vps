//! Sơ đồ nguồn điện — "Tối ưu CPU".
//!
//! Windows Server và các bản Windows client đặt trên VPS thường chạy sơ đồ
//! "Balanced". Sơ đồ này hạ xung nhịp khi tải thấp, khiến mọi thao tác tương
//! tác qua RDP có thêm độ trễ ở nhịp đầu. Trên máy ảo thì việc tiết kiệm điện
//! vốn không thuộc quyền của máy khách, nên đổi sang "High performance" là
//! thay đổi đúng và có thể đảo ngược.
//!
//! Dùng `PowerSetActiveScheme` thay vì `powercfg.exe`: không có tiến trình
//! con, và kết quả trả về phản ánh đúng thao tác có thành công hay không.

use crate::error::{CoreError, Result};
use windows::core::GUID;
use windows::Win32::System::Power::{PowerGetActiveScheme, PowerSetActiveScheme};

/// GUID do Windows định nghĩa sẵn, giống nhau trên mọi máy.
pub const BALANCED: GUID = GUID::from_u128(0x381b4222_f694_41f0_9685_ff5bb260df2e);
pub const HIGH_PERFORMANCE: GUID = GUID::from_u128(0x8c5e7fda_e8bf_4a96_9a85_a6e23a8c635c);

pub fn scheme_name(guid: &GUID) -> &'static str {
    if *guid == HIGH_PERFORMANCE {
        "Hiệu năng cao"
    } else if *guid == BALANCED {
        "Cân bằng"
    } else {
        "Tùy chỉnh"
    }
}

/// Sơ đồ nguồn đang hoạt động.
pub fn active_scheme() -> Result<GUID> {
    let mut ptr: *mut GUID = std::ptr::null_mut();
    let status = unsafe { PowerGetActiveScheme(None, &mut ptr) };
    if status.is_err() || ptr.is_null() {
        return Err(CoreError::other("Không đọc được sơ đồ nguồn đang dùng"));
    }
    // Buffer do Windows cấp phát bằng LocalAlloc; phải trả lại.
    let guid = unsafe { *ptr };
    unsafe {
        let _ = windows::Win32::Foundation::LocalFree(Some(
            windows::Win32::Foundation::HLOCAL(ptr as *mut core::ffi::c_void),
        ));
    }
    Ok(guid)
}

fn set_scheme(guid: GUID) -> Result<()> {
    let status = unsafe { PowerSetActiveScheme(None, Some(&guid)) };
    if status.is_err() {
        return Err(CoreError::NeedAdmin);
    }
    Ok(())
}

/// Chuyển sang sơ đồ hiệu năng cao. Báo rõ khi vốn đã ở sơ đồ đó.
pub fn use_high_performance() -> Result<String> {
    let current = active_scheme()?;
    if current == HIGH_PERFORMANCE {
        return Ok("đã ở sơ đồ Hiệu năng cao".to_string());
    }
    set_scheme(HIGH_PERFORMANCE)?;
    Ok(format!(
        "chuyển sơ đồ nguồn {} → Hiệu năng cao",
        scheme_name(&current)
    ))
}

/// Trả về sơ đồ cân bằng — để người dùng hoàn tác được.
pub fn use_balanced() -> Result<String> {
    let current = active_scheme()?;
    if current == BALANCED {
        return Ok("đã ở sơ đồ Cân bằng".to_string());
    }
    set_scheme(BALANCED)?;
    Ok("chuyển sơ đồ nguồn về Cân bằng".to_string())
}
