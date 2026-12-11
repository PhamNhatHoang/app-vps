//! Quyền hạn của tiến trình.
//!
//! Hai việc khác nhau, hay bị lẫn lộn:
//! - `is_elevated()` — tiến trình có đang chạy nâng quyền không.
//! - `enable()` — bật một đặc quyền ĐÃ có trong token nhưng đang tắt.
//!
//! Windows cấp sẵn `SeShutdownPrivilege` cho Administrator nhưng để ở trạng
//! thái tắt; không bật trước thì `InitiateSystemShutdownExW` trả về
//! `ERROR_ACCESS_DENIED` dù tiến trình đã là admin.

use crate::error::{CoreError, Result};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE, LUID};
use windows::Win32::Security::{
    AdjustTokenPrivileges, GetTokenInformation, LookupPrivilegeValueW, TokenElevation,
    LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_ELEVATION,
    TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// RAII cho handle token: đóng kể cả khi hàm thoát sớm vì lỗi.
struct Token(HANDLE);

impl Drop for Token {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

fn open_token(access: windows::Win32::Security::TOKEN_ACCESS_MASK) -> Result<Token> {
    let mut handle = HANDLE::default();
    unsafe {
        OpenProcessToken(GetCurrentProcess(), access, &mut handle)?;
    }
    Ok(Token(handle))
}

/// Tiến trình có đang chạy với quyền Administrator đầy đủ không.
///
/// Dùng `TokenElevation` chứ không kiểm tra tư cách thành viên nhóm
/// Administrators: khi UAC bật, tài khoản admin chạy bằng token đã lọc vẫn
/// thuộc nhóm đó nhưng không thực sự có quyền.
pub fn is_elevated() -> bool {
    let Ok(token) = open_token(TOKEN_QUERY) else {
        return false;
    };
    let mut elevation = TOKEN_ELEVATION::default();
    let mut size = 0u32;
    let ok = unsafe {
        GetTokenInformation(
            token.0,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut core::ffi::c_void),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut size,
        )
    };
    ok.is_ok() && elevation.TokenIsElevated != 0
}

/// Bật một đặc quyền trong token của tiến trình hiện tại.
///
/// `AdjustTokenPrivileges` trả về thành công ngay cả khi KHÔNG bật được
/// (đặc quyền không có trong token) — phải đọc `GetLastError` mới biết. Đây
/// là cái bẫy khiến nhiều đoạn mã tưởng đã có quyền rồi thất bại ở bước sau.
pub fn enable(name: PCWSTR) -> Result<()> {
    let token = open_token(TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY)?;

    let mut luid = LUID::default();
    unsafe {
        LookupPrivilegeValueW(PCWSTR::null(), name, &mut luid)?;
    }

    let privileges = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: luid,
            Attributes: SE_PRIVILEGE_ENABLED,
        }],
    };

    unsafe {
        AdjustTokenPrivileges(
            token.0,
            false,
            Some(&privileges),
            std::mem::size_of::<TOKEN_PRIVILEGES>() as u32,
            None,
            None,
        )?;
    }

    // ERROR_NOT_ALL_ASSIGNED (1300) ẩn sau một kết quả "thành công".
    let last = unsafe { windows::Win32::Foundation::GetLastError() };
    if last.0 == 1300 {
        return Err(CoreError::NeedAdmin);
    }
    Ok(())
}

/// Lỗi chuẩn khi thao tác đòi quyền admin mà tiến trình không có.
pub fn require_admin() -> Result<()> {
    if is_elevated() {
        Ok(())
    } else {
        Err(CoreError::NeedAdmin)
    }
}
