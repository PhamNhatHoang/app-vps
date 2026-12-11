//! Chính sách khóa tài khoản.
//!
//! Đây là lớp phòng thủ chống dò mật khẩu nằm sẵn trong Windows và không tốn
//! gì: sau N lần sai, tài khoản tự khóa trong một khoảng thời gian. Kẻ dò
//! mật khẩu không còn thử được hàng nghìn lần mỗi giờ.
//!
//! Dùng `NetUserModalsGet`/`Set` thay cho `net accounts`: bản tiền nhiệm phải
//! dò chuỗi "Lockout threshold" trong đầu ra của `net.exe` bằng regex, và
//! cách đó hỏng ngay trên máy cài ngôn ngữ khác.

use crate::error::{CoreError, Result};
use crate::privilege;
use windows::core::PCWSTR;
use windows::Win32::NetworkManagement::NetManagement::{
    NetApiBufferFree, NetUserModalsGet, NetUserModalsSet, USER_MODALS_INFO_3,
};

/// Mức khóa mặc định khi người dùng bật tính năng này.
///
/// 10 lần sai đủ rộng để người gõ nhầm mật khẩu vài lần không bị khóa, nhưng
/// đủ chặt để một đợt dò mật khẩu bị dừng gần như ngay lập tức.
pub const DEFAULT_THRESHOLD: u32 = 10;
/// Khóa trong 30 phút.
pub const DEFAULT_DURATION_MIN: u32 = 30;
/// Đếm số lần sai trong cửa sổ 30 phút.
pub const DEFAULT_WINDOW_MIN: u32 = 30;

#[derive(Debug, Clone, Copy)]
pub struct Lockout {
    /// Số lần sai trước khi khóa. `0` nghĩa là không bao giờ khóa.
    pub threshold: u32,
    /// Thời gian khóa, tính bằng phút.
    pub duration_min: u32,
    /// Cửa sổ đếm số lần sai, tính bằng phút.
    pub window_min: u32,
}

impl Lockout {
    pub fn enabled(&self) -> bool {
        self.threshold > 0
    }

    pub fn summary(&self) -> String {
        if !self.enabled() {
            return "Chưa bật — tài khoản không bao giờ bị khóa dù sai bao nhiêu lần".to_string();
        }
        format!(
            "Khóa {} phút sau {} lần sai trong {} phút",
            self.duration_min, self.threshold, self.window_min
        )
    }
}

/// Đọc chính sách hiện tại.
pub fn get() -> Result<Lockout> {
    let mut ptr: *mut u8 = std::ptr::null_mut();
    let status = unsafe { NetUserModalsGet(PCWSTR::null(), 3, &mut ptr) };
    if status != 0 || ptr.is_null() {
        return Err(CoreError::other(
            "Không đọc được chính sách khóa tài khoản",
        ));
    }

    let info = unsafe { *(ptr as *const USER_MODALS_INFO_3) };
    // Buffer do netapi32 cấp phát; phải trả lại đúng bằng hàm của nó.
    unsafe {
        let _ = NetApiBufferFree(Some(ptr as *const core::ffi::c_void));
    }

    Ok(Lockout {
        threshold: info.usrmod3_lockout_threshold,
        // Windows lưu hai mốc này bằng giây.
        duration_min: info.usrmod3_lockout_duration / 60,
        window_min: info.usrmod3_lockout_observation_window / 60,
    })
}

/// Đặt chính sách khóa tài khoản.
///
/// Windows bắt buộc thời gian khóa phải lớn hơn hoặc bằng cửa sổ đếm; đặt
/// ngược lại thì lệnh bị từ chối với mã lỗi khó hiểu, nên chỉnh lại ngay ở
/// đây thay vì để người dùng tự đoán.
pub fn set(threshold: u32, duration_min: u32, window_min: u32) -> Result<String> {
    privilege::require_admin()?;

    if threshold == 0 {
        return apply(0, DEFAULT_DURATION_MIN, DEFAULT_WINDOW_MIN)
            .map(|()| "tắt chính sách khóa tài khoản".to_string());
    }

    let window = window_min.max(1);
    let duration = duration_min.max(window);
    apply(threshold, duration, window).map(|()| {
        format!("khóa {duration} phút sau {threshold} lần đăng nhập sai trong {window} phút")
    })
}

/// Bật chính sách ở mức mặc định.
pub fn enable_default() -> Result<String> {
    set(DEFAULT_THRESHOLD, DEFAULT_DURATION_MIN, DEFAULT_WINDOW_MIN)
}

pub fn disable() -> Result<String> {
    set(0, 0, 0)
}

fn apply(threshold: u32, duration_min: u32, window_min: u32) -> Result<()> {
    let info = USER_MODALS_INFO_3 {
        usrmod3_lockout_duration: duration_min * 60,
        usrmod3_lockout_observation_window: window_min * 60,
        usrmod3_lockout_threshold: threshold,
    };

    let status = unsafe {
        NetUserModalsSet(
            PCWSTR::null(),
            3,
            &info as *const USER_MODALS_INFO_3 as *const u8,
            None,
        )
    };

    match status {
        0 => Ok(()),
        5 => Err(CoreError::NeedAdmin),
        code => Err(CoreError::other(format!(
            "Không đặt được chính sách khóa tài khoản (mã lỗi {code})"
        ))),
    }
}
