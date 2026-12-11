//! Tài khoản đăng nhập Windows.
//!
//! Đây là nơi một thao tác sai làm người dùng mất hẳn đường vào máy chủ của
//! mình, nên mọi hàm ở đây đều:
//!
//! - **Không bao giờ ghi mật khẩu ra đâu cả** — không nhật ký, không tệp,
//!   không thông báo lỗi. Bản tiền nhiệm ghi mật khẩu dạng thô ra Desktop.
//! - **Dịch mã lỗi của Windows sang câu người dùng hiểu được.** "Mã lỗi 2245"
//!   không nói cho ai biết phải làm gì; "mật khẩu không đạt chính sách độ
//!   phức tạp" thì có.
//! - **Nhận ra tài khoản đang được dùng** để lớp giao diện hỏi lại trước khi
//!   đổi chính tài khoản người dùng đang đăng nhập.

use crate::error::{CoreError, Result};
use crate::privilege;
use crate::winstr::wide;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::NetworkManagement::NetManagement::{
    NetApiBufferFree, NetUserEnum, NetUserSetInfo, FILTER_NORMAL_ACCOUNT, UF_ACCOUNTDISABLE,
    USER_INFO_0, USER_INFO_1, USER_INFO_1003, USER_PRIV_ADMIN,
};

/// Độ dài tối đa Windows cho phép với tên tài khoản cục bộ.
const MAX_USERNAME: usize = 20;

/// Ký tự Windows không cho phép trong tên tài khoản.
const FORBIDDEN: [char; 13] = [
    '"', '/', '\\', '[', ']', ':', ';', '|', '=', ',', '+', '*', '?',
];

/// Tên Windows dành riêng — không được đặt cho tài khoản mới.
const RESERVED: [&str; 7] = [
    "administrator",
    "guest",
    "defaultaccount",
    "wdagutilityaccount",
    "system",
    "network service",
    "local service",
];

#[derive(Debug, Clone)]
pub struct Account {
    pub name: String,
    /// Thuộc nhóm quản trị.
    pub admin: bool,
    pub disabled: bool,
    /// Là tài khoản tiến trình này đang chạy dưới quyền.
    pub current: bool,
}

impl Account {
    pub fn role_label(&self) -> &'static str {
        if self.admin {
            "Quản trị"
        } else {
            "Người dùng"
        }
    }
}

/// Danh sách tài khoản người dùng trên máy.
///
/// Bỏ các tài khoản do Windows tạo và quản lý (`Guest`, `DefaultAccount`,
/// `WDAGUtilityAccount`): chúng không phải tài khoản đăng nhập của ai, và
/// hiện ra chỉ tạo cơ hội bấm nhầm.
pub fn list() -> Result<Vec<Account>> {
    let me = crate::server::username().to_ascii_lowercase();

    let mut buf: *mut u8 = std::ptr::null_mut();
    let mut read: u32 = 0;
    let mut total: u32 = 0;

    let status = unsafe {
        NetUserEnum(
            PCWSTR::null(),
            1,
            FILTER_NORMAL_ACCOUNT,
            &mut buf,
            u32::MAX,
            &mut read,
            &mut total,
            None,
        )
    };
    if status != 0 || buf.is_null() {
        return Err(CoreError::other(
            "Không đọc được danh sách tài khoản trên máy",
        ));
    }

    let mut out = Vec::new();
    let entries = unsafe { std::slice::from_raw_parts(buf as *const USER_INFO_1, read as usize) };
    for e in entries {
        let name = pwstr_to_string(e.usri1_name);
        if name.is_empty() || is_builtin_service_account(&name) {
            continue;
        }
        out.push(Account {
            current: name.to_ascii_lowercase() == me,
            admin: e.usri1_priv == USER_PRIV_ADMIN,
            disabled: e.usri1_flags.0 & UF_ACCOUNTDISABLE.0 != 0,
            name,
        });
    }

    // Buffer do netapi32 cấp phát; phải trả lại đúng bằng hàm của nó.
    unsafe {
        let _ = NetApiBufferFree(Some(buf as *const core::ffi::c_void));
    }

    out.sort_by(|a, b| b.current.cmp(&a.current).then(a.name.cmp(&b.name)));
    Ok(out)
}

fn is_builtin_service_account(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "guest" | "defaultaccount" | "wdagutilityaccount"
    )
}

fn pwstr_to_string(p: PWSTR) -> String {
    if p.is_null() {
        return String::new();
    }
    unsafe { p.to_string().unwrap_or_default() }
}

/// Kiểm tra tên tài khoản mới.
pub fn validate_username(input: &str) -> Result<String> {
    let name = input.trim();

    if name.is_empty() {
        return Err(CoreError::other("Tên đăng nhập không được để trống"));
    }
    if name.chars().count() > MAX_USERNAME {
        return Err(CoreError::other(format!(
            "Tên đăng nhập dài quá {MAX_USERNAME} ký tự"
        )));
    }
    if let Some(c) = name.chars().find(|c| FORBIDDEN.contains(c)) {
        return Err(CoreError::other(format!(
            "Tên đăng nhập không được chứa ký tự '{c}'"
        )));
    }
    if name.contains('<') || name.contains('>') {
        return Err(CoreError::other(
            "Tên đăng nhập không được chứa ký tự '<' hoặc '>'",
        ));
    }
    // Windows từ chối tên kết thúc bằng dấu chấm, và tên chỉ gồm dấu chấm.
    if name.ends_with('.') || name.chars().all(|c| c == '.') {
        return Err(CoreError::other(
            "Tên đăng nhập không được kết thúc bằng dấu chấm",
        ));
    }
    // Chữ có dấu gõ được nhưng nhiều máy khách RDP và công cụ dòng lệnh xử lý
    // sai, nên chặn trước còn hơn để người dùng phát hiện lúc không vào được.
    if !name.is_ascii() {
        return Err(CoreError::other(
            "Tên đăng nhập chỉ nên dùng chữ không dấu, số, '-' và '_'",
        ));
    }
    if RESERVED.contains(&name.to_ascii_lowercase().as_str()) {
        return Err(CoreError::other(format!(
            "'{name}' là tên Windows dành riêng, hãy chọn tên khác"
        )));
    }

    Ok(name.to_string())
}

/// Đổi tên đăng nhập.
///
/// Đổi tên KHÔNG tạo tài khoản mới: hồ sơ, tệp và mọi quyền đi theo SID nên
/// giữ nguyên. Thứ thay đổi là tên gõ vào ô đăng nhập — và đó cũng chính là
/// lý do thao tác này nguy hiểm nếu làm qua RDP mà không nhớ tên mới.
pub fn rename(old: &str, new: &str) -> Result<String> {
    let new = validate_username(new)?;
    privilege::require_admin()?;

    if old.eq_ignore_ascii_case(&new) {
        return Ok(format!("tên đăng nhập vốn đã là {new}"));
    }

    let new_w = wide(&new);
    let info = USER_INFO_0 {
        usri0_name: PWSTR(new_w.as_ptr() as *mut u16),
    };

    let user_w = wide(old);
    let status = unsafe {
        NetUserSetInfo(
            PCWSTR::null(),
            PCWSTR(user_w.as_ptr()),
            0,
            &info as *const USER_INFO_0 as *const u8,
            None,
        )
    };

    match status {
        0 => Ok(format!("đổi tên đăng nhập {old} → {new}")),
        code => Err(CoreError::other(explain(code))),
    }
}

/// Đặt mật khẩu mới cho một tài khoản.
///
/// Mật khẩu chỉ đi từ tham số vào thẳng Win32 và không được sao chép đi đâu
/// khác. Câu trả về cũng không bao giờ chứa nó.
pub fn set_password(user: &str, password: &str) -> Result<String> {
    if password.is_empty() {
        return Err(CoreError::other("Mật khẩu không được để trống"));
    }
    privilege::require_admin()?;

    let mut pw = wide(password);
    let info = USER_INFO_1003 {
        usri1003_password: PWSTR(pw.as_mut_ptr()),
    };

    let user_w = wide(user);
    let status = unsafe {
        NetUserSetInfo(
            PCWSTR::null(),
            PCWSTR(user_w.as_ptr()),
            1003,
            &info as *const USER_INFO_1003 as *const u8,
            None,
        )
    };

    // Xóa bản sao mật khẩu trong bộ nhớ ngay khi dùng xong. Đây không phải
    // bảo đảm tuyệt đối — chuỗi còn đi qua lớp giao diện — nhưng không có lý
    // do gì để nó nằm lại trong vùng nhớ của tiến trình lâu hơn mức cần.
    pw.fill(0);

    match status {
        0 => Ok(format!("đổi mật khẩu cho tài khoản {user}")),
        code => Err(CoreError::other(explain(code))),
    }
}

/// Dịch mã lỗi của netapi32 sang câu nói được điều cần làm.
fn explain(code: u32) -> String {
    match code {
        5 => "Windows từ chối: thao tác này cần quyền Administrator".to_string(),
        87 => "Windows từ chối tham số — tên tài khoản có thể không hợp lệ".to_string(),
        2221 => "Không tìm thấy tài khoản này trên máy".to_string(),
        2224 => "Tên này đã có tài khoản khác dùng".to_string(),
        2226 => "Mật khẩu ngắn hơn mức chính sách của Windows cho phép".to_string(),
        1325 | 2245 => "Mật khẩu không đạt chính sách của Windows: cần đủ dài, đủ phức tạp, \
             và không trùng các mật khẩu đã dùng gần đây"
            .to_string(),
        2227 => "Windows chưa cho đổi lại mật khẩu này (chưa đủ thời gian tối thiểu)".to_string(),
        other => format!("Windows trả về mã lỗi {other}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nhan_ten_hop_le() {
        assert_eq!(validate_username("quantri").unwrap(), "quantri");
        assert_eq!(validate_username(" vps_01 ").unwrap(), "vps_01");
        assert_eq!(validate_username("a-b-c").unwrap(), "a-b-c");
    }

    #[test]
    fn tu_choi_ten_rong_hoac_qua_dai() {
        assert!(validate_username("").is_err());
        assert!(validate_username("   ").is_err());
        assert!(validate_username(&"a".repeat(21)).is_err());
        assert!(validate_username(&"a".repeat(20)).is_ok());
    }

    #[test]
    fn tu_choi_ky_tu_windows_cam() {
        for bad in [
            "a\\b", "a/b", "a:b", "a*b", "a?b", "a|b", "a\"b", "a<b", "a>b",
        ] {
            assert!(validate_username(bad).is_err(), "phải từ chối {bad}");
        }
    }

    #[test]
    fn tu_choi_ten_ket_thuc_bang_dau_cham() {
        assert!(validate_username("quantri.").is_err());
        assert!(validate_username("...").is_err());
        assert!(validate_username("quan.tri").is_ok());
    }

    #[test]
    fn tu_choi_chu_co_dau() {
        assert!(validate_username("quảntrị").is_err());
    }

    #[test]
    fn tu_choi_ten_danh_rieng_cua_windows() {
        assert!(validate_username("Administrator").is_err());
        assert!(validate_username("administrator").is_err());
        assert!(validate_username("Guest").is_err());
        assert!(validate_username("WDAGUtilityAccount").is_err());
    }

    #[test]
    fn tu_choi_mat_khau_rong() {
        let err = set_password("ai-do", "").unwrap_err();
        assert!(err.to_string().contains("không được để trống"));
    }

    #[test]
    fn thong_bao_loi_khong_lo_mat_khau() {
        // Mọi câu dịch từ mã lỗi đều là câu cố định, không ghép dữ liệu vào.
        for code in [5, 87, 1325, 2221, 2224, 2226, 2245, 2227, 9999] {
            let msg = explain(code);
            assert!(!msg.is_empty());
            assert!(!msg.contains("password"));
        }
    }
}
