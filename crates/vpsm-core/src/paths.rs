//! Vị trí lưu dữ liệu.
//!
//! Tách bạch có chủ đích:
//! - `%AppData%`     — cấu hình theo người dùng, nơi chứa secret mã hóa DPAPI.
//! - `%ProgramData%` — trạng thái theo máy (nhật ký, danh sách IP chặn).
//!
//! Không bao giờ ghi vào thư mục cài đặt (hỏng khi đặt trong Program Files)
//! và tuyệt đối không dùng `C:\Users\Public` — mọi tài khoản đều ghi được vào
//! đó, tạo đường leo thang đặc quyền khi tiến trình chạy bằng quyền admin.

use crate::error::Result;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

const VENDOR: &str = "CloudSun";
const APP: &str = "VPSManager";

/// `%AppData%\CloudSun\VPSManager`
pub fn user_data_dir() -> PathBuf {
    let base = std::env::var("APPDATA").unwrap_or_else(|_| ".".to_string());
    PathBuf::from(base).join(VENDOR).join(APP)
}

/// Thư mục Desktop của người dùng hiện tại.
///
/// Hỏi Windows chứ không ghép `%UserProfile%\Desktop`: khi OneDrive đang
/// đồng bộ Desktop, thư mục thật nằm ở `%UserProfile%\OneDrive\Desktop` và
/// đường ghép tay sẽ tạo ra một thư mục thứ hai mà người dùng không nhìn
/// thấy trên màn hình của mình.
pub fn desktop_dir() -> PathBuf {
    use windows::Win32::UI::Shell::{FOLDERID_Desktop, SHGetKnownFolderPath, KF_FLAG_DEFAULT};

    let path = unsafe { SHGetKnownFolderPath(&FOLDERID_Desktop, KF_FLAG_DEFAULT, None) };
    if let Ok(pwstr) = path {
        let text = unsafe { pwstr.to_string() }.unwrap_or_default();
        // Chuỗi do Windows cấp phát; phải trả lại bằng hàm của nó.
        unsafe { windows::Win32::System::Com::CoTaskMemFree(Some(pwstr.0 as *const _)) };
        if !text.is_empty() {
            return PathBuf::from(text);
        }
    }

    let home = std::env::var("UserProfile").unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home).join("Desktop")
}

/// `%ProgramData%\CloudSun\VPSManager`
pub fn machine_data_dir() -> PathBuf {
    let base = std::env::var("ProgramData").unwrap_or_else(|_| ".".to_string());
    PathBuf::from(base).join(VENDOR).join(APP)
}

/// Thư mục chứa trạng thái theo máy, đã được kiểm tra là ghi được.
///
/// Ưu tiên `%ProgramData%`. Nếu tiến trình không ghi đè được ở đó thì lùi về
/// `%AppData%` để chương trình vẫn chạy, thay vì âm thầm mất dữ liệu.
pub fn state_dir() -> &'static Path {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let machine = machine_data_dir();
        if is_writable(&machine) {
            machine
        } else {
            let fallback = user_data_dir();
            let _ = std::fs::create_dir_all(&fallback);
            fallback
        }
    })
}

/// Kiểm tra thư mục có ghi đè được không.
///
/// Phải thử GHI HAI LẦN chứ không chỉ tạo mới. ACL mặc định của
/// `%ProgramData%` cho nhóm Users quyền tạo tệp, nhưng tệp tạo ra chỉ kế thừa
/// quyền đọc — tạo được lần đầu rồi lần sau ghi đè thất bại. Phép thử chỉ tạo
/// mới sẽ báo "ghi được" một cách sai lệch.
fn is_writable(dir: &Path) -> bool {
    if std::fs::create_dir_all(dir).is_err() {
        return false;
    }
    let probe = dir.join(".write-probe");
    let ok = std::fs::write(&probe, b"1").is_ok() && std::fs::write(&probe, b"2").is_ok();
    let _ = std::fs::remove_file(&probe);
    ok
}

pub fn settings_file() -> PathBuf {
    user_data_dir().join("settings.json")
}

pub fn activity_file() -> PathBuf {
    state_dir().join("activity.json")
}

pub fn catalog_file() -> PathBuf {
    state_dir().join("catalog.json")
}

pub fn blocked_ips_file() -> PathBuf {
    state_dir().join("blocked-ips.json")
}

/// Danh sách IP được phép kết nối RDP (whitelist).
pub fn rdp_scope_file() -> PathBuf {
    state_dir().join("rdp-allowed-ips.json")
}

/// Quyền truy cập mở cổng RDP có hạn, do duyệt đăng nhập cấp.
///
/// Tách khỏi [`rdp_scope_file`] vì whitelist là ý muốn lâu dài của người dùng,
/// còn đây là thứ dịch vụ nền tự sinh và tự dọn.
pub fn rdp_leases_file() -> PathBuf {
    state_dir().join("rdp-leases.json")
}

/// Trạng thái dịch vụ nền ghi ra cho giao diện đọc.
pub fn gate_status_file() -> PathBuf {
    state_dir().join("gate-status.json")
}

/// Danh tính của máy với máy chủ trung chuyển: mã máy và bí mật.
///
/// Tệp riêng vì **chỉ dịch vụ nền ghi** tệp này, còn `agent.json` thì chỉ
/// giao diện ghi. Hai tiến trình cùng ghi đè một tệp JSON thì sớm muộn cũng
/// có lần ghi đè mất phần của bên kia.
pub fn relay_identity_file() -> PathBuf {
    state_dir().join("relay-identity.json")
}

/// Những thay đổi chương trình đã làm với quy tắc tường lửa của Windows.
///
/// Tách khỏi [`settings_file`] vì đây là trạng thái của máy, không phải lựa
/// chọn của một người dùng: phần nền chạy dưới SYSTEM phải đọc được nó, mà
/// SYSTEM không có `%AppData%` của ai cả.
pub fn firewall_state_file() -> PathBuf {
    state_dir().join("firewall-state.json")
}

/// Cấu hình cho phần chạy nền.
///
/// Cũng theo máy chứ không theo người dùng, vì lý do như trên.
pub fn machine_settings_file() -> PathBuf {
    state_dir().join("agent.json")
}

pub fn log_file() -> PathBuf {
    state_dir().join("vpsmanager.log")
}

/// Tạo sẵn các thư mục dữ liệu.
pub fn ensure_dirs() -> Result<()> {
    std::fs::create_dir_all(user_data_dir())?;
    let _ = std::fs::create_dir_all(machine_data_dir());
    let _ = state_dir();
    Ok(())
}
