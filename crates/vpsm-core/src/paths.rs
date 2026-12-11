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
