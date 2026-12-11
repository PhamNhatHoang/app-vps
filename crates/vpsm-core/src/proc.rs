//! Khởi chạy tiến trình con.
//!
//! Luôn truyền tham số dưới dạng danh sách, không bao giờ nối chuỗi và không
//! bao giờ đi qua `cmd.exe`. Đường dẫn chương trình được giải quyết tuyệt đối
//! từ `%SystemRoot%\System32` để không phụ thuộc vào `PATH` — một tệp
//! `w32tm.exe` đặt trong thư mục hiện hành sẽ không bao giờ được chạy thay.

use crate::error::{CoreError, Result};
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

/// Không hiện cửa sổ console khi chạy chương trình dòng lệnh.
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Đường dẫn tuyệt đối tới một chương trình trong `System32`.
pub fn system32(exe: &str) -> PathBuf {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    PathBuf::from(root).join("System32").join(exe)
}

/// Chạy một chương trình trong System32 và chờ kết quả.
///
/// Trả về stdout+stderr đã gộp khi mã thoát khác 0, để lớp trên báo được
/// nguyên nhân thật thay vì chỉ "thất bại".
pub fn run_system32(exe: &str, args: &[&str]) -> Result<String> {
    run(&system32(exe), args)
}

/// Chạy một chương trình ở đường dẫn tuyệt đối đã biết và chờ kết quả.
///
/// Dùng cho công cụ cài ngoài System32 (7-Zip, WinRAR). Đường dẫn phải do
/// chương trình tự dựng, không bao giờ lấy từ dữ liệu tải về.
pub fn run(path: &std::path::Path, args: &[&str]) -> Result<String> {
    let output = Command::new(path)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| CoreError::other(format!("Không chạy được {}: {e}", path.display())))?;

    let text = decode(&output.stdout) + &decode(&output.stderr);
    if output.status.success() {
        Ok(text)
    } else {
        let detail = text.trim();
        let detail = if detail.is_empty() {
            format!("mã thoát {}", output.status.code().unwrap_or(-1))
        } else {
            detail.lines().next().unwrap_or(detail).to_string()
        };
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.display().to_string());
        Err(CoreError::other(format!("{name}: {detail}")))
    }
}

/// Mở một chương trình ở đường dẫn tuyệt đối rồi trả quyền điều khiển ngay.
///
/// Không đặt `CREATE_NO_WINDOW`: dùng cho trình cài đặt, thứ phải hiện cửa
/// sổ của nó ra để hỏi người dùng.
pub fn spawn(path: &std::path::Path, args: &[&str]) -> Result<()> {
    Command::new(path)
        .args(args)
        .stdin(Stdio::null())
        .spawn()
        .map_err(|e| CoreError::other(format!("Không mở được {}: {e}", path.display())))?;
    Ok(())
}

/// Mở một chương trình trong System32 rồi trả quyền điều khiển ngay.
pub fn spawn_system32(exe: &str, args: &[&str]) -> Result<()> {
    let path = system32(exe);
    Command::new(&path)
        .args(args)
        .stdin(Stdio::null())
        .spawn()
        .map_err(|e| CoreError::other(format!("Không mở được {}: {e}", path.display())))?;
    Ok(())
}

/// Các công cụ Windows xuất ra OEM code page, không phải UTF-8. Giải mã sai
/// chỉ làm hỏng dấu tiếng Việt trong thông báo lỗi nên chấp nhận lossy.
fn decode(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}
