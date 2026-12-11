//! Dọn thư mục tạm.
//!
//! Thao tác xóa tệp là thao tác nguy hiểm nhất trong chương trình này, nên
//! mọi ràng buộc đều được kiểm tra trước khi xóa chứ không tin vào biến môi
//! trường:
//!
//! - Thư mục gốc phải thực sự có tên kết thúc bằng `Temp`/`tmp`. `%TEMP%` bị
//!   đặt sai (hoặc bị sửa có chủ đích) sẽ không biến thao tác này thành lệnh
//!   xóa thư mục bất kỳ.
//! - Không đi qua reparse point. Một junction đặt trong thư mục tạm trỏ về
//!   `C:\Windows` sẽ biến việc dọn dẹp thành phá hoại hệ thống.
//! - Không xóa tệp vừa thay đổi gần đây: trình cài đặt đang chạy thường giữ
//!   tệp giải nén ở đó.

use crate::error::Result;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// Tệp mới hơn mốc này được giữ lại — nhiều khả năng đang được dùng.
const MIN_AGE: Duration = Duration::from_secs(60 * 60);

/// Độ sâu tối đa khi duyệt, chặn vòng lặp bất ngờ.
const MAX_DEPTH: u32 = 12;

const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

#[derive(Debug, Clone, Default)]
pub struct CleanReport {
    pub files_deleted: u64,
    pub dirs_deleted: u64,
    pub bytes_freed: u64,
    /// Tệp bỏ qua vì đang bị khóa hoặc thiếu quyền.
    pub skipped: u64,
}

impl CleanReport {
    pub fn summary(&self) -> String {
        let freed = format_bytes(self.bytes_freed);
        if self.files_deleted == 0 && self.dirs_deleted == 0 {
            return "không có tệp tạm nào cần xóa".to_string();
        }
        let mut s = format!("xóa {} tệp, thu hồi {freed}", self.files_deleted);
        if self.skipped > 0 {
            s.push_str(&format!(", bỏ qua {} tệp đang dùng", self.skipped));
        }
        s
    }
}

fn format_bytes(b: u64) -> String {
    const MB: f64 = 1024.0 * 1024.0;
    let mb = b as f64 / MB;
    if mb >= 1024.0 {
        format!("{:.1} GB", mb / 1024.0)
    } else {
        format!("{} MB", mb.round() as u64)
    }
}

/// Các thư mục tạm sẽ được dọn, đã lọc trùng và đã kiểm tra tên.
pub fn roots() -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    let mut candidates: Vec<PathBuf> = Vec::new();

    for var in ["TEMP", "TMP"] {
        if let Ok(v) = std::env::var(var) {
            if !v.trim().is_empty() {
                candidates.push(PathBuf::from(v));
            }
        }
    }
    if let Ok(root) = std::env::var("SystemRoot") {
        candidates.push(PathBuf::from(root).join("Temp"));
    }

    for path in candidates {
        if !looks_like_temp(&path) {
            continue;
        }
        // So sánh sau khi chuẩn hóa: %TEMP% và %TMP% thường trỏ cùng một nơi.
        let key = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
        if !path.is_dir()
            || out
                .iter()
                .any(|p| std::fs::canonicalize(p).unwrap_or_else(|_| p.clone()) == key)
        {
            continue;
        }
        out.push(path);
    }
    out
}

/// Chốt chặn an toàn: chỉ chấp nhận thư mục thực sự mang tên thư mục tạm.
fn looks_like_temp(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let name = name.to_ascii_lowercase();
    // Phải có thư mục cha: không bao giờ nhận một ổ đĩa gốc như `C:\`.
    path.parent().is_some() && (name == "temp" || name == "tmp")
}

/// Dọn toàn bộ thư mục tạm tìm được.
pub fn clean() -> Result<CleanReport> {
    clean_roots(&roots())
}

/// Dọn đúng những thư mục được chỉ định.
///
/// Chốt chặn `looks_like_temp` được kiểm tra LẠI ở đây chứ không chỉ trong
/// `roots()`: hàm này là công khai, nên một danh sách truyền từ nơi khác vào
/// vẫn không thể biến nó thành lệnh xóa thư mục bất kỳ.
pub fn clean_roots(roots: &[PathBuf]) -> Result<CleanReport> {
    let mut report = CleanReport::default();
    let now = SystemTime::now();
    for root in roots {
        if !looks_like_temp(root) || !root.is_dir() {
            continue;
        }
        // Bản thân thư mục gốc luôn được giữ lại.
        clean_dir(root, now, 0, &mut report, false);
    }
    Ok(report)
}

fn clean_dir(dir: &Path, now: SystemTime, depth: u32, report: &mut CleanReport, removable: bool) {
    if depth > MAX_DEPTH {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        report.skipped += 1;
        return;
    };

    let mut left_behind = false;

    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = entry.metadata() else {
            report.skipped += 1;
            left_behind = true;
            continue;
        };

        // Reparse point: xóa chính liên kết, tuyệt đối không đi vào trong.
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            let removed = if meta.is_dir() {
                std::fs::remove_dir(&path).is_ok()
            } else {
                std::fs::remove_file(&path).is_ok()
            };
            if removed {
                report.dirs_deleted += 1;
            } else {
                report.skipped += 1;
                left_behind = true;
            }
            continue;
        }

        if meta.is_dir() {
            clean_dir(&path, now, depth + 1, report, true);
            if path.exists() {
                left_behind = true;
            }
            continue;
        }

        if !old_enough(&meta, now) {
            left_behind = true;
            continue;
        }

        let size = meta.len();
        match std::fs::remove_file(&path) {
            Ok(()) => {
                report.files_deleted += 1;
                report.bytes_freed += size;
            }
            Err(_) => {
                // Tệp chỉ-đọc: bỏ cờ rồi thử lại đúng một lần.
                let mut perms = meta.permissions();
                // Clippy cảnh báo vì trên Unix lệnh này mở quyền ghi cho
                // mọi người. Crate này chỉ chạy trên Windows, nơi nó chỉ bỏ
                // thuộc tính read-only của đúng tệp đang xóa.
                #[allow(clippy::permissions_set_readonly_false)]
                perms.set_readonly(false);
                if std::fs::set_permissions(&path, perms).is_ok()
                    && std::fs::remove_file(&path).is_ok()
                {
                    report.files_deleted += 1;
                    report.bytes_freed += size;
                } else {
                    report.skipped += 1;
                    left_behind = true;
                }
            }
        }
    }

    // Thư mục con rỗng sau khi dọn thì bỏ luôn; thư mục gốc thì giữ.
    if removable && !left_behind && std::fs::remove_dir(dir).is_ok() {
        report.dirs_deleted += 1;
    }
}

fn old_enough(meta: &std::fs::Metadata, now: SystemTime) -> bool {
    let Ok(modified) = meta.modified() else {
        // Không đọc được thời gian thì coi như đang dùng, giữ lại.
        return false;
    };
    now.duration_since(modified)
        .map(|age| age >= MIN_AGE)
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::Duration;

    /// Dựng một cây thư mục tạm giả trong thư mục tạm thật của hệ thống.
    fn sandbox(name: &str) -> PathBuf {
        let base = std::env::temp_dir()
            .join(format!("vpsm-test-{name}-{}", std::process::id()))
            .join("Temp");
        let _ = fs::remove_dir_all(base.parent().unwrap());
        fs::create_dir_all(&base).unwrap();
        base
    }

    /// Đẩy thời gian sửa đổi của tệp về quá khứ để nó qua được mốc tuổi.
    fn age(path: &Path) {
        let old = SystemTime::now() - MIN_AGE - Duration::from_secs(60);
        let file = fs::File::options().write(true).open(path).unwrap();
        file.set_modified(old).unwrap();
    }

    #[test]
    fn xoa_tep_cu_va_giu_tep_moi() {
        let root = sandbox("age");
        fs::write(root.join("cu.tmp"), vec![0u8; 2048]).unwrap();
        fs::write(root.join("moi.tmp"), b"vua tao").unwrap();
        age(&root.join("cu.tmp"));

        let report = clean_roots(std::slice::from_ref(&root)).unwrap();

        assert_eq!(report.files_deleted, 1);
        assert_eq!(report.bytes_freed, 2048);
        assert!(!root.join("cu.tmp").exists());
        assert!(root.join("moi.tmp").exists(), "tệp mới phải được giữ lại");
        // Thư mục gốc không bao giờ bị xóa.
        assert!(root.is_dir());
    }

    #[test]
    fn xoa_thu_muc_con_rong_nhung_giu_thu_muc_con_dang_dung() {
        let root = sandbox("dirs");
        let rong = root.join("rong");
        let ban = root.join("ban");
        fs::create_dir_all(&rong).unwrap();
        fs::create_dir_all(&ban).unwrap();
        fs::write(rong.join("a.tmp"), b"xxx").unwrap();
        fs::write(ban.join("b.tmp"), b"xxx").unwrap();
        age(&rong.join("a.tmp"));

        clean_roots(std::slice::from_ref(&root)).unwrap();

        assert!(!rong.exists(), "thư mục con rỗng sau khi dọn phải bị xóa");
        assert!(ban.exists(), "thư mục còn tệp đang dùng phải được giữ");
    }

    #[test]
    fn xoa_duoc_tep_chi_doc() {
        let root = sandbox("ro");
        let path = root.join("khoa.tmp");
        fs::write(&path, b"xxx").unwrap();
        age(&path);
        let mut perms = fs::metadata(&path).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&path, perms).unwrap();

        let report = clean_roots(std::slice::from_ref(&root)).unwrap();

        assert_eq!(report.files_deleted, 1);
        assert!(!path.exists());
    }

    #[test]
    fn tu_choi_thu_muc_khong_mang_ten_temp() {
        let temp = sandbox("guard");
        // Thư mục anh em, tên bất kỳ — đúng kiểu %TEMP% bị đặt sai.
        let khac = temp.parent().unwrap().join("DuLieuQuanTrong");
        fs::create_dir_all(&khac).unwrap();
        let path = khac.join("so-sach.db");
        fs::write(&path, b"xxx").unwrap();
        age(&path);

        let report = clean_roots(std::slice::from_ref(&khac)).unwrap();

        assert_eq!(report.files_deleted, 0);
        assert!(path.exists(), "thư mục không tên Temp phải bị từ chối");
    }

    #[test]
    fn tu_choi_o_dia_goc() {
        assert!(!looks_like_temp(Path::new("C:\\")));
        assert!(!looks_like_temp(Path::new(r"C:\Windows")));
        assert!(looks_like_temp(Path::new(r"C:\Windows\Temp")));
        assert!(looks_like_temp(Path::new(r"C:\Users\a\AppData\Local\Temp")));
    }
}
