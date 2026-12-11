//! Tải tệp qua HTTPS và giải nén.
//!
//! Những ràng buộc ở đây đều là phản ứng với lỗi cụ thể của bản tiền nhiệm:
//!
//! - **Chỉ HTTPS, xác thực chứng chỉ luôn bật.** Bản cũ đặt một callback
//!   chấp nhận mọi chứng chỉ cho TOÀN tiến trình rồi tải installer qua HTTP.
//!   Trên một máy chạy quyền quản trị, đó là đường để bất kỳ ai trên đường
//!   truyền thay tệp cài đặt bằng tệp của họ.
//! - **Tên tệp lấy từ danh mục, không lấy từ máy chủ.** Header
//!   `Content-Disposition` do máy chủ kiểm soát; tin vào nó là để máy chủ
//!   chọn đường ghi tệp trên máy mình.
//! - **Tải vào tệp tạm rồi mới đổi tên.** Tải dở dang không để lại một tệp
//!   mang tên đúng nhưng nội dung thiếu.
//! - **Có giới hạn dung lượng.** Một máy chủ trả về luồng vô tận sẽ không
//!   làm đầy ổ đĩa.

use crate::catalog::{self, Section};
use crate::error::{CoreError, Result};
use crate::fsx;
use crate::{paths, proc};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Chặn trên cho một tệp tải về.
const MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
/// Đọc theo khối 64 KiB: đủ lớn để không gọi hệ thống liên tục, đủ nhỏ để
/// thanh tiến trình nhúc nhích đều.
const CHUNK: usize = 64 * 1024;

/// Đăng ký nhà cung cấp mật mã cho rustls, đúng một lần cho cả tiến trình.
///
/// rustls không chọn hộ: không đăng ký thì lần bắt tay TLS đầu tiên sẽ panic.
/// Gọi từ mọi điểm vào của lớp tải, vì không có hàm khởi tạo chung nào mà
/// `vpsm-core` bắt buộc người dùng thư viện phải gọi.
pub(crate) fn install_crypto_provider() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        // rustls đánh dấu `ring` là lỗi thời vì chưa có thuật toán kháng
        // lượng tử. Đổi lấy aws-lc-rs thì mọi máy build phải có cmake và một
        // chuỗi công cụ C — cái giá đó không đáng cho một chương trình chỉ
        // tải tệp qua HTTPS, và `ring` vẫn xác thực chứng chỉ đầy đủ. Xem
        // lại khi nào TLS kháng lượng tử trở thành yêu cầu thật.
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        // Thất bại ở đây chỉ có một nguyên nhân: đã có nhà cung cấp khác
        // được đăng ký trước, và như vậy là đã đạt mục đích.
        let _ = provider.install_default();
    });
}

/// Thư mục lưu phần mềm tải về: `%UserProfile%\Downloads\VPS Manager`.
///
/// Trình cài đặt không ghi ra Desktop: tệp tải dở nằm trên Desktop trông
/// như một tệp đã xong, và người dùng bấm vào nó.
pub fn download_dir() -> PathBuf {
    let home = std::env::var("UserProfile").unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home).join("Downloads").join("VPS Manager")
}

/// Nơi một mục đi tới, tùy theo nhóm của nó.
///
/// Công cụ NRO là thứ người dùng mở ra dùng ngay sau khi tải, nên chúng ra
/// thẳng Desktop. Phần mềm thường dùng thì chỉ cần cài một lần rồi quên,
/// nên nằm trong Downloads cho gọn.
pub fn dest_dir(section: Section) -> PathBuf {
    match section {
        Section::Utility => download_dir(),
        Section::Teamobi | Section::Bang => paths::desktop_dir(),
    }
}

/// Tiến trình tải, báo về cho lớp giao diện.
#[derive(Debug, Clone, Copy)]
pub struct Progress {
    pub downloaded: u64,
    /// `None` khi máy chủ không cho biết tổng dung lượng.
    pub total: Option<u64>,
}

impl Progress {
    /// 0.0 – 1.0; trả về 0 khi chưa biết tổng dung lượng.
    pub fn ratio(&self) -> f32 {
        match self.total {
            Some(t) if t > 0 => (self.downloaded as f64 / t as f64).min(1.0) as f32,
            _ => 0.0,
        }
    }

    pub fn label(&self) -> String {
        match self.total {
            Some(t) if t > 0 => format!(
                "Đang tải {}% ({} / {})",
                (self.ratio() * 100.0).round() as u32,
                size(self.downloaded),
                size(t)
            ),
            _ => format!("Đang tải {}", size(self.downloaded)),
        }
    }
}

/// Dung lượng ở đơn vị đọc được.
///
/// Đổi đơn vị theo kích thước thật: một tệp 40 KB hiển thị là "0.0 MB" trông
/// như một lần tải hỏng.
fn size(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.1} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.0} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

#[derive(Debug, Clone)]
pub struct Downloaded {
    pub path: PathBuf,
    pub bytes: u64,
    /// Thư mục đã giải nén, nếu giải nén được.
    pub extracted_to: Option<PathBuf>,
    /// Lý do không giải nén được, nếu có.
    pub extract_note: Option<String>,
}

impl Downloaded {
    pub fn summary(&self) -> String {
        match (&self.extracted_to, &self.extract_note) {
            (Some(dir), _) => format!(
                "tải {} và giải nén vào {}",
                size(self.bytes),
                dir.file_name().unwrap_or_default().to_string_lossy()
            ),
            (None, Some(note)) => format!("tải xong {} — {note}", size(self.bytes)),
            (None, None) => format!("tải xong {}", size(self.bytes)),
        }
    }
}

/// Tên tệp an toàn, dựng từ đường dẫn trong danh mục.
///
/// Chỉ lấy phần cuối đường dẫn và loại mọi ký tự có thể đổi hướng ghi tệp —
/// `..`, dấu phân cách thư mục, ký tự Windows cấm.
fn safe_file_name(url: &str, fallback_id: &str) -> String {
    let tail = url
        .rsplit('/')
        .next()
        .unwrap_or("")
        .split(['?', '#'])
        .next()
        .unwrap_or("");

    let cleaned: String = tail
        .chars()
        .filter(|c| !matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|'))
        .collect();
    let cleaned = cleaned.trim_matches(['.', ' ']).to_string();

    if cleaned.is_empty() {
        format!("{fallback_id}.bin")
    } else {
        cleaned
    }
}

/// Tải một mục trong danh mục.
///
/// `on_progress` được gọi từ luồng đang tải, nên nó không được chạm vào giao
/// diện; hãy gửi số liệu qua kênh.
pub fn fetch(
    item: &catalog::Item,
    cancel: Arc<AtomicBool>,
    mut on_progress: impl FnMut(Progress),
) -> Result<Downloaded> {
    catalog::validate_url(&item.url)?;
    install_crypto_provider();

    let dir = dest_dir(item.section);
    std::fs::create_dir_all(&dir)?;

    let name = safe_file_name(&item.url, &item.id);
    let target = dir.join(&name);
    let temp = dir.join(format!("{name}.part"));

    let agent = ureq::Agent::config_builder()
        .timeout_connect(Some(CONNECT_TIMEOUT))
        // Theo chuyển hướng, nhưng ureq chỉ chấp nhận chuyển hướng sang HTTPS
        // khi nguồn ban đầu là HTTPS, nên không có đường tụt xuống HTTP.
        .max_redirects(5)
        .build()
        .new_agent();

    let response = agent
        .get(&item.url)
        .call()
        .map_err(|e| CoreError::other(format!("không tải được: {e}")))?;

    let total: Option<u64> = response
        .headers()
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok());

    if let Some(t) = total {
        if t > MAX_BYTES {
            return Err(CoreError::other(format!(
                "tệp {} vượt quá giới hạn {}",
                size(t),
                size(MAX_BYTES)
            )));
        }
    }

    let mut reader = response.into_body().into_reader();
    let mut file = std::fs::File::create(&temp)?;
    let mut buf = vec![0u8; CHUNK];
    let mut downloaded: u64 = 0;

    loop {
        if cancel.load(Ordering::Relaxed) {
            drop(file);
            let _ = std::fs::remove_file(&temp);
            return Err(CoreError::other("đã hủy tải"));
        }

        let n = reader
            .read(&mut buf)
            .map_err(|e| CoreError::other(format!("lỗi đọc dữ liệu: {e}")))?;
        if n == 0 {
            break;
        }

        downloaded += n as u64;
        if downloaded > MAX_BYTES {
            drop(file);
            let _ = std::fs::remove_file(&temp);
            return Err(CoreError::other("máy chủ gửi dữ liệu vượt quá giới hạn"));
        }

        file.write_all(&buf[..n])?;
        on_progress(Progress { downloaded, total });
    }

    file.flush()?;
    drop(file);

    // Đổi tên nguyên khối: tệp mang tên đúng chỉ xuất hiện khi đã tải đủ.
    fsx::rename_atomic(&temp, &target)?;

    let (extracted_to, extract_note) = try_extract(&target, &dir, item.folder.as_deref());

    // Giải nén xong thì kho nén không còn việc gì để làm, và nó đang nằm
    // trên Desktop của người dùng. Chỉ xóa khi đã giải nén THÀNH CÔNG: thất
    // bại mà xóa luôn thì người dùng mất cả tệp vừa tải lẫn đường thử lại
    // bằng tay.
    if extracted_to.is_some() {
        let _ = std::fs::remove_file(&target);
    }

    Ok(Downloaded {
        path: target,
        bytes: downloaded,
        extracted_to,
        extract_note,
    })
}

/// Giải nén nếu tệp là kho nén và máy có sẵn công cụ.
///
/// Rust chưa có thư viện giải nén RAR dùng được về mặt quyền truy cập, mà toàn bộ
/// công cụ NRO đều đóng gói .rar. Thay vì cài thêm thư viện, chương trình
/// dùng 7-Zip hoặc WinRAR nếu máy đã có, và nói thẳng khi không có — tốt hơn
/// là im lặng để lại một tệp người dùng không mở được.
fn try_extract(
    archive: &Path,
    dir: &Path,
    folder: Option<&str>,
) -> (Option<PathBuf>, Option<String>) {
    let ext = archive
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    if !matches!(ext.as_str(), "rar" | "zip" | "7z") {
        return (None, None);
    }

    // Tên thư mục trong danh mục trước, tên kho nén sau. Người dùng muốn
    // thấy `[NRO] Auto UpDeTu` trên Desktop, không phải `NRO.Auto.UpDeTu`.
    let name = folder.and_then(safe_dir_name).unwrap_or_else(|| {
        archive
            .file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned()
    });
    let out = dir.join(&name);

    let Some(tool) = find_extractor() else {
        return (
            None,
            Some(
                "máy chưa có 7-Zip hoặc WinRAR để giải nén, hãy cài một trong hai rồi thử lại"
                    .to_string(),
            ),
        );
    };

    if std::fs::create_dir_all(&out).is_err() {
        return (None, Some("không tạo được thư mục giải nén".to_string()));
    }

    let args: Vec<String> = match tool.kind {
        ExtractorKind::SevenZip => vec![
            "x".to_string(),
            archive.to_string_lossy().into_owned(),
            format!("-o{}", out.display()),
            "-y".to_string(),
        ],
        ExtractorKind::WinRar => vec![
            "x".to_string(),
            "-y".to_string(),
            archive.to_string_lossy().into_owned(),
            format!("{}\\", out.display()),
        ],
    };
    let argv: Vec<&str> = args.iter().map(|s| s.as_str()).collect();

    match proc::run(&tool.path, &argv) {
        Ok(_) => (Some(out), None),
        Err(e) => (None, Some(format!("giải nén thất bại: {e}"))),
    }
}

/// Tên thư mục an toàn, dựng từ giá trị trong danh mục.
///
/// Danh mục là JSON người dùng sửa được và nằm trong `%ProgramData%`, nên
/// giá trị ở đó không được phép quyết định ghi vào đâu. Chỉ lấy phần cuối
/// đường dẫn và loại mọi ký tự có thể đổi hướng ghi tệp; không dùng được thì
/// trả về `None` để lùi về tên kho nén.
fn safe_dir_name(raw: &str) -> Option<String> {
    // Chỉ phần sau dấu phân cách cuối, nên `..\..\Windows` thành `Windows`
    // và `C:\Windows\System32` thành `System32`.
    let tail = raw.rsplit(['/', '\\']).next().unwrap_or("");

    let cleaned: String = tail
        .chars()
        .filter(|c| !matches!(c, ':' | '*' | '?' | '"' | '<' | '>' | '|'))
        .filter(|c| !c.is_control())
        .collect();
    // Windows cắt bỏ dấu chấm và khoảng trắng ở cuối tên thư mục, nên tự cắt
    // trước để tên trên màn hình đúng với tên thật trên đĩa.
    let cleaned = cleaned.trim_matches(['.', ' ']).to_string();

    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

enum ExtractorKind {
    SevenZip,
    WinRar,
}

struct Extractor {
    path: PathBuf,
    kind: ExtractorKind,
}

/// Tìm công cụ giải nén đã cài.
fn find_extractor() -> Option<Extractor> {
    let candidates: [(&str, ExtractorKind); 4] = [
        (r"C:\Program Files\7-Zip\7z.exe", ExtractorKind::SevenZip),
        (
            r"C:\Program Files (x86)\7-Zip\7z.exe",
            ExtractorKind::SevenZip,
        ),
        (r"C:\Program Files\WinRAR\WinRAR.exe", ExtractorKind::WinRar),
        (
            r"C:\Program Files (x86)\WinRAR\WinRAR.exe",
            ExtractorKind::WinRar,
        ),
    ];
    for (path, kind) in candidates {
        let p = PathBuf::from(path);
        if p.is_file() {
            return Some(Extractor { path: p, kind });
        }
    }
    None
}

/// Cách chạy một tệp đã tải về.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Installer {
    /// Tệp `.exe` tự chạy.
    Executable,
    /// Gói `.msi`, phải qua `msiexec`.
    Package,
}

/// Tệp này có phải trình cài đặt chạy được không.
///
/// Chỉ nhận đúng hai đuôi. Mọi thứ khác — kho nén, tài liệu, tệp dữ liệu —
/// không có nút chạy, vì một nút "Cài đặt" mở ra thứ không phải trình cài
/// đặt là cách nhanh nhất để người dùng mất lòng tin vào cả chương trình.
pub fn installer_kind(path: &Path) -> Option<Installer> {
    match path
        .extension()
        .and_then(|e| e.to_str())?
        .to_ascii_lowercase()
        .as_str()
    {
        "exe" => Some(Installer::Executable),
        "msi" => Some(Installer::Package),
        _ => None,
    }
}

/// Chạy trình cài đặt đã tải về.
///
/// **Chỉ gọi khi người dùng bấm.** Chương trình không bao giờ tự chạy tệp
/// vừa tải: tải về là một việc, chạy một tệp thực thi bằng quyền của người
/// dùng là một việc khác, và người dùng phải được quyết định việc thứ hai.
///
/// Trình cài đặt chạy rời (không chờ) và hiện cửa sổ của nó, vì nó sẽ hỏi
/// người dùng — chặn giao diện để đợi một hộp thoại của chương trình khác
/// chỉ làm cả hai cùng đứng hình.
pub fn run_installer(path: &Path) -> Result<String> {
    let kind =
        installer_kind(path).ok_or_else(|| CoreError::other("tệp này không phải trình cài đặt"))?;

    if !path.is_file() {
        return Err(CoreError::other(format!(
            "không còn tệp {} — hãy tải lại",
            path.file_name().unwrap_or_default().to_string_lossy()
        )));
    }

    let name = path
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned();

    match kind {
        Installer::Executable => proc::spawn(path, &[])?,
        // `msiexec` nhận đường dẫn dạng tham số rời nên không có chỗ cho
        // chuỗi lệnh ghép.
        Installer::Package => {
            proc::spawn_system32("msiexec.exe", &["/i", &path.to_string_lossy()])?
        }
    }

    Ok(format!("mở trình cài đặt {name}"))
}

/// Mở thư mục tải về của một nhóm trong Explorer.
pub fn open_dest_dir(section: Section) -> Result<String> {
    let dir = dest_dir(section);
    std::fs::create_dir_all(&dir)?;
    proc::spawn_system32("explorer.exe", &[&dir.to_string_lossy()])?;
    Ok(format!("mở {}", dir.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lay_ten_tep_tu_duong_dan() {
        assert_eq!(safe_file_name("https://a.com/b/tool.rar", "x"), "tool.rar");
        assert_eq!(
            safe_file_name("https://a.com/b/tool.rar?v=2", "x"),
            "tool.rar"
        );
    }

    #[test]
    fn khong_cho_duong_dan_dieu_khien_noi_ghi_tep() {
        // Chỉ phần sau dấu `/` cuối được dùng, nên không leo lên thư mục cha.
        assert_eq!(
            safe_file_name("https://a.com/../../windows/system32/a.exe", "x"),
            "a.exe"
        );
        // Ký tự Windows cấm bị loại bỏ.
        assert_eq!(safe_file_name("https://a.com/a:b*c.exe", "x"), "abc.exe");
        // Phần truy vấn bị cắt trước khi lọc, nên `?` không còn trong tên.
        assert_eq!(safe_file_name("https://a.com/t.rar?k=v&x=1", "x"), "t.rar");
        // Đường dẫn không có phần tên dùng được thì lùi về id.
        assert_eq!(safe_file_name("https://a.com/", "cong-cu"), "cong-cu.bin");
        assert_eq!(
            safe_file_name("https://a.com/...", "cong-cu"),
            "cong-cu.bin"
        );
    }

    #[test]
    fn doi_don_vi_theo_kich_thuoc() {
        assert_eq!(size(512), "512 B");
        assert_eq!(size(40 * 1024), "40 KB");
        assert_eq!(size(3 * 1024 * 1024), "3.0 MB");
        assert_eq!(size(2 * 1024 * 1024 * 1024), "2.0 GB");
    }

    #[test]
    fn giu_nguyen_ten_thu_muc_hop_le() {
        assert_eq!(
            safe_dir_name("[NRO] Auto UpDeTu").as_deref(),
            Some("[NRO] Auto UpDeTu"),
            "dấu ngoặc vuông và khoảng trắng đều hợp lệ trên Windows"
        );
        assert_eq!(
            safe_dir_name("Công cụ NRO").as_deref(),
            Some("Công cụ NRO"),
            "tiếng Việt có dấu phải giữ nguyên"
        );
    }

    #[test]
    fn danh_muc_khong_quyet_dinh_duoc_ghi_vao_dau() {
        // Chỉ phần sau dấu phân cách cuối được dùng, nên không leo thư mục.
        assert_eq!(
            safe_dir_name(r"..\..\Windows\System32").as_deref(),
            Some("System32")
        );
        assert_eq!(safe_dir_name("/etc/passwd").as_deref(), Some("passwd"));
        // Ổ đĩa tuyệt đối mất dấu `:` nên không còn là đường dẫn tuyệt đối.
        assert_eq!(safe_dir_name(r"C:\Windows").as_deref(), Some("Windows"));

        // Không dựng được tên nào dùng được thì lùi về tên kho nén.
        assert_eq!(safe_dir_name(""), None);
        assert_eq!(safe_dir_name(".."), None);
        assert_eq!(safe_dir_name("   "), None);
        assert_eq!(safe_dir_name(r"a\"), None);
        assert_eq!(safe_dir_name("???"), None);
    }

    #[test]
    fn chi_nhan_dung_hai_duoi_lam_trinh_cai_dat() {
        assert_eq!(
            installer_kind(Path::new(r"C:\a\setup.exe")),
            Some(Installer::Executable)
        );
        assert_eq!(
            installer_kind(Path::new(r"C:\a\SETUP.EXE")),
            Some(Installer::Executable),
            "đuôi tệp trên Windows không phân biệt hoa thường"
        );
        assert_eq!(
            installer_kind(Path::new(r"C:\a\pack.msi")),
            Some(Installer::Package)
        );

        // Kho nén và tệp không có đuôi không được có nút chạy.
        assert_eq!(installer_kind(Path::new(r"C:\a\tool.rar")), None);
        assert_eq!(installer_kind(Path::new(r"C:\a\tool.zip")), None);
        assert_eq!(installer_kind(Path::new(r"C:\a\doc.pdf")), None);
        assert_eq!(installer_kind(Path::new(r"C:\a\khongcoduoi")), None);
    }

    #[test]
    fn tu_choi_chay_tep_khong_phai_trinh_cai_dat() {
        let err = run_installer(Path::new(r"C:\a\tool.rar")).unwrap_err();
        assert!(err.to_string().contains("không phải trình cài đặt"));
    }

    #[test]
    fn nro_va_tien_ich_di_hai_noi_khac_nhau() {
        let utility = dest_dir(Section::Utility);
        let teamobi = dest_dir(Section::Teamobi);
        let bang = dest_dir(Section::Bang);

        assert_ne!(utility, teamobi, "phần mềm và công cụ NRO không chung chỗ");
        assert_eq!(teamobi, bang, "hai tab NRO cùng ra Desktop");
        assert!(utility.ends_with("VPS Manager"), "{}", utility.display());
    }

    #[test]
    fn ti_le_tien_trinh_khong_vuot_qua_mot() {
        let p = Progress {
            downloaded: 150,
            total: Some(100),
        };
        assert_eq!(p.ratio(), 1.0);
        let unknown = Progress {
            downloaded: 150,
            total: None,
        };
        assert_eq!(unknown.ratio(), 0.0);
    }
}
