//! Danh mục phần mềm và công cụ tải được.
//!
//! Danh mục nằm ngoài mã nguồn để thêm/sửa một mục không phải build lại
//! chương trình: nạp từ `catalog.json` trong thư mục dữ liệu nếu có, nếu
//! không thì dùng bản dựng sẵn bên dưới.
//!
//! Mọi đường dẫn đều phải là HTTPS. Bản tiền nhiệm tắt xác thực TLS cho toàn
//! tiến trình rồi tải installer qua HTTP — nghĩa là bất kỳ ai trên đường
//! truyền cũng thay được tệp cài đặt bằng tệp của họ, trên một máy đang chạy
//! quyền quản trị.

use crate::error::{CoreError, Result};
use crate::{log, paths};
use serde::{Deserialize, Serialize};

/// Nhóm của một mục, quyết định nó hiện ở tab nào.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Section {
    /// Phần mềm thường dùng. Không còn tab nào hiện nhóm này; giữ lại vì
    /// `catalog.json` vẫn khai báo nó và lớp tải vẫn dùng được.
    Utility,
    /// Tab "NRO Teamobi".
    Teamobi,
    /// Tab "NRO Băng".
    Bang,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Item {
    pub id: String,
    pub name: String,
    pub description: String,
    /// Đường dẫn tải, bắt buộc HTTPS.
    pub url: String,
    pub section: Section,
    /// Tên thư mục khi giải nén.
    ///
    /// Bỏ trống thì lấy tên kho nén. Có trường này vì tên tệp phát hành
    /// (`NRO.Auto.UpDeTu.rar`) không phải cái người dùng muốn thấy trên
    /// Desktop của mình (`[NRO] Auto UpDeTu`).
    ///
    /// Giá trị này đến từ JSON người dùng sửa được, nên lớp giải nén phải
    /// lọc nó trước khi dùng làm đường ghi — xem `download::safe_dir_name`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Catalog {
    #[serde(default)]
    pub items: Vec<Item>,
}

/// Danh mục dựng sẵn, dùng khi chưa có `catalog.json`.
///
/// Phần mềm ở đây đều lấy từ trang chủ của chính nhà phát hành — không qua
/// trang trung gian, không qua trình rút gọn liên kết.
const BUILTIN: &str = include_str!("../assets/catalog.json");

impl Catalog {
    /// Nạp danh mục: tệp người dùng trước, bản dựng sẵn sau.
    pub fn load() -> Self {
        let path = paths::catalog_file();
        if let Ok(raw) = std::fs::read_to_string(&path) {
            match serde_json::from_str::<Catalog>(&raw) {
                Ok(c) => return c.sanitized(),
                Err(e) => log::warn(&format!(
                    "Danh mục {} không đọc được ({e}), dùng bản dựng sẵn",
                    path.display()
                )),
            }
        }
        Self::builtin()
    }

    pub fn builtin() -> Self {
        serde_json::from_str::<Catalog>(BUILTIN)
            .unwrap_or_default()
            .sanitized()
    }

    /// Loại bỏ mục có đường dẫn không phải HTTPS.
    ///
    /// Lọc ở đây chứ không chỉ kiểm tra lúc tải: một mục không bao giờ tải
    /// được thì không nên xuất hiện trên giao diện ngay từ đầu.
    fn sanitized(mut self) -> Self {
        self.items.retain(|item| {
            let ok = item.url.starts_with("https://");
            if !ok {
                log::warn(&format!(
                    "Bỏ qua mục '{}': đường dẫn không dùng HTTPS",
                    item.name
                ));
            }
            ok
        });
        self
    }

    pub fn section(&self, section: Section) -> Vec<&Item> {
        self.items.iter().filter(|i| i.section == section).collect()
    }

    pub fn find(&self, id: &str) -> Option<&Item> {
        self.items.iter().find(|i| i.id == id)
    }
}

/// Kiểm tra đường dẫn trước khi tải.
pub fn validate_url(url: &str) -> Result<()> {
    if !url.starts_with("https://") {
        return Err(CoreError::other(
            "Chỉ tải qua HTTPS — đường dẫn này không an toàn",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn danh_muc_dung_san_doc_duoc() {
        let c = Catalog::builtin();
        assert!(!c.items.is_empty(), "danh mục dựng sẵn không được rỗng");
    }

    #[test]
    fn moi_muc_dung_san_deu_la_https() {
        for item in Catalog::builtin().items {
            assert!(
                item.url.starts_with("https://"),
                "mục '{}' phải dùng HTTPS",
                item.name
            );
        }
    }

    #[test]
    fn id_khong_duoc_trung() {
        let items = Catalog::builtin().items;
        let mut ids: Vec<&str> = items.iter().map(|i| i.id.as_str()).collect();
        ids.sort_unstable();
        let before = ids.len();
        ids.dedup();
        assert_eq!(before, ids.len(), "id trong danh mục bị trùng");
    }

    #[test]
    fn loai_bo_muc_khong_phai_https() {
        let raw = r#"{"items":[
            {"id":"a","name":"An toàn","description":"","url":"https://example.com/a.exe","section":"Utility"},
            {"id":"b","name":"Không an toàn","description":"","url":"http://example.com/b.exe","section":"Utility"}
        ]}"#;
        let c: Catalog = serde_json::from_str(raw).unwrap();
        let c = c.sanitized();
        assert_eq!(c.items.len(), 1);
        assert_eq!(c.items[0].id, "a");
    }

    #[test]
    fn tu_choi_duong_dan_khong_an_toan() {
        assert!(validate_url("http://example.com/a.exe").is_err());
        assert!(validate_url("ftp://example.com/a.exe").is_err());
        assert!(validate_url("https://example.com/a.exe").is_ok());
    }
}
