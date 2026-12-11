//! Cấu hình người dùng, lưu ở `%AppData%`.
//!
//! Tệp hỏng không bao giờ được làm sập ứng dụng: đọc thất bại thì quay về
//! mặc định. Nhưng GHI thất bại thì phải báo — bản cũ nuốt im lặng lỗi ghi
//! và người dùng mất cấu hình mà không biết vì sao.

use crate::error::Result;
use crate::{fsx, log, paths};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Chu kỳ tự dọn RAM, tính bằng giây. `0` nghĩa là tắt.
    pub ram_auto_clean_secs: u64,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            ram_auto_clean_secs: 0,
        }
    }
}

impl Settings {
    pub fn load() -> Self {
        let path = paths::settings_file();
        let Ok(raw) = std::fs::read_to_string(&path) else {
            return Self::default();
        };
        serde_json::from_str(&raw).unwrap_or_else(|e| {
            log::warn(&format!(
                "Cấu hình {} không đọc được ({e}), dùng mặc định",
                path.display()
            ));
            Self::default()
        })
    }

    pub fn save(&self) -> Result<()> {
        paths::ensure_dirs()?;
        let json = serde_json::to_string_pretty(self)?;
        fsx::write_atomic(&paths::settings_file(), &json)
    }

    pub fn save_reporting(&self) {
        if let Err(e) = self.save() {
            log::error(&format!(
                "Không lưu được cấu hình vào {}: {e}",
                paths::settings_file().display()
            ));
        }
    }
}
