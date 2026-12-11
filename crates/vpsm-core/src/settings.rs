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
    /// CŨ — đã chuyển sang [`MachineSettings::auto_block_enabled`].
    ///
    /// Giữ lại chỉ để đọc được tệp của các bản trước và dọn giá trị sang chỗ
    /// mới đúng một lần. Đừng đọc trường này ở chỗ nào khác.
    pub auto_block_enabled: bool,
    /// CŨ — đã chuyển sang [`MachineSettings::auto_block_threshold`].
    pub auto_block_threshold: u32,
}

impl Settings {
    /// Ngưỡng mặc định khi tệp cấu hình chưa có giá trị.
    pub const DEFAULT_BLOCK_THRESHOLD: u32 = 5;

    /// Ngưỡng đang dùng, đã chặn các giá trị vô nghĩa.
    ///
    /// Ngưỡng 0 hoặc 1 sẽ chặn cả người gõ nhầm mật khẩu một lần, nên giá
    /// trị hỏng trong tệp không được phép biến bộ chặn thành cái bẫy.
    pub fn block_threshold(&self) -> u32 {
        self.auto_block_threshold.clamp(3, 100)
    }
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            ram_auto_clean_secs: 0,
            auto_block_enabled: false,
            auto_block_threshold: Self::DEFAULT_BLOCK_THRESHOLD,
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

/// Cấu hình của phần chạy nền, lưu theo MÁY chứ không theo người dùng.
///
/// Phải tách khỏi [`Settings`] vì dịch vụ nền chạy dưới tài khoản SYSTEM:
/// SYSTEM không có `%AppData%` của bạn, nên mọi thứ nó cần đọc đều phải nằm
/// trong `%ProgramData%`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MachineSettings {
    /// Nền chạy quét nhật ký và chặn IP dò mật khẩu.
    pub auto_block_enabled: bool,
    /// Số lần đăng nhập sai trong 30 phút thì chặn.
    pub auto_block_threshold: u32,

    /// Có bật ghi nhật ký gói bị chặn của tường lửa để biết ai vừa xin đăng nhập.
    pub knock_log_enabled: bool,
}

impl Default for MachineSettings {
    fn default() -> Self {
        Self {
            auto_block_enabled: false,
            auto_block_threshold: Settings::DEFAULT_BLOCK_THRESHOLD,
            knock_log_enabled: false,
        }
    }
}

impl MachineSettings {

    /// Ngưỡng chặn đang dùng, đã chặn các giá trị vô nghĩa.
    pub fn block_threshold(&self) -> u32 {
        self.auto_block_threshold.clamp(3, 100)
    }




    /// Dựng cấu hình máy từ tệp cấu hình người dùng của bản cũ.
    ///
    /// Tách riêng để kiểm thử được mà không cần tệp thật trên đĩa.
    pub fn from_user(old: &Settings) -> Self {
        Self {
            auto_block_enabled: old.auto_block_enabled,
            auto_block_threshold: old.auto_block_threshold,
            ..Self::default()
        }
    }

    /// Đọc cấu hình máy; lần đầu thì mang giá trị cũ từ `%AppData%` sang.
    ///
    /// Tệp hỏng quay về mặc định — mặc định ở đây là **tắt hết**, nên một
    /// tệp hỏng không bao giờ biến thành một duyệt đăng nhập đang khoá máy.
    pub fn load() -> Self {
        let path = paths::machine_settings_file();
        match std::fs::read_to_string(&path) {
            Ok(raw) => serde_json::from_str(&raw).unwrap_or_else(|e| {
                log::warn(&format!(
                    "Cấu hình nền {} không đọc được ({e}), dùng mặc định",
                    path.display()
                ));
                Self::default()
            }),
            Err(_) => {
                let moved = Self::from_user(&Settings::load());
                moved.save_reporting();
                moved
            }
        }
    }

    pub fn save(&self) -> Result<()> {
        paths::ensure_dirs()?;
        let json = serde_json::to_string_pretty(self)?;
        fsx::write_atomic(&paths::machine_settings_file(), &json)
    }

    pub fn save_reporting(&self) {
        if let Err(e) = self.save() {
            log::error(&format!(
                "Không lưu được cấu hình nền vào {}: {e}",
                paths::machine_settings_file().display()
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mang_duoc_cau_hinh_cu_sang_cau_hinh_may() {
        let old = Settings {
            ram_auto_clean_secs: 300,
            auto_block_enabled: true,
            auto_block_threshold: 9,
        };
        let new = MachineSettings::from_user(&old);
        assert!(new.auto_block_enabled);
        assert_eq!(new.auto_block_threshold, 9);
    }

    #[test]
    fn chan_cac_gia_tri_vo_nghia() {
        let s = MachineSettings {
            auto_block_threshold: 0,
            ..MachineSettings::default()
        };
        assert_eq!(s.block_threshold(), 3, "0 lần sai thì chặn cả người gõ nhầm");

        let s = MachineSettings {
            auto_block_threshold: 9_999,
            ..MachineSettings::default()
        };
        assert_eq!(s.block_threshold(), 100, "ngưỡng quá cao thì không bao giờ chặn ai");
    }
}

