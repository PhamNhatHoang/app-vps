//! Danh sách IP đã chặn, lưu ở `%ProgramData%`.
//!
//! Quy tắc tường lửa mới là nguồn sự thật — tệp này chỉ ghi nhớ *vì sao* mỗi
//! IP bị chặn và *khi nào*, thứ Windows Firewall không lưu lại. Vì vậy tệp
//! hỏng không làm mất hiệu lực chặn, chỉ mất phần chú thích.

use crate::error::Result;
use crate::time::LocalTime;
use crate::{fsx, log, paths};
use serde::{Deserialize, Serialize};

/// Chặn trên để tệp không phình vô hạn khi bị dò liên tục.
const MAX_ENTRIES: usize = 500;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockedIp {
    pub ip: String,
    pub at: LocalTime,
    pub reason: String,
    /// Số lần đăng nhập sai dẫn tới việc chặn; 0 nếu chặn thủ công.
    #[serde(default)]
    pub failed_attempts: u32,
}

#[derive(Debug, Default)]
pub struct BlockList {
    entries: Vec<BlockedIp>,
}

impl BlockList {
    pub fn load() -> Self {
        let path = paths::blocked_ips_file();
        let Ok(raw) = std::fs::read_to_string(&path) else {
            return Self::default();
        };
        match serde_json::from_str::<Vec<BlockedIp>>(&raw) {
            Ok(entries) => Self { entries },
            Err(e) => {
                log::warn(&format!(
                    "Danh sách IP chặn {} không đọc được ({e}), bắt đầu lại từ rỗng",
                    path.display()
                ));
                Self::default()
            }
        }
    }

    pub fn contains(&self, ip: &str) -> bool {
        self.entries.iter().any(|e| e.ip.eq_ignore_ascii_case(ip))
    }

    /// Thêm hoặc cập nhật một mục. Mục mới nhất đứng đầu.
    pub fn insert(&mut self, ip: &str, reason: impl Into<String>, failed_attempts: u32) {
        self.entries.retain(|e| !e.ip.eq_ignore_ascii_case(ip));
        self.entries.insert(
            0,
            BlockedIp {
                ip: ip.to_string(),
                at: LocalTime::now(),
                reason: reason.into(),
                failed_attempts,
            },
        );
        self.entries.truncate(MAX_ENTRIES);
    }

    pub fn remove(&mut self, ip: &str) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| !e.ip.eq_ignore_ascii_case(ip));
        self.entries.len() != before
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    pub fn all(&self) -> &[BlockedIp] {
        &self.entries
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn save(&self) -> Result<()> {
        paths::ensure_dirs()?;
        let json = serde_json::to_string_pretty(&self.entries)?;
        fsx::write_atomic(&paths::blocked_ips_file(), &json)
    }

    pub fn save_reporting(&self) {
        if let Err(e) = self.save() {
            log::error(&format!(
                "Không lưu được danh sách IP chặn vào {}: {e}",
                paths::blocked_ips_file().display()
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn them_trung_ip_thi_thay_the_chu_khong_nhan_doi() {
        let mut list = BlockList::default();
        list.insert("1.2.3.4", "lần đầu", 5);
        list.insert("1.2.3.4", "lần sau", 9);
        assert_eq!(list.len(), 1);
        assert_eq!(list.all()[0].reason, "lần sau");
        assert_eq!(list.all()[0].failed_attempts, 9);
    }

    #[test]
    fn so_sanh_ip_khong_phan_biet_hoa_thuong() {
        let mut list = BlockList::default();
        list.insert("2001:DB8::1", "thủ công", 0);
        assert!(list.contains("2001:db8::1"));
        assert!(list.remove("2001:db8::1"));
        assert!(list.is_empty());
    }

    #[test]
    fn muc_moi_nhat_dung_dau() {
        let mut list = BlockList::default();
        list.insert("1.1.1.1", "a", 0);
        list.insert("2.2.2.2", "b", 0);
        assert_eq!(list.all()[0].ip, "2.2.2.2");
    }
}
