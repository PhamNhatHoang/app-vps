//! Dung lượng ổ đĩa qua `GetDiskFreeSpaceExW`.

use crate::error::Result;
use crate::winstr::wide;
use windows::core::PCWSTR;
use windows::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

#[derive(Debug, Clone, Default)]
pub struct DiskInfo {
    /// Nhãn hiển thị, ví dụ `C:`
    pub label: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub used_bytes: u64,
    pub used_percent: f32,
}

impl DiskInfo {
    pub fn free_gb(&self) -> f64 {
        self.free_bytes as f64 / (1024.0 * 1024.0 * 1024.0)
    }
    pub fn total_gb(&self) -> f64 {
        self.total_bytes as f64 / (1024.0 * 1024.0 * 1024.0)
    }
}

/// `root` là thư mục gốc của ổ, ví dụ `C:\`.
pub fn read(root: &str) -> Result<DiskInfo> {
    let w = wide(root);
    let mut free_to_caller: u64 = 0;
    let mut total: u64 = 0;
    let mut total_free: u64 = 0;

    unsafe {
        GetDiskFreeSpaceExW(
            PCWSTR(w.as_ptr()),
            Some(&mut free_to_caller),
            Some(&mut total),
            Some(&mut total_free),
        )?;
    }

    let used = total.saturating_sub(total_free);
    let used_percent = if total > 0 {
        (used as f64 * 100.0 / total as f64) as f32
    } else {
        0.0
    };

    Ok(DiskInfo {
        label: root.trim_end_matches(['\\', '/']).to_string(),
        total_bytes: total,
        free_bytes: total_free,
        used_bytes: used,
        used_percent,
    })
}

/// Ổ chứa thư mục Windows — thường là `C:`.
pub fn system_drive() -> String {
    std::env::var("SystemDrive")
        .map(|d| format!("{d}\\"))
        .unwrap_or_else(|_| "C:\\".to_string())
}
