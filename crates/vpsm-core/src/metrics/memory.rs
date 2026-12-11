//! Số liệu RAM vật lý qua `GlobalMemoryStatusEx`.
//!
//! Đây là nguồn duy nhất đúng để báo "đã giải phóng bao nhiêu RAM" — đo heap
//! của chính tiến trình (như bản VPSManager cũ làm) cho ra con số vô nghĩa.

use crate::error::Result;
use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};

#[derive(Debug, Clone, Copy, Default)]
pub struct MemoryInfo {
    pub total_bytes: u64,
    pub avail_bytes: u64,
    pub used_bytes: u64,
    /// Phần trăm RAM đang dùng, do chính Windows tính.
    pub load_percent: u32,
}

impl MemoryInfo {
    pub fn total_gb(&self) -> f64 {
        self.total_bytes as f64 / (1024.0 * 1024.0 * 1024.0)
    }
    pub fn avail_gb(&self) -> f64 {
        self.avail_bytes as f64 / (1024.0 * 1024.0 * 1024.0)
    }
    pub fn used_gb(&self) -> f64 {
        self.used_bytes as f64 / (1024.0 * 1024.0 * 1024.0)
    }
}

pub fn read() -> Result<MemoryInfo> {
    let mut status = MEMORYSTATUSEX {
        dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    unsafe {
        GlobalMemoryStatusEx(&mut status)?;
    }
    Ok(MemoryInfo {
        total_bytes: status.ullTotalPhys,
        avail_bytes: status.ullAvailPhys,
        used_bytes: status.ullTotalPhys.saturating_sub(status.ullAvailPhys),
        load_percent: status.dwMemoryLoad,
    })
}
