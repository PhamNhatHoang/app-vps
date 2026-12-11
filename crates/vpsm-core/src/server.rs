//! Thông tin định danh máy chủ hiển thị ở panel "Server".

use crate::error::Result;
use crate::registry::{self, HKEY_LOCAL_MACHINE};
use crate::time::LocalTime;
use crate::winstr::from_wide;
use windows::Win32::System::SystemInformation::{
    ComputerNamePhysicalDnsHostname, GetComputerNameExW, GetTickCount64,
};
use windows::Win32::System::Time::GetDynamicTimeZoneInformation;
use windows::Win32::System::WindowsProgramming::GetUserNameW;

const REG_CURRENT_VERSION: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
pub const REG_RDP_TCP: &str =
    r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp";

#[derive(Debug, Clone, Default)]
pub struct ServerInfo {
    pub hostname: String,
    pub os_name: String,
    pub username: String,
    pub rdp_port: u32,
    /// Thời gian máy đã chạy, tính bằng giây.
    pub uptime_secs: u64,
    /// Ví dụ: `UTC+07:00 · SE Asia Standard Time`
    pub timezone: String,
    pub system_time: LocalTime,
}

impl ServerInfo {
    /// `5h 14m`
    pub fn uptime_text(&self) -> String {
        let total_min = self.uptime_secs / 60;
        let days = total_min / (60 * 24);
        let hours = (total_min / 60) % 24;
        let mins = total_min % 60;
        if days > 0 {
            format!("{days}d {hours}h {mins}m")
        } else {
            format!("{hours}h {mins}m")
        }
    }
}

pub fn hostname() -> String {
    let mut size: u32 = 0;
    unsafe {
        // Gọi lần đầu với buffer rỗng để lấy kích thước cần thiết.
        let _ = GetComputerNameExW(ComputerNamePhysicalDnsHostname, None, &mut size);
    }
    if size == 0 {
        return String::new();
    }
    let mut buf = vec![0u16; size as usize];
    unsafe {
        if GetComputerNameExW(
            ComputerNamePhysicalDnsHostname,
            Some(windows::core::PWSTR(buf.as_mut_ptr())),
            &mut size,
        )
        .is_err()
        {
            return String::new();
        }
    }
    from_wide(&buf)
}

pub fn username() -> String {
    let mut size: u32 = 0;
    unsafe {
        // Lần gọi đầu luôn "thất bại" với ERROR_INSUFFICIENT_BUFFER nhưng điền `size`.
        let _ = GetUserNameW(None, &mut size);
    }
    if size == 0 {
        return String::new();
    }
    let mut buf = vec![0u16; size as usize];
    unsafe {
        if GetUserNameW(Some(windows::core::PWSTR(buf.as_mut_ptr())), &mut size).is_err() {
            return String::new();
        }
    }
    from_wide(&buf)
}

/// Tên hệ điều hành.
///
/// `ProductName` trong registry vẫn ghi "Windows 10" trên Windows 11 — đây là
/// hành vi đã biết của Microsoft. Phải dựa vào số build (>= 22000) để phân biệt.
pub fn os_name() -> String {
    let product =
        registry::read_string_or_empty(HKEY_LOCAL_MACHINE, REG_CURRENT_VERSION, "ProductName");
    if product.is_empty() {
        return "Windows".to_string();
    }

    let build: u32 = registry::read_string_or_empty(
        HKEY_LOCAL_MACHINE,
        REG_CURRENT_VERSION,
        "CurrentBuildNumber",
    )
    .trim()
    .parse()
    .unwrap_or(0);

    if build >= 22000 && product.contains("Windows 10") {
        product.replace("Windows 10", "Windows 11")
    } else {
        product
    }
}

pub fn rdp_port() -> u32 {
    registry::read_u32_or(HKEY_LOCAL_MACHINE, REG_RDP_TCP, "PortNumber", 3389)
}

pub fn uptime_secs() -> u64 {
    unsafe { GetTickCount64() / 1000 }
}

pub fn timezone() -> String {
    let mut tz = Default::default();
    let _ = unsafe { GetDynamicTimeZoneInformation(&mut tz) };

    // Win32 định nghĩa: UTC = giờ địa phương + Bias (phút).
    // Nên lệch múi giờ hiển thị là số đối của Bias.
    let offset_min = -tz.Bias;
    let sign = if offset_min < 0 { '-' } else { '+' };
    let abs = offset_min.abs();
    let name = from_wide(&tz.StandardName);

    let offset = format!("UTC{sign}{:02}:{:02}", abs / 60, abs % 60);
    if name.is_empty() {
        offset
    } else {
        format!("{offset} · {name}")
    }
}

pub fn collect() -> Result<ServerInfo> {
    Ok(ServerInfo {
        hostname: hostname(),
        os_name: os_name(),
        username: username(),
        rdp_port: rdp_port(),
        uptime_secs: uptime_secs(),
        timezone: timezone(),
        system_time: LocalTime::now(),
    })
}
