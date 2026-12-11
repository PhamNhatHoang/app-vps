//! Truy cập Registry trực tiếp qua Win32.
//!
//! Cố ý KHÔNG gọi `reg.exe` qua cmd: nối chuỗi lệnh là nguồn gốc lỗi
//! command injection trong các công cụ cùng loại, và exit code của `cmd`
//! không phản ánh việc ghi registry có thành công hay không.

use crate::error::{CoreError, Result};
use crate::winstr::{from_wide, wide};
use windows::core::PCWSTR;
use windows::Win32::System::Registry::{
    RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, KEY_READ, REG_VALUE_TYPE,
};

pub use windows::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

/// RAII wrapper: đảm bảo handle luôn được đóng kể cả khi hàm thoát sớm.
struct KeyHandle(HKEY);

impl Drop for KeyHandle {
    fn drop(&mut self) {
        if !self.0 .0.is_null() {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

fn open_read(root: HKEY, subkey: &str) -> Result<KeyHandle> {
    let sub = wide(subkey);
    let mut key = HKEY::default();
    unsafe {
        RegOpenKeyExW(root, PCWSTR(sub.as_ptr()), None, KEY_READ, &mut key).ok()?;
    }
    Ok(KeyHandle(key))
}

/// Đọc giá trị REG_SZ / REG_EXPAND_SZ.
pub fn read_string(root: HKEY, subkey: &str, value: &str) -> Result<String> {
    let key = open_read(root, subkey)?;
    let name = wide(value);

    let mut kind = REG_VALUE_TYPE::default();
    let mut size: u32 = 0;

    unsafe {
        RegQueryValueExW(
            key.0,
            PCWSTR(name.as_ptr()),
            None,
            Some(&mut kind),
            None,
            Some(&mut size),
        )
        .ok()?;
    }

    if size == 0 {
        return Ok(String::new());
    }

    let mut buf = vec![0u8; size as usize];
    unsafe {
        RegQueryValueExW(
            key.0,
            PCWSTR(name.as_ptr()),
            None,
            Some(&mut kind),
            Some(buf.as_mut_ptr()),
            Some(&mut size),
        )
        .ok()?;
    }

    let wide_buf: Vec<u16> = buf
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();

    Ok(from_wide(&wide_buf))
}

/// Đọc giá trị REG_DWORD.
pub fn read_u32(root: HKEY, subkey: &str, value: &str) -> Result<u32> {
    let key = open_read(root, subkey)?;
    let name = wide(value);

    let mut kind = REG_VALUE_TYPE::default();
    let mut data: u32 = 0;
    let mut size: u32 = std::mem::size_of::<u32>() as u32;

    unsafe {
        RegQueryValueExW(
            key.0,
            PCWSTR(name.as_ptr()),
            None,
            Some(&mut kind),
            Some(&mut data as *mut u32 as *mut u8),
            Some(&mut size),
        )
        .ok()?;
    }

    Ok(data)
}

/// Đọc REG_DWORD, trả về `default` nếu khóa/giá trị không tồn tại.
pub fn read_u32_or(root: HKEY, subkey: &str, value: &str, default: u32) -> u32 {
    read_u32(root, subkey, value).unwrap_or(default)
}

/// Đọc REG_SZ, trả về chuỗi rỗng nếu không đọc được.
pub fn read_string_or_empty(root: HKEY, subkey: &str, value: &str) -> String {
    read_string(root, subkey, value).unwrap_or_default()
}

#[allow(dead_code)]
fn _assert_error_convertible(e: windows::core::Error) -> CoreError {
    e.into()
}
