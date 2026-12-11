//! Truy cập Registry trực tiếp qua Win32.
//!
//! Cố ý KHÔNG gọi `reg.exe` qua cmd: nối chuỗi lệnh là nguồn gốc lỗi
//! command injection trong các công cụ cùng loại, và exit code của `cmd`
//! không phản ánh việc ghi registry có thành công hay không.

use crate::error::{CoreError, Result};
use crate::winstr::{from_wide, wide};
use windows::core::PCWSTR;
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY, KEY_READ,
    KEY_WRITE, REG_DWORD, REG_OPTION_NON_VOLATILE, REG_SZ, REG_VALUE_TYPE,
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

/// Mở khóa để ghi, tạo mới nếu chưa có.
///
/// Dùng `RegCreateKeyExW` chứ không phải `RegOpenKeyExW`: một số khóa chính
/// sách chỉ xuất hiện sau khi được đặt lần đầu, nên mở-để-ghi thuần túy sẽ
/// thất bại ở đúng những máy cần cấu hình nhất.
fn open_write(root: HKEY, subkey: &str) -> Result<KeyHandle> {
    let sub = wide(subkey);
    let mut key = HKEY::default();
    let status = unsafe {
        RegCreateKeyExW(
            root,
            PCWSTR(sub.as_ptr()),
            None,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            None,
            &mut key,
            None,
        )
    };
    if status.is_err() {
        // Ghi registry máy luôn đòi quyền admin; đó là nguyên nhân gần như
        // duy nhất ở đây nên báo đúng thứ người dùng cần làm.
        return Err(CoreError::NeedAdmin);
    }
    Ok(KeyHandle(key))
}

/// Ghi giá trị REG_DWORD.
pub fn write_u32(root: HKEY, subkey: &str, value: &str, data: u32) -> Result<()> {
    let key = open_write(root, subkey)?;
    let name = wide(value);
    let bytes = data.to_le_bytes();
    let status = unsafe {
        RegSetValueExW(
            key.0,
            PCWSTR(name.as_ptr()),
            None,
            REG_DWORD,
            Some(&bytes),
        )
    };
    if status.is_err() {
        return Err(CoreError::other(format!(
            "Không ghi được giá trị {value} vào registry"
        )));
    }
    Ok(())
}

/// Ghi giá trị REG_SZ.
pub fn write_string(root: HKEY, subkey: &str, value: &str, data: &str) -> Result<()> {
    let key = open_write(root, subkey)?;
    let name = wide(value);
    // REG_SZ lưu UTF-16 kèm ký tự NUL kết thúc; thiếu NUL thì nhiều trình đọc
    // sẽ đọc lố sang vùng nhớ kế tiếp.
    let data_w = wide(data);
    let bytes: Vec<u8> = data_w.iter().flat_map(|c| c.to_le_bytes()).collect();
    let status =
        unsafe { RegSetValueExW(key.0, PCWSTR(name.as_ptr()), None, REG_SZ, Some(&bytes)) };
    if status.is_err() {
        return Err(CoreError::other(format!(
            "Không ghi được giá trị {value} vào registry"
        )));
    }
    Ok(())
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

