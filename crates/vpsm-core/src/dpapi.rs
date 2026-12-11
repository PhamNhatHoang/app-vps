//! Mã hoá chuỗi bí mật bằng DPAPI, phạm vi MÁY.
//!
//! Dùng cho token bot Telegram. Token nằm trong `%ProgramData%` để dịch vụ
//! chạy dưới SYSTEM đọc được, mà thư mục đó thì mọi Administrator đều đọc
//! được — nên để token trần trong JSON là đưa nó theo mọi bản sao lưu, mọi
//! lần chụp ổ đĩa, mọi lần gửi tệp cấu hình đi hỏi ai đó.
//!
//! Phạm vi máy chứ không phải phạm vi người dùng: dịch vụ SYSTEM và giao
//! diện chạy dưới tài khoản của bạn phải đọc được cùng một chuỗi.
//!
//! **Điều này KHÔNG chống được người đã là Administrator trên chính máy đó**
//! — họ chạy được `CryptUnprotectData` y như chương trình này. Nó chống lộ
//! khi tệp rời khỏi máy, đó là tất cả những gì DPAPI hứa.

use crate::error::{CoreError, Result};
use windows::Win32::Foundation::{LocalFree, HLOCAL};
use windows::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPT_INTEGER_BLOB, CRYPTPROTECT_LOCAL_MACHINE,
    CRYPTPROTECT_UI_FORBIDDEN,
};

/// Cờ chung cho cả hai chiều: không bao giờ hiện hộp thoại (dịch vụ nền
/// không có màn hình để hiện), và khoá theo máy chứ không theo người dùng.
const FLAGS: u32 = CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN;

/// Mã hoá một chuỗi, trả về dạng hex để nhét vừa vào JSON.
///
/// Hex chứ không phải base64 chỉ vì không phải kéo thêm một thư viện cho
/// đúng một việc; tốn gấp đôi số ký tự của một token dài 46 ký tự là không
/// đáng kể.
pub fn protect(plain: &str) -> Result<String> {
    if plain.is_empty() {
        return Ok(String::new());
    }

    let mut input = plain.as_bytes().to_vec();
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: input.len() as u32,
        pbData: input.as_mut_ptr(),
    };
    let mut out = CRYPT_INTEGER_BLOB::default();

    unsafe { CryptProtectData(&in_blob, None, None, None, None, FLAGS, &mut out) }
        .map_err(|e| CoreError::other(format!("không mã hoá được chuỗi bí mật: {e}")))?;

    let bytes = unsafe { std::slice::from_raw_parts(out.pbData, out.cbData as usize) }.to_vec();
    unsafe { free(&out) };

    Ok(to_hex(&bytes))
}

/// Giải mã chuỗi do [`protect`] tạo ra.
///
/// Thất bại khi tệp cấu hình được chép sang máy khác — đó đúng là điều mong
/// muốn, và người gọi phải xử lý nó như "chưa có token", không phải như lỗi
/// hệ thống.
pub fn unprotect(stored: &str) -> Result<String> {
    if stored.is_empty() {
        return Ok(String::new());
    }

    let mut input =
        from_hex(stored).ok_or_else(|| CoreError::other("chuỗi bí mật đã lưu không hợp lệ"))?;
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: input.len() as u32,
        pbData: input.as_mut_ptr(),
    };
    let mut out = CRYPT_INTEGER_BLOB::default();

    unsafe { CryptUnprotectData(&in_blob, None, None, None, None, FLAGS, &mut out) }.map_err(
        |e| CoreError::other(format!("không giải mã được chuỗi bí mật (tệp của máy khác?): {e}")),
    )?;

    let bytes = unsafe { std::slice::from_raw_parts(out.pbData, out.cbData as usize) }.to_vec();
    unsafe { free(&out) };

    String::from_utf8(bytes).map_err(|_| CoreError::other("chuỗi bí mật đã lưu không phải UTF-8"))
}

/// Giải phóng bộ nhớ DPAPI cấp phát. Bỏ qua lỗi: không còn gì cứu được.
unsafe fn free(blob: &CRYPT_INTEGER_BLOB) {
    if !blob.pbData.is_null() {
        unsafe {
            let _ = LocalFree(Some(HLOCAL(blob.pbData as *mut core::ffi::c_void)));
        }
    }
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn from_hex(text: &str) -> Option<Vec<u8>> {
    let text = text.trim();
    if text.len() % 2 != 0 || text.is_empty() {
        return None;
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(text.len() / 2);
    for pair in bytes.chunks(2) {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push((hi * 16 + lo) as u8);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_di_va_ve_khong_doi() {
        let data = vec![0u8, 1, 15, 16, 127, 128, 255];
        let hex = to_hex(&data);
        assert_eq!(hex, "00010f107f80ff");
        assert_eq!(from_hex(&hex), Some(data));
    }

    #[test]
    fn tu_choi_hex_hong() {
        assert_eq!(from_hex(""), None);
        assert_eq!(from_hex("abc"), None, "số ký tự lẻ");
        assert_eq!(from_hex("zz"), None, "không phải chữ số hex");
    }

    #[test]
    fn chuoi_rong_khong_can_ma_hoa() {
        assert_eq!(protect("").unwrap(), "");
        assert_eq!(unprotect("").unwrap(), "");
    }
}
