//! Tiện ích chuyển đổi chuỗi UTF-16 cho Win32.

/// Chuỗi UTF-16 kết thúc bằng NUL, dùng làm đầu vào cho các API `*W`.
pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Đọc chuỗi UTF-16 kết thúc bằng NUL từ buffer trả về của Win32.
pub fn from_wide(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}
