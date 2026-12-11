//! Định dạng số liệu cho hiển thị.

/// `9.6%` — CPU cần một chữ số thập phân vì dao động liên tục.
pub fn percent1(v: f32) -> String {
    format!("{v:.1}%")
}

/// `86%` — RAM và đĩa chỉ cần số nguyên.
pub fn percent0(v: f32) -> String {
    format!("{}%", v.round() as i64)
}

/// `4.5 GB trống` khi dưới 100 GB, `405 GB trống` khi lớn hơn.
pub fn free_gb(gb: f64) -> String {
    if gb >= 100.0 {
        format!("{} GB trống", gb.round() as i64)
    } else {
        format!("{gb:.1} GB trống")
    }
}
