//! Các thao tác có tác động lên hệ thống.
//!
//! Mỗi hàm ở đây trả về một `Outcome` mô tả kết quả bằng tiếng Việt, đã sẵn
//! sàng để ghi vào nhật ký và hiển thị trên thanh trạng thái. Lớp giao diện
//! không bao giờ phải tự diễn giải mã lỗi Win32.

pub mod account;
pub mod agent_service;
pub mod download;
pub mod eventlog;
pub mod firewall;
pub mod ipscope;
pub mod knock;
pub mod lockout;
pub mod power;
pub mod ram;
pub mod rdp;
pub mod restart;
pub mod security;
pub mod service;
pub mod temp;
pub mod timesync;
pub mod tune;

use crate::audit::Category;

/// Kết quả một thao tác, đã diễn giải thành câu hoàn chỉnh.
#[derive(Debug, Clone)]
pub struct Outcome {
    pub ok: bool,
    pub category: Category,
    /// Câu mô tả việc đã xảy ra, ví dụ `Tối ưu RAM: giải phóng 412 MB`.
    pub message: String,
}

impl Outcome {
    pub fn ok(category: Category, message: impl Into<String>) -> Self {
        Self {
            ok: true,
            category,
            message: message.into(),
        }
    }

    pub fn fail(category: Category, message: impl Into<String>) -> Self {
        Self {
            ok: false,
            category,
            message: message.into(),
        }
    }

    /// Phần sau dấu hai chấm của câu mô tả.
    ///
    /// Câu đầy đủ (`Tải 7-Zip: tải xong 1.5 MB`) hợp cho nhật ký, nhưng dòng
    /// trạng thái cạnh một mục đã mang sẵn tên mục nên lặp lại là thừa.
    pub fn message_tail(&self) -> String {
        match self.message.split_once(": ") {
            Some((_, tail)) => tail.to_string(),
            None => self.message.clone(),
        }
    }

    /// Gói một `Result` thành `Outcome`: thành công giữ nguyên câu mô tả,
    /// thất bại ghép tiền tố thao tác với nguyên nhân thật.
    pub fn from_result(
        category: Category,
        label: &str,
        result: crate::error::Result<String>,
    ) -> Self {
        match result {
            Ok(detail) if detail.is_empty() => Self::ok(category, label.to_string()),
            Ok(detail) => Self::ok(category, format!("{label}: {detail}")),
            Err(e) => Self::fail(category, format!("{label} thất bại — {e}")),
        }
    }
}
