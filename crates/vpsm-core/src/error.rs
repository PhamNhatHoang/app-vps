use thiserror::Error;

/// Lỗi của lớp lõi. UI không bao giờ thấy chi tiết Win32 thô.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("Lỗi hệ thống Windows: {0}")]
    Windows(#[from] windows::core::Error),

    #[error("Lỗi đọc/ghi tệp: {0}")]
    Io(#[from] std::io::Error),

    #[error("Lỗi dữ liệu JSON: {0}")]
    Json(#[from] serde_json::Error),

    #[error("Yêu cầu quyền Administrator để thực hiện thao tác này.")]
    NeedAdmin,

    #[error("{0}")]
    Other(String),
}

pub type Result<T> = std::result::Result<T, CoreError>;

impl CoreError {
    pub fn other(msg: impl Into<String>) -> Self {
        CoreError::Other(msg.into())
    }
}
