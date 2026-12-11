//! Thao tác tệp an toàn.

use crate::error::Result;
use crate::winstr::wide;
use std::path::Path;
use windows::core::PCWSTR;
use windows::Win32::Storage::FileSystem::{
    MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
};

/// Ghi tệp theo kiểu ghi tạm rồi thay thế nguyên khối.
///
/// `std::fs::rename` trên Windows báo lỗi nếu tệp đích đã tồn tại, còn
/// xóa-rồi-đổi-tên để lại khoảng thời gian tệp biến mất. `MoveFileExW` với cờ
/// `REPLACE_EXISTING` thay thế trong một bước, nên tệp đích không bao giờ ở
/// trạng thái ghi dở kể cả khi tiến trình bị dừng giữa chừng.
pub fn write_atomic(path: &Path, content: &str) -> Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, content)?;

    let from = wide(&tmp.to_string_lossy());
    let to = wide(&path.to_string_lossy());

    unsafe {
        MoveFileExW(
            PCWSTR(from.as_ptr()),
            PCWSTR(to.as_ptr()),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    }
    .inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })?;

    Ok(())
}
