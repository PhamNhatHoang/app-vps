//! Giải phóng RAM bằng cách thu gọn working set của các tiến trình.
//!
//! `EmptyWorkingSet` đẩy các trang bộ nhớ của tiến trình ra standby list.
//! Đây KHÔNG phải phép màu: trang nào còn cần sẽ được nạp lại, nên lạm dụng
//! sẽ gây đọc đĩa. Giá trị thật của thao tác này là thu hồi phần working set
//! mà tiến trình đã không đụng tới từ lâu.
//!
//! Đo lượng giải phóng bằng RAM khả dụng của toàn hệ thống
//! (`GlobalMemoryStatusEx`). Bản VPSManager cũ đo heap .NET của chính nó rồi
//! báo cáo đó là "RAM đã tiết kiệm" — con số không liên quan gì tới sự thật.

use crate::error::Result;
use crate::metrics::memory;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::ProcessStatus::{EmptyWorkingSet, EnumProcesses};
use windows::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_QUOTA,
};

/// Số PID tối đa đọc một lượt. Máy chủ bận hiếm khi vượt 1024 tiến trình,
/// nhưng vẫn nới buffer và đọc lại nếu đầy.
const INITIAL_CAPACITY: usize = 1024;

#[derive(Debug, Clone, Default)]
pub struct TrimReport {
    /// Số tiến trình thu gọn được.
    pub trimmed: usize,
    /// Số tiến trình từ chối quyền — bình thường khi chưa chạy admin.
    pub denied: usize,
    /// RAM khả dụng tăng thêm, tính bằng MB. Có thể bằng 0.
    pub freed_mb: f64,
}

impl TrimReport {
    /// Câu mô tả ngắn cho nhật ký.
    pub fn summary(&self) -> String {
        let freed = if self.freed_mb >= 1.0 {
            format!("giải phóng {} MB", self.freed_mb.round() as i64)
        } else {
            "không thu hồi thêm được bộ nhớ".to_string()
        };
        if self.denied > 0 {
            format!(
                "{freed}, {} tiến trình (bỏ qua {} do thiếu quyền)",
                self.trimmed, self.denied
            )
        } else {
            format!("{freed}, {} tiến trình", self.trimmed)
        }
    }
}

/// Danh sách PID đang chạy.
fn process_ids() -> Result<Vec<u32>> {
    let mut buf = vec![0u32; INITIAL_CAPACITY];
    loop {
        let mut needed: u32 = 0;
        let cb = (buf.len() * std::mem::size_of::<u32>()) as u32;
        unsafe {
            EnumProcesses(buf.as_mut_ptr(), cb, &mut needed)?;
        }
        // Buffer vừa khít nghĩa là có thể đã bị cắt: nới gấp đôi và đọc lại.
        if needed >= cb {
            buf.resize(buf.len() * 2, 0);
            continue;
        }
        let count = needed as usize / std::mem::size_of::<u32>();
        buf.truncate(count);
        return Ok(buf);
    }
}

/// Thu gọn working set của mọi tiến trình mở được.
pub fn trim_all() -> Result<TrimReport> {
    let before = memory::read()?.avail_bytes;

    let mut report = TrimReport::default();
    for pid in process_ids()? {
        // PID 0 (Idle) và 4 (System) không mở được và cũng không nên động tới.
        if pid == 0 || pid == 4 {
            continue;
        }
        let handle = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_QUOTA,
                false,
                pid,
            )
        };
        let Ok(handle) = handle else {
            report.denied += 1;
            continue;
        };
        let guard = Handle(handle);
        if unsafe { EmptyWorkingSet(guard.0) }.is_ok() {
            report.trimmed += 1;
        } else {
            report.denied += 1;
        }
    }

    // Windows cần một nhịp để cập nhật thống kê sau khi dời trang.
    std::thread::sleep(std::time::Duration::from_millis(150));

    let after = memory::read()?.avail_bytes;
    report.freed_mb = after.saturating_sub(before) as f64 / (1024.0 * 1024.0);
    Ok(report)
}

struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}
