//! Thời gian cục bộ lấy trực tiếp từ Win32, tránh phụ thuộc crate chrono.

use serde::{Deserialize, Serialize};
use windows::Win32::System::SystemInformation::GetLocalTime;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalTime {
    pub year: u16,
    pub month: u16,
    pub day: u16,
    pub hour: u16,
    pub minute: u16,
    pub second: u16,
}

impl LocalTime {
    pub fn now() -> Self {
        let st = unsafe { GetLocalTime() };
        Self {
            year: st.wYear,
            month: st.wMonth,
            day: st.wDay,
            hour: st.wHour,
            minute: st.wMinute,
            second: st.wSecond,
        }
    }

    /// `01:04:40` — dùng cho đồng hồ System time.
    pub fn hms(&self) -> String {
        format!("{:02}:{:02}:{:02}", self.hour, self.minute, self.second)
    }

    /// `00:37` — nhãn thời gian cho mục hoạt động trong ngày.
    pub fn hm(&self) -> String {
        format!("{:02}:{:02}", self.hour, self.minute)
    }

    /// `08/12` — nhãn ngày cho mục hoạt động cũ hơn hôm nay.
    pub fn dm(&self) -> String {
        format!("{:02}/{:02}", self.day, self.month)
    }

    pub fn same_day(&self, other: &LocalTime) -> bool {
        self.year == other.year && self.month == other.month && self.day == other.day
    }

    /// Nhãn hiển thị trong danh sách hoạt động: giờ nếu hôm nay, ngày nếu cũ hơn.
    pub fn feed_label(&self, now: &LocalTime) -> String {
        if self.same_day(now) {
            self.hm()
        } else {
            self.dm()
        }
    }
}
