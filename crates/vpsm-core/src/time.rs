//! Thời gian cục bộ lấy trực tiếp từ Win32, tránh phụ thuộc crate chrono.

use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::SYSTEMTIME;
use windows::Win32::System::SystemInformation::GetLocalTime;
use windows::Win32::System::Time::SystemTimeToTzSpecificLocalTime;

/// So sánh theo thứ tự thời gian: năm trước, rồi tháng, ngày, giờ, phút, giây.
/// Thứ tự khai báo trường quyết định thứ tự so sánh của `derive(Ord)`, nên
/// các trường PHẢI giữ nguyên thứ tự từ lớn tới nhỏ.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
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

    /// `11/12 02:48` — nhãn đầy đủ cho nhật ký đăng nhập.
    pub fn dm_hm(&self) -> String {
        format!("{} {}", self.dm(), self.hm())
    }

    /// Số phút tính từ `earlier` tới `self`. Âm nếu `earlier` ở tương lai.
    pub fn minutes_since(&self, earlier: &LocalTime) -> i64 {
        self.total_minutes() - earlier.total_minutes()
    }

    /// Thời điểm sau `minutes` phút nữa. Số âm là lùi về quá khứ.
    ///
    /// Cộng thẳng vào trường `minute` sẽ sai ngay khi qua nửa đêm hoặc cuối
    /// tháng, nên quy về mốc phút tuyệt đối rồi dựng lại ngày tháng.
    pub fn plus_minutes(&self, minutes: i64) -> LocalTime {
        let total = self.total_minutes() + minutes;
        let days = total.div_euclid(24 * 60);
        let rest = total.rem_euclid(24 * 60);
        let (year, month, day) = civil_from_days(days);
        LocalTime {
            year: year as u16,
            month: month as u16,
            day: day as u16,
            hour: (rest / 60) as u16,
            minute: (rest % 60) as u16,
            second: self.second,
        }
    }

    /// Mốc phút tuyệt đối, dùng để trừ hai thời điểm — và để đóng dấu thời gian
    /// lên những thứ phải tự hết hạn, như nút bấm trong tin nhắn Telegram.
    ///
    /// Không thể chỉ trừ từng trường: 00:05 ngày hôm sau trừ 23:55 hôm trước
    /// phải ra 10 phút, không phải âm.
    pub fn total_minutes(&self) -> i64 {
        days_from_civil(self.year as i64, self.month as i64, self.day as i64) * 24 * 60
            + self.hour as i64 * 60
            + self.minute as i64
    }
}

/// Số ngày từ 1970-01-01 tới một ngày dương lịch.
///
/// Thuật toán của Howard Hinnant: đúng với mọi ngày trong lịch Gregory, kể cả
/// năm nhuận thế kỷ, và không cần bảng tra.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// Ngày dương lịch từ số ngày tính từ 1970-01-01 — phép ngược của
/// [`days_from_civil`], cũng theo thuật toán của Howard Hinnant.
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Đọc mốc thời gian UTC dạng `2026-12-11T02:48:26.1234567Z` của Event Log và
/// đổi sang giờ địa phương.
///
/// Phải đổi múi giờ bằng `SystemTimeToTzSpecificLocalTime` chứ không cộng trừ
/// thủ công: hàm này áp dụng đúng quy tắc giờ mùa hè của từng vùng, kể cả cho
/// các mốc trong quá khứ.
pub fn parse_utc_iso8601(text: &str) -> Option<LocalTime> {
    let (date, rest) = text.split_once('T')?;
    let mut d = date.split('-');
    let year: u16 = d.next()?.parse().ok()?;
    let month: u16 = d.next()?.parse().ok()?;
    let day: u16 = d.next()?.parse().ok()?;

    let time = rest.trim_end_matches('Z');
    let time = time.split('.').next()?;
    let mut t = time.split(':');
    let hour: u16 = t.next()?.parse().ok()?;
    let minute: u16 = t.next()?.parse().ok()?;
    let second: u16 = t.next().unwrap_or("0").parse().ok()?;

    let utc = SYSTEMTIME {
        wYear: year,
        wMonth: month,
        wDay: day,
        wHour: hour,
        wMinute: minute,
        wSecond: second,
        wDayOfWeek: 0,
        wMilliseconds: 0,
    };

    let mut local = SYSTEMTIME::default();
    unsafe { SystemTimeToTzSpecificLocalTime(None, &utc, &mut local) }.ok()?;

    Some(LocalTime {
        year: local.wYear,
        month: local.wMonth,
        day: local.wDay,
        hour: local.wHour,
        minute: local.wMinute,
        second: local.wSecond,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(year: u16, month: u16, day: u16, hour: u16, minute: u16) -> LocalTime {
        LocalTime {
            year,
            month,
            day,
            hour,
            minute,
            second: 0,
        }
    }

    #[test]
    fn cong_phut_qua_moi_ranh_gioi() {
        assert_eq!(t(2026, 12, 11, 23, 55).plus_minutes(15), t(2026, 12, 12, 0, 10));
        assert_eq!(t(2026, 12, 31, 23, 50).plus_minutes(20), t(2027, 1, 1, 0, 10));
        assert_eq!(t(2028, 2, 28, 23, 50).plus_minutes(20), t(2028, 2, 29, 0, 10));
        assert_eq!(t(2027, 2, 28, 23, 50).plus_minutes(20), t(2027, 3, 1, 0, 10));
        assert_eq!(t(2026, 12, 11, 0, 5).plus_minutes(-10), t(2026, 12, 10, 23, 55));
    }

    #[test]
    fn cong_roi_tru_thi_ve_cho_cu() {
        let moc = t(2026, 12, 11, 13, 7);
        for phut in [1, 15, 60, 1440, 100_000] {
            assert_eq!(moc.plus_minutes(phut).minutes_since(&moc), phut);
        }
    }

    #[test]
    fn tru_thoi_gian_qua_ranh_gioi_ngay() {
        let truoc = t(2026, 12, 10, 23, 55);
        let sau = t(2026, 12, 11, 0, 5);
        assert_eq!(sau.minutes_since(&truoc), 10);
        assert_eq!(truoc.minutes_since(&sau), -10);
    }

    #[test]
    fn tru_thoi_gian_qua_ranh_gioi_nam() {
        assert_eq!(
            t(2027, 1, 1, 0, 0).minutes_since(&t(2026, 12, 31, 23, 0)),
            60
        );
    }

    #[test]
    fn tinh_dung_nam_nhuan() {
        // 2024 nhuận nên có 29/02; 2100 thì không.
        assert_eq!(
            t(2024, 3, 1, 0, 0).minutes_since(&t(2024, 2, 28, 0, 0)),
            2 * 24 * 60
        );
        assert_eq!(
            t(2100, 3, 1, 0, 0).minutes_since(&t(2100, 2, 28, 0, 0)),
            24 * 60
        );
    }

    #[test]
    fn sap_xep_theo_thu_tu_thoi_gian() {
        let mut v = [
            t(2026, 1, 5, 0, 0),
            t(2026, 12, 1, 0, 0),
            t(2025, 6, 1, 0, 0),
        ];
        v.sort();
        assert_eq!(v[0].year, 2025);
        assert_eq!(v[2].month, 12);
    }

    #[test]
    fn doc_duoc_moc_iso8601() {
        let parsed = parse_utc_iso8601("2026-12-11T02:48:26.1234567Z").unwrap();
        // Không khẳng định giờ cụ thể vì phụ thuộc múi giờ máy chạy test,
        // nhưng mốc phải nằm sát thời điểm UTC đã cho (lệch tối đa 14 giờ).
        let utc_ref = t(2026, 12, 11, 2, 48);
        assert!(parsed.minutes_since(&utc_ref).abs() <= 14 * 60);
    }

    #[test]
    fn tu_choi_chuoi_sai_dinh_dang() {
        assert!(parse_utc_iso8601("").is_none());
        assert!(parse_utc_iso8601("khong-phai-thoi-gian").is_none());
        assert!(parse_utc_iso8601("2026-12-11").is_none());
    }
}
