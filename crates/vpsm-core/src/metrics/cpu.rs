//! Đo tải CPU toàn hệ thống bằng `GetSystemTimes`.
//!
//! Cách này rẻ hơn WMI rất nhiều và là cùng nguồn số liệu mà Task Manager dùng.
//! Lưu ý: `kernel` đã bao gồm `idle`, nên tổng thời gian = kernel + user.

use windows::Win32::Foundation::FILETIME;
use windows::Win32::System::Threading::GetSystemTimes;

#[inline]
fn to_u64(ft: FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
}

#[derive(Debug, Clone, Copy)]
struct Times {
    idle: u64,
    kernel: u64,
    user: u64,
}

fn read_times() -> Option<Times> {
    let mut idle = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    unsafe {
        GetSystemTimes(Some(&mut idle), Some(&mut kernel), Some(&mut user)).ok()?;
    }
    Some(Times {
        idle: to_u64(idle),
        kernel: to_u64(kernel),
        user: to_u64(user),
    })
}

/// Giữ mẫu đo trước đó để tính phần trăm theo khoảng thời gian giữa hai lần gọi.
///
/// Phải gọi `sample()` theo nhịp đều; lần gọi đầu tiên luôn trả về 0.
pub struct CpuSampler {
    prev: Option<Times>,
    last_value: f32,
}

impl CpuSampler {
    pub fn new() -> Self {
        Self {
            prev: read_times(),
            last_value: 0.0,
        }
    }

    /// Phần trăm tải CPU trong khoảng từ lần gọi trước đến bây giờ (0.0 - 100.0).
    pub fn sample(&mut self) -> f32 {
        let Some(cur) = read_times() else {
            return self.last_value;
        };

        if let Some(prev) = self.prev {
            // Bộ đếm có thể lùi khi hệ thống resume từ trạng thái ngủ.
            if cur.kernel >= prev.kernel && cur.user >= prev.user && cur.idle >= prev.idle {
                let total = (cur.kernel - prev.kernel) + (cur.user - prev.user);
                let idle = cur.idle - prev.idle;
                if total > 0 && idle <= total {
                    let busy = total - idle;
                    self.last_value =
                        ((busy as f64 * 100.0) / total as f64).clamp(0.0, 100.0) as f32;
                }
            }
        }

        self.prev = Some(cur);
        self.last_value
    }

    pub fn last(&self) -> f32 {
        self.last_value
    }
}

impl Default for CpuSampler {
    fn default() -> Self {
        Self::new()
    }
}
