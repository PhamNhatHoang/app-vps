//! Các tinh chỉnh Windows cho VPS cấu hình thấp.
//!
//! Giao diện đã bỏ tab "Tối ưu" nên hiện không có màn hình nào gọi tới đây;
//! mô-đun vẫn đứng vì nó là một phần của thư viện lõi, có kiểm thử riêng và
//! `examples/ops.rs` vẫn chạy qua nó.
//!
//! Nguyên tắc của cả tab này:
//!
//! 1. **Đọc được trạng thái thật.** Mỗi mục đều biết hiện đang bật hay tắt,
//!    nên giao diện hiển thị sự thật chứ không phải thứ người dùng vừa bấm.
//! 2. **Đảo ngược được.** Không có mục nào chỉ đi một chiều.
//! 3. **Không đụng tới bảo mật.** Windows Update, Defender và Firewall không
//!    có mặt ở đây. Bản tiền nhiệm tắt chúng cho "nhẹ máy" và biến VPS thành
//!    mục tiêu dễ — đó là cái giá không ai nói với người dùng.

use crate::error::Result;
use crate::ops::{power, service};
use crate::proc;
use crate::registry::{self, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

const REG_VISUAL_FX: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\VisualEffects";
const REG_POWER: &str = r"SYSTEM\CurrentControlSet\Control\Power";

/// Một mục tinh chỉnh.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tune {
    /// Sơ đồ nguồn Hiệu năng cao.
    HighPerformance,
    /// Tắt hiệu ứng động của Explorer.
    VisualEffects,
    /// Tắt SysMain (SuperFetch) — nạp trước ứng dụng, vô ích trên VPS.
    SysMain,
    /// Tắt Windows Search — lập chỉ mục tốn I/O liên tục.
    WindowsSearch,
    /// Tắt ngủ đông — thu hồi `hiberfil.sys` bằng đúng dung lượng RAM.
    Hibernate,
}

pub const ALL: &[Tune] = &[
    Tune::HighPerformance,
    Tune::VisualEffects,
    Tune::SysMain,
    Tune::WindowsSearch,
    Tune::Hibernate,
];

/// Trạng thái một mục, đã sẵn sàng hiển thị.
#[derive(Debug, Clone)]
pub struct Status {
    pub tune: Tune,
    /// Đã ở trạng thái tối ưu chưa.
    pub applied: bool,
    /// Mô tả trạng thái hiện tại, ví dụ `Đã dừng · Đã tắt`.
    pub detail: String,
    /// Mục này không áp dụng được trên máy hiện tại (ví dụ dịch vụ không có).
    pub available: bool,
}

impl Tune {
    pub fn id(&self) -> &'static str {
        match self {
            Tune::HighPerformance => "high-performance",
            Tune::VisualEffects => "visual-effects",
            Tune::SysMain => "sysmain",
            Tune::WindowsSearch => "windows-search",
            Tune::Hibernate => "hibernate",
        }
    }

    pub fn title(&self) -> &'static str {
        match self {
            Tune::HighPerformance => "Sơ đồ nguồn Hiệu năng cao",
            Tune::VisualEffects => "Tắt hiệu ứng giao diện",
            Tune::SysMain => "Tắt SysMain (SuperFetch)",
            Tune::WindowsSearch => "Tắt Windows Search",
            Tune::Hibernate => "Tắt ngủ đông",
        }
    }

    /// Vì sao nên bật — câu này hiện ngay dưới tiêu đề.
    pub fn reason(&self) -> &'static str {
        match self {
            Tune::HighPerformance => {
                "Sơ đồ Cân bằng hạ xung nhịp khi tải thấp, làm thao tác qua RDP có độ trễ ở nhịp đầu."
            }
            Tune::VisualEffects => {
                "Hiệu ứng động phải vẽ lại nhiều khung hình, mỗi khung đều phải truyền qua RDP."
            }
            Tune::SysMain => {
                "Nạp trước ứng dụng vào RAM dựa trên thói quen người dùng — vô nghĩa trên máy chủ."
            }
            Tune::WindowsSearch => {
                "Lập chỉ mục toàn ổ đĩa chạy ngầm liên tục; VPS hiếm khi cần tìm kiếm tệp."
            }
            Tune::Hibernate => {
                "Thu hồi tệp hiberfil.sys, lớn bằng đúng dung lượng RAM. Máy ảo không ngủ đông."
            }
        }
    }

    /// Thao tác này có cần quyền Administrator không.
    pub fn needs_admin(&self) -> bool {
        !matches!(self, Tune::VisualEffects)
    }

    fn service_name(&self) -> Option<&'static str> {
        match self {
            Tune::SysMain => Some("SysMain"),
            Tune::WindowsSearch => Some("WSearch"),
            _ => None,
        }
    }

    /// Đọc trạng thái hiện tại.
    pub fn status(&self) -> Status {
        match self {
            Tune::HighPerformance => match power::active_scheme() {
                Ok(guid) => Status {
                    tune: *self,
                    applied: guid == power::HIGH_PERFORMANCE,
                    detail: format!("Đang dùng: {}", power::scheme_name(&guid)),
                    available: true,
                },
                Err(_) => unavailable(*self, "Không đọc được sơ đồ nguồn"),
            },

            Tune::VisualEffects => {
                // 2 = "Điều chỉnh để có hiệu suất tốt nhất" trong Windows.
                let v =
                    registry::read_u32_or(HKEY_CURRENT_USER, REG_VISUAL_FX, "VisualFXSetting", 0);
                Status {
                    tune: *self,
                    applied: v == 2,
                    detail: match v {
                        1 => "Đang ưu tiên hình thức".to_string(),
                        2 => "Đang ưu tiên hiệu suất".to_string(),
                        3 => "Đang dùng thiết lập tùy chỉnh".to_string(),
                        _ => "Đang để Windows tự chọn".to_string(),
                    },
                    available: true,
                }
            }

            Tune::SysMain | Tune::WindowsSearch => {
                let name = self.service_name().unwrap();
                match service::query_optional(name) {
                    Some(state) => Status {
                        tune: *self,
                        applied: state.start_type == service::StartType::Disabled && !state.running,
                        detail: state.summary(),
                        available: true,
                    },
                    None => unavailable(*self, "Dịch vụ không có trên máy này"),
                }
            }

            Tune::Hibernate => {
                let on =
                    registry::read_u32_or(HKEY_LOCAL_MACHINE, REG_POWER, "HibernateEnabled", 0);
                Status {
                    tune: *self,
                    applied: on == 0,
                    detail: if on == 0 {
                        "Đã tắt".to_string()
                    } else {
                        "Đang bật".to_string()
                    },
                    available: true,
                }
            }
        }
    }

    /// Bật (`true`) hoặc trả lại mặc định (`false`).
    ///
    /// Trả về câu mô tả việc vừa làm.
    pub fn apply(&self, enable: bool) -> Result<String> {
        match self {
            Tune::HighPerformance => {
                if enable {
                    power::use_high_performance()
                } else {
                    power::use_balanced()
                }
            }

            Tune::VisualEffects => {
                // 2 = hiệu suất tốt nhất, 0 = để Windows tự chọn.
                let value = if enable { 2 } else { 0 };
                registry::write_u32(HKEY_CURRENT_USER, REG_VISUAL_FX, "VisualFXSetting", value)?;
                // Câu trả về chỉ mô tả KẾT QUẢ; tên mục đã do lớp gọi ghép
                // vào trước, lặp lại sẽ thành "Tắt hiệu ứng: tắt hiệu ứng".
                Ok(if enable {
                    "đăng xuất rồi vào lại để áp dụng hết".to_string()
                } else {
                    "đã trả về mặc định của Windows".to_string()
                })
            }

            Tune::SysMain | Tune::WindowsSearch => {
                let name = self.service_name().unwrap();
                if enable {
                    // Đặt Disabled TRƯỚC khi dừng: nếu chỉ dừng, Windows hoặc
                    // một dịch vụ phụ thuộc sẽ bật lại ngay.
                    service::set_start_type(name, service::StartType::Disabled)?;
                    service::stop(name)?;
                    Ok("dịch vụ đã dừng và chuyển sang Đã tắt".to_string())
                } else {
                    service::set_start_type(name, service::StartType::Manual)?;
                    service::start(name)?;
                    Ok("dịch vụ đã bật lại ở chế độ Thủ công".to_string())
                }
            }

            Tune::Hibernate => {
                // `powercfg` là cách duy nhất được hỗ trợ để xóa hiberfil.sys;
                // ghi thẳng registry chỉ đổi cờ mà không thu hồi tệp.
                let arg = if enable { "off" } else { "on" };
                proc::run_system32("powercfg.exe", &["/hibernate", arg])?;
                Ok(if enable {
                    "đã thu hồi hiberfil.sys".to_string()
                } else {
                    "đã bật lại".to_string()
                })
            }
        }
    }
}

fn unavailable(tune: Tune, detail: &str) -> Status {
    Status {
        tune,
        applied: false,
        detail: detail.to_string(),
        available: false,
    }
}

/// Trạng thái của toàn bộ các mục.
pub fn status_all() -> Vec<Status> {
    ALL.iter().map(|t| t.status()).collect()
}

pub fn find(id: &str) -> Option<Tune> {
    ALL.iter().copied().find(|t| t.id() == id)
}
