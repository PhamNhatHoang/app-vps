//! Điều khiển dịch vụ Windows qua Service Control Manager.
//!
//! Dùng API trực tiếp thay cho `sc.exe`/`net stop`: biết được trạng thái thật
//! sau mỗi bước, và không phải đoán ý nghĩa của văn bản đầu ra theo ngôn ngữ
//! hệ thống.
//!
//! Mọi thay đổi ở đây đều đảo ngược được. Chương trình không bao giờ tắt một
//! dịch vụ bảo mật (Windows Update, Defender, Firewall) — bản tiền nhiệm làm
//! vậy để "nhẹ máy" và biến VPS thành mục tiêu dễ.

use crate::error::{CoreError, Result};
use crate::winstr::{from_wide, wide};
use std::time::{Duration, Instant};
use windows::core::PCWSTR;
use windows::Win32::System::Services::{
    ChangeServiceConfigW, CloseServiceHandle, ControlService, OpenSCManagerW, OpenServiceW,
    QueryServiceConfigW, QueryServiceStatus, StartServiceW, ENUM_SERVICE_TYPE,
    QUERY_SERVICE_CONFIGW, SC_HANDLE, SC_MANAGER_CONNECT, SERVICE_AUTO_START,
    SERVICE_CHANGE_CONFIG, SERVICE_CONTROL_STOP, SERVICE_DEMAND_START, SERVICE_DISABLED,
    SERVICE_ERROR, SERVICE_NO_CHANGE, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
    SERVICE_START, SERVICE_START_TYPE, SERVICE_STATUS, SERVICE_STOP, SERVICE_STOPPED,
};

const STATE_TIMEOUT: Duration = Duration::from_secs(20);

/// Kiểu khởi động của dịch vụ, đã lược bỏ các giá trị chỉ dành cho driver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartType {
    /// Chạy cùng Windows.
    Automatic,
    /// Chỉ chạy khi có thứ gì đó cần tới.
    Manual,
    /// Không chạy, kể cả khi được yêu cầu.
    Disabled,
    /// Giá trị dành cho driver, chương trình này không đụng tới.
    Other,
}

impl StartType {
    pub fn label(&self) -> &'static str {
        match self {
            StartType::Automatic => "Tự động",
            StartType::Manual => "Thủ công",
            StartType::Disabled => "Đã tắt",
            StartType::Other => "Khác",
        }
    }

    fn to_win32(self) -> Option<SERVICE_START_TYPE> {
        match self {
            StartType::Automatic => Some(SERVICE_AUTO_START),
            StartType::Manual => Some(SERVICE_DEMAND_START),
            StartType::Disabled => Some(SERVICE_DISABLED),
            StartType::Other => None,
        }
    }

    fn from_win32(v: SERVICE_START_TYPE) -> Self {
        match v {
            SERVICE_AUTO_START => StartType::Automatic,
            SERVICE_DEMAND_START => StartType::Manual,
            SERVICE_DISABLED => StartType::Disabled,
            _ => StartType::Other,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ServiceState {
    pub name: String,
    /// Tên hiển thị do Windows cung cấp, có thể rỗng nếu không đọc được.
    pub display_name: String,
    pub running: bool,
    pub start_type: StartType,
}

impl ServiceState {
    /// `Đang chạy · Tự động`
    pub fn summary(&self) -> String {
        let run = if self.running {
            "Đang chạy"
        } else {
            "Đã dừng"
        };
        format!("{run} · {}", self.start_type.label())
    }
}

struct ScHandle(SC_HANDLE);

impl Drop for ScHandle {
    fn drop(&mut self) {
        if !self.0 .0.is_null() {
            unsafe {
                let _ = CloseServiceHandle(self.0);
            }
        }
    }
}

fn manager() -> Result<ScHandle> {
    unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }
        .map(ScHandle)
        .map_err(|_| CoreError::other("Không kết nối được tới Service Control Manager"))
}

fn open(name: &str, access: u32) -> Result<ScHandle> {
    let manager = manager()?;
    let w = wide(name);
    unsafe { OpenServiceW(manager.0, PCWSTR(w.as_ptr()), access) }
        .map(ScHandle)
        .map_err(|e| {
            // 5 = ACCESS_DENIED: thiếu quyền, không phải dịch vụ không tồn tại.
            if e.code().0 as u32 & 0xFFFF == 5 {
                CoreError::NeedAdmin
            } else {
                CoreError::other(format!("Không mở được dịch vụ {name}"))
            }
        })
}

fn status(service: &ScHandle) -> Result<SERVICE_STATUS> {
    let mut st = SERVICE_STATUS::default();
    unsafe { QueryServiceStatus(service.0, &mut st) }
        .map_err(|_| CoreError::other("Không đọc được trạng thái dịch vụ"))?;
    Ok(st)
}

/// Trạng thái hiện tại của một dịch vụ.
pub fn query(name: &str) -> Result<ServiceState> {
    let service = open(name, SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG)?;
    let running = status(&service)?.dwCurrentState == SERVICE_RUNNING;

    // QueryServiceConfigW trả về cấu trúc có con trỏ chuỗi nằm ngay sau nó
    // trong cùng một vùng nhớ, nên phải cấp phát một buffer đủ lớn chứ không
    // thể khai báo struct trên stack.
    let mut needed: u32 = 0;
    let _ = unsafe { QueryServiceConfigW(service.0, None, 0, &mut needed) };
    let mut buf = vec![0u8; needed.max(1) as usize];
    let config = buf.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW;
    unsafe { QueryServiceConfigW(service.0, Some(config), needed, &mut needed) }
        .map_err(|_| CoreError::other(format!("Không đọc được cấu hình dịch vụ {name}")))?;

    let (start_type, display_name) = unsafe {
        let c = &*config;
        (
            StartType::from_win32(c.dwStartType),
            if c.lpDisplayName.is_null() {
                String::new()
            } else {
                c.lpDisplayName.to_string().unwrap_or_default()
            },
        )
    };

    Ok(ServiceState {
        name: name.to_string(),
        display_name,
        running,
        start_type,
    })
}

/// Trạng thái dịch vụ, trả về `None` khi dịch vụ không có trên máy này.
pub fn query_optional(name: &str) -> Option<ServiceState> {
    query(name).ok()
}

/// Đổi kiểu khởi động.
pub fn set_start_type(name: &str, start: StartType) -> Result<()> {
    let Some(start) = start.to_win32() else {
        return Err(CoreError::other("Kiểu khởi động không hợp lệ"));
    };
    let service = open(name, SERVICE_CHANGE_CONFIG)?;
    unsafe {
        ChangeServiceConfigW(
            service.0,
            ENUM_SERVICE_TYPE(SERVICE_NO_CHANGE),
            start,
            SERVICE_ERROR(SERVICE_NO_CHANGE),
            PCWSTR::null(),
            PCWSTR::null(),
            None,
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
        )
    }
    .map_err(|_| CoreError::NeedAdmin)
}

/// Dừng dịch vụ và chờ tới khi thật sự dừng.
pub fn stop(name: &str) -> Result<()> {
    let service = open(name, SERVICE_STOP | SERVICE_QUERY_STATUS)?;
    if status(&service)?.dwCurrentState == SERVICE_STOPPED {
        return Ok(());
    }

    let mut st = SERVICE_STATUS::default();
    unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &mut st) }
        .map_err(|_| CoreError::other(format!("Không dừng được dịch vụ {name}")))?;

    wait_for(&service, SERVICE_STOPPED, name)
}

/// Khởi động dịch vụ và chờ tới khi chạy.
pub fn start(name: &str) -> Result<()> {
    let service = open(name, SERVICE_START | SERVICE_QUERY_STATUS)?;
    if status(&service)?.dwCurrentState == SERVICE_RUNNING {
        return Ok(());
    }

    unsafe { StartServiceW(service.0, None) }
        .map_err(|_| CoreError::other(format!("Không khởi động được dịch vụ {name}")))?;

    wait_for(&service, SERVICE_RUNNING, name)
}

fn wait_for(
    service: &ScHandle,
    target: windows::Win32::System::Services::SERVICE_STATUS_CURRENT_STATE,
    name: &str,
) -> Result<()> {
    let deadline = Instant::now() + STATE_TIMEOUT;
    while Instant::now() < deadline {
        if status(service)?.dwCurrentState == target {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    Err(CoreError::other(format!(
        "Dịch vụ {name} không đổi trạng thái kịp"
    )))
}

/// Tên hiển thị, lùi về tên kỹ thuật nếu Windows không trả về gì.
pub fn display_or_name(state: &ServiceState) -> String {
    if state.display_name.is_empty() {
        state.name.clone()
    } else {
        state.display_name.clone()
    }
}

#[allow(dead_code)]
fn _unused(buf: &[u16]) -> String {
    from_wide(buf)
}
