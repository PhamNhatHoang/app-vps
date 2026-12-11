//! Cấu hình Remote Desktop.
//!
//! Đây là chỗ bản tiền nhiệm sai nghiêm trọng nhất: mỗi lần khởi động nó âm
//! thầm đặt `UserAuthentication=0` (tắt NLA), `SecurityLayer=0` và
//! `AllowEncryptionOracle=2` — tức là bật lại CVE-2018-0886 — chỉ để máy
//! khách đời cũ kết nối được. Chương trình này làm ngược lại: hiển thị trạng
//! thái NLA và chỉ cho BẬT, không bao giờ tắt, và không bao giờ tự ý đổi.

use crate::error::{CoreError, Result};
use crate::ops::firewall;
use crate::privilege;
use crate::registry::{self, HKEY_LOCAL_MACHINE};
use crate::server::REG_RDP_TCP;

const REG_TERMINAL_SERVER: &str = r"SYSTEM\CurrentControlSet\Control\Terminal Server";

/// Cổng thấp nhất được phép đặt.
///
/// Dưới 1024 là vùng cổng dành cho dịch vụ hệ thống (HTTP, SMB, DNS…); đặt
/// RDP vào đó gần như chắc chắn đụng một dịch vụ khác.
const MIN_PORT: u16 = 1024;

#[derive(Debug, Clone)]
pub struct RdpStatus {
    pub port: u16,
    /// Network Level Authentication — bắt xác thực TRƯỚC khi dựng phiên.
    pub nla_enabled: bool,
    /// Remote Desktop có đang được bật không.
    pub enabled: bool,
}

impl RdpStatus {
    pub fn nla_label(&self) -> &'static str {
        if self.nla_enabled {
            "Đã bật"
        } else {
            "CHƯA BẬT — máy chủ nhận phiên trước khi xác thực"
        }
    }
}

pub fn status() -> RdpStatus {
    let port = registry::read_u32_or(HKEY_LOCAL_MACHINE, REG_RDP_TCP, "PortNumber", 3389);
    let nla = registry::read_u32_or(HKEY_LOCAL_MACHINE, REG_RDP_TCP, "UserAuthentication", 0);
    // fDenyTSConnections = 1 nghĩa là RDP bị chặn.
    let deny = registry::read_u32_or(
        HKEY_LOCAL_MACHINE,
        REG_TERMINAL_SERVER,
        "fDenyTSConnections",
        0,
    );
    RdpStatus {
        port: port.try_into().unwrap_or(3389),
        nla_enabled: nla == 1,
        enabled: deny == 0,
    }
}

/// Kiểm tra một cổng có đặt được cho RDP không.
pub fn validate_port(input: &str) -> Result<u16> {
    let text = input.trim();
    let port: u16 = text
        .parse()
        .map_err(|_| CoreError::other(format!("'{text}' không phải số cổng hợp lệ")))?;

    if port < MIN_PORT {
        return Err(CoreError::other(format!(
            "Cổng {port} nằm trong vùng dành cho dịch vụ hệ thống — hãy chọn từ {MIN_PORT} trở lên"
        )));
    }
    Ok(port)
}

/// Đổi cổng RDP.
///
/// Thứ tự ở đây quan trọng hơn vẻ ngoài của nó: **mở tường lửa trước, ghi
/// registry sau**. Làm ngược lại thì giữa hai bước có một khoảng thời gian
/// máy chủ lắng nghe ở cổng mới nhưng tường lửa vẫn chặn — nếu chương trình
/// hoặc máy dừng đúng lúc đó, người dùng mất luôn đường vào máy của mình.
pub fn set_port(port: u16) -> Result<String> {
    privilege::require_admin()?;

    let current = status().port;
    if current == port {
        return Ok(format!("cổng RDP vốn đã là {port}"));
    }

    firewall::allow_rdp_port(port)?;
    registry::write_u32(HKEY_LOCAL_MACHINE, REG_RDP_TCP, "PortNumber", port as u32)?;

    Ok(format!(
        "đổi cổng RDP {current} → {port}; cổng mới có hiệu lực sau khi khởi động lại máy chủ"
    ))
}

/// Bật Network Level Authentication.
///
/// Không có hàm tắt. NLA buộc máy khách xác thực trước khi máy chủ cấp phát
/// tài nguyên phiên, nên nó chặn phần lớn các đợt dò mật khẩu RDP ngay ở
/// vòng ngoài. Nếu một máy khách đời cũ không vào được, câu trả lời đúng là
/// cập nhật máy khách, không phải hạ bảo mật của máy chủ.
pub fn enable_nla() -> Result<String> {
    privilege::require_admin()?;
    if status().nla_enabled {
        return Ok("NLA vốn đã bật".to_string());
    }
    registry::write_u32(HKEY_LOCAL_MACHINE, REG_RDP_TCP, "UserAuthentication", 1)?;
    Ok("bật Network Level Authentication".to_string())
}

/// Mở lại quy tắc tường lửa cho cổng RDP đang dùng.
///
/// Dùng khi người dùng nghi ngờ tường lửa đang chặn đường vào của chính mình.
pub fn reopen_firewall() -> Result<String> {
    privilege::require_admin()?;
    let port = status().port;
    firewall::allow_rdp_port(port)?;
    Ok(format!("mở lại quy tắc tường lửa cho cổng {port}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tu_choi_cong_khong_hop_le() {
        assert!(validate_port("").is_err());
        assert!(validate_port("abc").is_err());
        assert!(validate_port("0").is_err());
        assert!(validate_port("80").is_err(), "cổng hệ thống phải bị từ chối");
        assert!(validate_port("1023").is_err());
        assert!(validate_port("70000").is_err(), "vượt quá 65535");
    }

    #[test]
    fn nhan_cong_hop_le() {
        assert_eq!(validate_port("3389").unwrap(), 3389);
        assert_eq!(validate_port(" 33890 ").unwrap(), 33890);
        assert_eq!(validate_port("1024").unwrap(), 1024);
        assert_eq!(validate_port("65535").unwrap(), 65535);
    }
}
