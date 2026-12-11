//! Quy tắc Windows Firewall.
//!
//! Dùng `netsh advfirewall` với danh sách tham số rời, không nối chuỗi và
//! không qua `cmd.exe`. COM `INetFwPolicy2` sẽ không cần tiến trình con,
//! nhưng đổi lại là vài trăm dòng ràng buộc COM cho đúng một việc đơn giản;
//! `netsh` với tham số dạng danh sách đã chặn được command injection, vốn là
//! rủi ro thật sự ở đây.
//!
//! Mọi quy tắc do chương trình tạo đều mang tiền tố `VPSManager_` để gỡ bỏ
//! được sạch sẽ và không bao giờ chạm vào quy tắc của người khác.

use crate::error::{CoreError, Result};
use crate::proc;

const PREFIX: &str = "VPSManager_";

/// Tên quy tắc cho phép RDP vào cổng đang dùng.
pub fn rdp_rule_name() -> String {
    format!("{PREFIX}RDP")
}

/// Tên quy tắc chặn một IP.
///
/// Dấu `:` và `/` trong IPv6 và CIDR không hợp lệ trong tên quy tắc nên được
/// thay bằng `_`.
pub fn block_rule_name(ip: &str) -> String {
    format!("{PREFIX}Block_{}", ip.replace([':', '/'], "_"))
}

/// Mở cổng TCP cho RDP, thay thế quy tắc cũ của chương trình nếu có.
///
/// `allowed` rỗng nghĩa là mở cho mọi địa chỉ. Danh sách không rỗng trở
/// thành phạm vi `remoteip` của quy tắc — tức là whitelist: chỉ những địa
/// chỉ trong danh sách gõ được cửa RDP, mọi máy quét khác bị chặn ở tường
/// lửa trước khi chạm tới dịch vụ.
///
/// Phạm vi gắn vào **đúng quy tắc cho phép** chứ không thêm một quy tắc chặn
/// riêng: trong Windows Firewall quy tắc chặn luôn thắng quy tắc cho phép,
/// nên một quy tắc "chặn mọi IP trừ danh sách" không diễn đạt được, và nếu
/// diễn đạt sai thì nó chặn luôn cả người đang quản trị.
pub fn allow_rdp_port(port: u16, allowed: &[String]) -> Result<()> {
    let name = rdp_rule_name();
    // Xóa trước để không tích tụ nhiều quy tắc trùng tên qua mỗi lần đổi cổng.
    let _ = delete_rule(&name);

    let scope = if allowed.is_empty() {
        "any".to_string()
    } else {
        allowed.join(",")
    };

    proc::run_system32(
        "netsh.exe",
        &[
            "advfirewall",
            "firewall",
            "add",
            "rule",
            &format!("name={name}"),
            "dir=in",
            "action=allow",
            "protocol=TCP",
            &format!("localport={port}"),
            &format!("remoteip={scope}"),
        ],
    )
    .map(|_| ())
}

/// Chặn mọi kết nối đến từ một IP hoặc dải CIDR.
pub fn block_ip(ip: &str) -> Result<()> {
    let name = block_rule_name(ip);
    let _ = delete_rule(&name);
    proc::run_system32(
        "netsh.exe",
        &[
            "advfirewall",
            "firewall",
            "add",
            "rule",
            &format!("name={name}"),
            "dir=in",
            "action=block",
            &format!("remoteip={ip}"),
        ],
    )
    .map(|_| ())
}

/// Bỏ chặn một IP.
pub fn unblock_ip(ip: &str) -> Result<()> {
    delete_rule(&block_rule_name(ip))
}

fn delete_rule(name: &str) -> Result<()> {
    proc::run_system32(
        "netsh.exe",
        &[
            "advfirewall",
            "firewall",
            "delete",
            "rule",
            &format!("name={name}"),
        ],
    )
    .map(|_| ())
}

/// Kiểm tra chuỗi có phải địa chỉ IP hoặc dải CIDR hợp lệ không.
///
/// Phải chặn ở đây chứ không tin vào `netsh`: một chuỗi lạ lọt xuống sẽ tạo
/// ra quy tắc vô nghĩa mà người dùng tưởng là đã chặn được.
pub fn valid_ip_or_cidr(input: &str) -> bool {
    let s = input.trim();
    if s.is_empty() {
        return false;
    }
    let (addr, prefix) = match s.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (s, None),
    };

    let is_v4 = addr.parse::<std::net::Ipv4Addr>().is_ok();
    let is_v6 = addr.parse::<std::net::Ipv6Addr>().is_ok();
    if !is_v4 && !is_v6 {
        return false;
    }

    match prefix {
        None => true,
        Some(p) => match p.parse::<u32>() {
            Ok(n) if is_v4 => n <= 32,
            Ok(n) => n <= 128,
            Err(_) => false,
        },
    }
}

/// IP không được phép chặn: chặn chúng chỉ tự khóa mình ra ngoài hoặc chẳng
/// có tác dụng gì.
pub fn is_protected(ip: &str) -> Option<&'static str> {
    let s = ip.trim();
    match s {
        "127.0.0.1" | "::1" => Some("địa chỉ loopback của chính máy này"),
        "0.0.0.0" | "::" => Some("địa chỉ đại diện cho mọi máy — chặn sẽ cắt toàn bộ kết nối"),
        _ => {
            if s.starts_with("127.") {
                Some("dải loopback của chính máy này")
            } else {
                None
            }
        }
    }
}

/// Lỗi chuẩn khi IP không hợp lệ.
pub fn validate(ip: &str) -> Result<String> {
    let s = ip.trim();
    if !valid_ip_or_cidr(s) {
        return Err(CoreError::other(format!(
            "'{s}' không phải địa chỉ IP hợp lệ (ví dụ 14.241.12.34 hoặc 1.2.3.0/24)"
        )));
    }
    if let Some(reason) = is_protected(s) {
        return Err(CoreError::other(format!("Không thể chặn {s}: {reason}")));
    }
    Ok(s.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nhan_dia_chi_hop_le() {
        assert!(valid_ip_or_cidr("14.241.12.34"));
        assert!(valid_ip_or_cidr("1.2.3.0/24"));
        assert!(valid_ip_or_cidr("2001:db8::1"));
        assert!(valid_ip_or_cidr("2001:db8::/32"));
    }

    #[test]
    fn tu_choi_dia_chi_sai() {
        assert!(!valid_ip_or_cidr(""));
        assert!(!valid_ip_or_cidr("khong-phai-ip"));
        assert!(!valid_ip_or_cidr("1.2.3"));
        assert!(!valid_ip_or_cidr("999.1.1.1"));
        assert!(!valid_ip_or_cidr("1.2.3.0/33"), "prefix IPv4 tối đa là 32");
        assert!(
            !valid_ip_or_cidr("2001:db8::/129"),
            "prefix IPv6 tối đa là 128"
        );
    }

    #[test]
    fn tu_choi_chan_dia_chi_cua_chinh_minh() {
        assert!(validate("127.0.0.1").is_err());
        assert!(validate("127.0.0.53").is_err());
        assert!(validate("::1").is_err());
        assert!(validate("0.0.0.0").is_err());
        assert!(validate("14.241.12.34").is_ok());
    }

    #[test]
    fn ten_quy_tac_khong_chua_ky_tu_cam() {
        let name = block_rule_name("2001:db8::/32");
        assert!(!name.contains(':'));
        assert!(!name.contains('/'));
        assert!(name.starts_with("VPSManager_"));
    }
}
