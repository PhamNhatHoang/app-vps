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

/// Số địa chỉ tối đa trong một quy tắc chặn.
///
/// `netsh` nhận lệnh dài tối đa khoảng 8191 ký tự. Mỗi dải CIDR chiếm chừng
/// 18 ký tự kể cả dấu phẩy, nên 150 địa chỉ một quy tắc còn cách giới hạn
/// rất xa mà vẫn gộp được danh sách dài vào ít quy tắc.
const CHUNK: usize = 150;

/// Số quy tắc chặn tối đa chương trình tạo ra.
///
/// Phải cố định: khi danh sách ngắn lại, chương trình cần biết chắc có bao
/// nhiêu quy tắc cũ để xóa. Hỏi ngược `netsh` xem đang có những quy tắc nào
/// thì phải bóc chuỗi kết quả, mà tên các trường trong đó đổi theo ngôn ngữ
/// Windows.
pub const MAX_CHUNKS: usize = 8;

/// Tên một quy tắc chặn theo lô.
fn chunk_rule_name(index: usize) -> String {
    format!("{PREFIX}Block_{index}")
}

/// Tên quy tắc chặn kiểu cũ: mỗi IP một quy tắc.
///
/// Giữ lại chỉ để gỡ những quy tắc do các bản trước tạo ra.
pub fn legacy_block_rule_name(ip: &str) -> String {
    format!("{PREFIX}Block_{}", ip.replace([':', '/'], "_"))
}

/// Ghi toàn bộ danh sách chặn thành vài quy tắc tường lửa.
///
/// Mỗi địa chỉ một quy tắc là cách làm thẳng thắn hơn, nhưng mỗi lệnh `netsh`
/// mất vài chục mili giây: chặn 200 dải sẽ treo giao diện hơn chục giây, và
/// để lại 200 quy tắc khiến bảng quy tắc của Windows không còn đọc được bằng
/// mắt. Gộp lại thì cả danh sách dài vẫn áp xong dưới một giây.
///
/// Hệ quả của việc gộp: **tệp danh sách trở thành nguồn sự thật**, vì từ một
/// quy tắc gộp không suy ngược ra được từng địa chỉ. Mọi thay đổi đều là
/// "sửa danh sách rồi ghi lại toàn bộ".
pub fn apply_blocks(ips: &[String]) -> Result<usize> {
    // Xóa sạch quy tắc cũ TRƯỚC khi ghi quy tắc mới. Làm ngược lại thì giữa
    // hai bước có lúc một địa chỉ vừa bị gỡ khỏi danh sách vẫn đang bị chặn
    // bởi quy tắc cũ — người dùng bấm "bỏ chặn" mà vẫn không vào được.
    for i in 1..=MAX_CHUNKS {
        let _ = delete_rule(&chunk_rule_name(i));
    }

    if ips.is_empty() {
        return Ok(0);
    }

    let mut written = 0;
    for (i, batch) in ips.chunks(CHUNK).enumerate() {
        let index = i + 1;
        if index > MAX_CHUNKS {
            return Err(CoreError::other(format!(
                "danh sách chặn vượt quá {} địa chỉ mà chương trình ghi được",
                MAX_CHUNKS * CHUNK
            )));
        }
        let name = chunk_rule_name(index);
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
                &format!("remoteip={}", batch.join(",")),
            ],
        )?;
        written += batch.len();
    }
    Ok(written)
}

/// Gỡ quy tắc chặn kiểu cũ của một IP.
///
/// Dùng một lần khi nâng cấp từ bản tạo mỗi IP một quy tắc. Không báo lỗi
/// khi quy tắc không tồn tại: phần lớn máy sẽ không có quy tắc nào như vậy.
pub fn delete_legacy_block_rule(ip: &str) {
    let _ = delete_rule(&legacy_block_rule_name(ip));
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
        // Dấu `:` và `/` của IPv6 và CIDR không hợp lệ trong tên quy tắc.
        let name = legacy_block_rule_name("2001:db8::/32");
        assert!(!name.contains(':'));
        assert!(!name.contains('/'));
        assert!(name.starts_with("VPSManager_"));
    }

    #[test]
    fn moi_quy_tac_gop_khong_qua_gioi_han_do_dai_cua_netsh() {
        // Dải CIDR IPv6 dài nhất còn hợp lệ, nhân với số địa chỉ một lô.
        let longest = "2001:0db8:85a3:0000:0000:8a2e:0370:7334/128";
        let line = vec![longest; CHUNK].join(",");
        assert!(
            line.len() < 7000,
            "một lô dài {} ký tự, sát giới hạn 8191 của netsh",
            line.len()
        );
    }
}
