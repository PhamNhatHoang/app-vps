//! Ai vừa xin đăng nhập: đọc nhật ký gói bị tường lửa chặn.
//!
//! Duyệt đăng nhập khoá cổng RDP, nên muốn cho máy của mình vào thì phải biết địa
//! chỉ công cộng của nó — thứ người dùng thường không thuộc lòng. Nhật ký
//! gói bị chặn của Windows Firewall biết: lần bấm "Kết nối" vừa trượt đã để
//! lại đúng một dòng với IP nguồn.
//!
//! # Vì sao là `pfirewall.log` chứ không phải sự kiện 5157
//!
//! Sự kiện 5157 của Security log cũng ghi kết nối bị chặn, và chương trình
//! đã có sẵn bộ đọc Event Log. Nhưng một VPS bị quét liên tục sẽ sinh hàng
//! nghìn sự kiện như vậy mỗi giờ, đẩy sự kiện 4625 ra khỏi Security log —
//! tức là làm hỏng chính thẻ "Đăng nhập gần đây" và bộ tự chặn IP dò mật
//! khẩu. `pfirewall.log` là tệp riêng, có vòng xoay riêng, và định dạng của
//! nó cố định bằng tiếng Anh nên không dính bẫy ngôn ngữ.

use crate::error::Result;
use crate::ops::firewall;
use crate::proc;
use crate::time::LocalTime;
use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom};

/// Số byte đọc từ cuối tệp nhật ký.
///
/// Nhật ký mặc định tối đa 4 MB; chỉ phần cuối mới là chuyện vừa xảy ra, và
/// đọc cả tệp mỗi lần hỏi là lãng phí.
const TAIL_BYTES: u64 = 256 * 1024;

/// Một lần xin đăng nhập bị chặn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Knock {
    pub ip: String,
    /// Lần gần nhất địa chỉ này xin đăng nhập.
    pub at: LocalTime,
    /// Số lần trong khoảng thời gian đang xét.
    pub times: usize,
}

/// Đường dẫn nhật ký tường lửa.
pub fn log_path() -> std::path::PathBuf {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    std::path::PathBuf::from(root)
        .join("System32")
        .join("LogFiles")
        .join("Firewall")
        .join("pfirewall.log")
}

/// Bật/tắt ghi nhật ký gói bị chặn cho mọi hồ sơ tường lửa.
///
/// Đây là thay đổi ở mức toàn máy, nên chương trình chỉ bật khi người dùng
/// bật duyệt đăng nhập, và tắt lại khi tắt duyệt đăng nhập.
pub fn set_logging(enabled: bool) -> Result<()> {
    let value = if enabled { "enable" } else { "disable" };
    proc::run_system32(
        "netsh.exe",
        &[
            "advfirewall",
            "set",
            "allprofiles",
            "logging",
            "droppedconnections",
            value,
        ],
    )
    .map(|_| ())
}

/// Các địa chỉ đã xin đăng nhập cổng RDP trong `minutes` phút gần đây, mới nhất
/// trước.
///
/// Không trả lỗi khi chưa có nhật ký: chưa bật ghi nhật ký, hoặc chưa ai gõ
/// cửa, đều chỉ có nghĩa "không biết ai cả".
pub fn recent(port: u16, minutes: i64, now: &LocalTime) -> Vec<Knock> {
    let Some(text) = read_tail() else {
        return Vec::new();
    };

    let mut seen: HashMap<String, Knock> = HashMap::new();
    for line in text.lines() {
        let Some((at, ip, dst_port)) = parse_line(line, now.year) else {
            continue;
        };
        if dst_port != port {
            continue;
        }
        if now.minutes_since(&at) > minutes || at.minutes_since(now) > 1 {
            continue;
        }
        if firewall::is_protected(&ip).is_some() {
            continue;
        }
        seen.entry(ip.clone())
            .and_modify(|k| {
                k.times += 1;
                if at > k.at {
                    k.at = at;
                }
            })
            .or_insert(Knock { ip, at, times: 1 });
    }

    let mut out: Vec<Knock> = seen.into_values().collect();
    out.sort_by_key(|k| std::cmp::Reverse(k.at));
    out
}

/// Đọc phần cuối tệp nhật ký.
fn read_tail() -> Option<String> {
    let mut file = std::fs::File::open(log_path()).ok()?;
    let len = file.metadata().ok()?.len();
    let from = len.saturating_sub(TAIL_BYTES);
    file.seek(SeekFrom::Start(from)).ok()?;
    let mut buf = Vec::new();
    file.read_to_end(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

/// Bóc một dòng nhật ký tường lửa.
///
/// Định dạng cố định của Windows, các trường cách nhau bằng khoảng trắng:
/// `date time action protocol src-ip dst-ip src-port dst-port ...`
///
/// Tách thành hàm thuần để kiểm thử được: tệp thật chỉ có trên máy đã bật
/// ghi nhật ký và vừa có người xin đăng nhập.
fn parse_line(line: &str, year_hint: u16) -> Option<(LocalTime, String, u16)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }

    let mut f = line.split_whitespace();
    let date = f.next()?;
    let time = f.next()?;
    let action = f.next()?;
    if !action.eq_ignore_ascii_case("DROP") {
        return None;
    }
    let protocol = f.next()?;
    if !protocol.eq_ignore_ascii_case("TCP") {
        return None;
    }
    let src = f.next()?;
    let _dst = f.next()?;
    let _src_port = f.next()?;
    let dst_port: u16 = f.next()?.parse().ok()?;

    let mut d = date.split('-');
    let year: u16 = d.next()?.parse().unwrap_or(year_hint);
    let month: u16 = d.next()?.parse().ok()?;
    let day: u16 = d.next()?.parse().ok()?;

    let mut t = time.split(':');
    let hour: u16 = t.next()?.parse().ok()?;
    let minute: u16 = t.next()?.parse().ok()?;
    let second: u16 = t.next().unwrap_or("0").parse().unwrap_or(0);

    if !firewall::valid_ip_or_cidr(src) {
        return None;
    }

    Some((
        LocalTime {
            year,
            month,
            day,
            hour,
            minute,
            second,
        },
        src.to_string(),
        dst_port,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DONG: &str =
        "2026-12-11 13:05:11 DROP TCP 203.0.113.9 10.0.0.5 54321 3389 52 S 1 0 65535 - - - RECEIVE";

    #[test]
    fn boc_duoc_dong_bi_chan() {
        let (at, ip, port) = parse_line(DONG, 2026).expect("phải bóc được");
        assert_eq!(ip, "203.0.113.9");
        assert_eq!(port, 3389);
        assert_eq!(at.hour, 13);
        assert_eq!(at.minute, 5);
        assert_eq!(at.day, 11);
    }

    #[test]
    fn bo_qua_dong_khong_lien_quan() {
        assert!(parse_line("#Version: 1.5", 2026).is_none());
        assert!(parse_line("", 2026).is_none());
        assert!(
            parse_line(&DONG.replace("DROP", "ALLOW"), 2026).is_none(),
            "gói được cho qua không phải là xin đăng nhập trượt"
        );
        assert!(
            parse_line(&DONG.replace(" TCP ", " UDP "), 2026).is_none(),
            "RDP mà duyệt đăng nhập canh là TCP"
        );
    }

    #[test]
    fn tu_choi_dia_chi_nguon_hong() {
        let hong = DONG.replace("203.0.113.9", "khong-phai-ip");
        assert!(parse_line(&hong, 2026).is_none());
    }
}
