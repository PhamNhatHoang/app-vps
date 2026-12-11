//! Bóc lệnh người dùng gõ cho bot, và dữ liệu của nút bấm.
//!
//! Tách hẳn khỏi phần gọi mạng và phần ghi tường lửa: ở đây không có tác
//! động nào lên hệ thống, nên kiểm thử được toàn bộ bằng chuỗi.

use vpsm_core::time::LocalTime;

/// Việc người dùng muốn làm.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Hỏi trạng thái máy.
    Status,
    /// Mở cửa. Thiếu IP nghĩa là "chọn giúp tôi từ những ai vừa gõ cửa".
    Open {
        ip: Option<String>,
        minutes: Option<u32>,
    },
    /// Thu hồi mọi giấy phép, đóng cửa ngay.
    Close,
    /// Ghép máy này với người gửi, bằng mã hiện trên giao diện.
    Pair(String),
    /// Hướng dẫn.
    Help,
    /// Không hiểu.
    Unknown,
}

/// Bóc một dòng chữ thành lệnh.
///
/// Chấp nhận cả dạng `/open@tên_bot` vì trong nhóm, Telegram tự thêm tên bot
/// vào sau lệnh.
pub fn parse(text: &str) -> Command {
    let text = text.trim();
    let mut parts = text.split_whitespace();
    let Some(head) = parts.next() else {
        return Command::Unknown;
    };

    let verb = head
        .trim_start_matches('/')
        .split('@')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();

    match verb.as_str() {
        "status" | "trangthai" => Command::Status,
        "close" | "dong" => Command::Close,
        "help" | "start" | "giupdo" => Command::Help,
        "pair" | "ghep" => match parts.next() {
            Some(code) => Command::Pair(code.to_string()),
            None => Command::Unknown,
        },
        "open" | "mo" => {
            let ip = parts.next().map(|s| s.to_string());
            let minutes = parts.next().and_then(|s| s.parse::<u32>().ok());
            Command::Open { ip, minutes }
        }
        _ => Command::Unknown,
    }
}

/// Dữ liệu gắn vào nút bấm.
///
/// Mang sẵn mốc thời gian tạo nút, nên nút cũ tự hết hiệu lực mà không cần
/// giữ bảng trạng thái trong bộ nhớ — bảng đó sẽ mất mỗi lần dịch vụ khởi
/// động lại, còn cách này thì không.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Press {
    Open { ip: String, minutes: u32 },
    Close,
}

/// Nút quá hạn này thì coi như không còn hiệu lực.
pub const PRESS_TTL_MINUTES: i64 = 10;

/// Dựng dữ liệu cho một nút. Telegram giới hạn 64 byte nên giữ thật ngắn.
pub fn encode(press: &Press, now: &LocalTime) -> String {
    let stamp = now.total_minutes();
    match press {
        Press::Open { ip, minutes } => format!("o|{ip}|{minutes}|{stamp}"),
        Press::Close => format!("c||0|{stamp}"),
    }
}

/// Đọc dữ liệu nút. `None` nghĩa là hỏng hoặc đã quá hạn.
pub fn decode(data: &str, now: &LocalTime) -> Option<Press> {
    let mut f = data.split('|');
    let kind = f.next()?;
    let ip = f.next()?;
    let minutes: u32 = f.next()?.parse().ok()?;
    let stamp: i64 = f.next()?.parse().ok()?;

    let age = now.total_minutes() - stamp;
    if !(0..=PRESS_TTL_MINUTES).contains(&age) {
        return None;
    }

    match kind {
        "o" if !ip.is_empty() => Some(Press::Open {
            ip: ip.to_string(),
            minutes,
        }),
        "c" => Some(Press::Close),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(hour: u16, minute: u16) -> LocalTime {
        LocalTime {
            year: 2026,
            month: 12,
            day: 11,
            hour,
            minute,
            second: 0,
        }
    }

    #[test]
    fn doc_duoc_cac_lenh() {
        assert_eq!(parse("/status"), Command::Status);
        assert_eq!(parse("  /close  "), Command::Close);
        assert_eq!(parse("/help"), Command::Help);
        assert_eq!(parse("/pair 123456"), Command::Pair("123456".to_string()));
    }

    #[test]
    fn lenh_trong_nhom_co_kem_ten_bot() {
        assert_eq!(parse("/status@vps_guard_bot"), Command::Status);
    }

    #[test]
    fn doc_duoc_lenh_mo_cua() {
        assert_eq!(
            parse("/open 1.2.3.4"),
            Command::Open {
                ip: Some("1.2.3.4".to_string()),
                minutes: None
            }
        );
        assert_eq!(
            parse("/open 1.2.3.4 30"),
            Command::Open {
                ip: Some("1.2.3.4".to_string()),
                minutes: Some(30)
            }
        );
        assert_eq!(
            parse("/open"),
            Command::Open {
                ip: None,
                minutes: None
            },
            "thiếu IP là nhờ bot chọn giúp"
        );
    }

    #[test]
    fn khong_hieu_thi_noi_khong_hieu() {
        assert_eq!(parse(""), Command::Unknown);
        assert_eq!(parse("xin chào"), Command::Unknown);
        assert_eq!(parse("/pair"), Command::Unknown, "ghép mà thiếu mã");
    }

    #[test]
    fn nut_di_va_ve_khong_doi() {
        let now = at(12, 0);
        let press = Press::Open {
            ip: "1.2.3.4".to_string(),
            minutes: 15,
        };
        let data = encode(&press, &now);
        assert!(data.len() <= 64, "Telegram chỉ nhận 64 byte");
        assert_eq!(decode(&data, &now), Some(press));
        assert_eq!(decode(&encode(&Press::Close, &now), &now), Some(Press::Close));
    }

    #[test]
    fn nut_cu_het_hieu_luc() {
        let data = encode(&Press::Close, &at(12, 0));
        assert_eq!(decode(&data, &at(12, 9)), Some(Press::Close));
        assert_eq!(decode(&data, &at(12, 11)), None, "quá 10 phút");
        assert_eq!(
            decode(&data, &at(11, 50)),
            None,
            "nút có mốc ở tương lai là dữ liệu bịa"
        );
    }

    #[test]
    fn tu_choi_du_lieu_nut_hong() {
        let now = at(12, 0);
        assert_eq!(decode("", &now), None);
        assert_eq!(decode("o|1.2.3.4", &now), None);
        assert_eq!(decode("x||0|0", &now), None);
    }
}
