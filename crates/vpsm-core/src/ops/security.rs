//! Ghép tường lửa, danh sách chặn và nhật ký đăng nhập thành các thao tác mà
//! tab "Bảo mật & RDP" cần.
//!
//! Quy tắc tường lửa là nguồn sự thật; `BlockList` chỉ là phần chú thích đi
//! kèm. Vì vậy mọi hàm ở đây đều tạo/xóa quy tắc TRƯỚC rồi mới cập nhật danh
//! sách: nếu bước tường lửa hỏng, danh sách không được phép nói dối rằng IP
//! đã bị chặn.

use crate::blocklist::BlockList;
use crate::error::Result;
use crate::ops::{eventlog, firewall};
use crate::privilege;

/// Cửa sổ thời gian khi tìm dấu hiệu dò mật khẩu.
pub const BRUTE_FORCE_WINDOW_MIN: i64 = 30;
/// Số bản ghi nhật ký đọc mỗi lần quét.
const SCAN_LIMIT: usize = 400;

/// Chặn một IP do người dùng nhập.
pub fn block(list: &mut BlockList, input: &str, reason: &str) -> Result<String> {
    // Kiểm tra dữ liệu TRƯỚC khi kiểm tra quyền: người dùng đang nhìn vào ô
    // vừa gõ, nên lỗi ở ô đó là thứ cần nói trước. Báo "cần quyền admin" cho
    // một địa chỉ vốn đã sai khiến họ đi cài lại quyền rồi gặp đúng lỗi cũ.
    let ip = firewall::validate(input)?;
    privilege::require_admin()?;

    firewall::block_ip(&ip)?;
    list.insert(&ip, reason, 0);
    list.save_reporting();

    Ok(format!("chặn IP {ip}"))
}

/// Bỏ chặn một IP.
pub fn unblock(list: &mut BlockList, ip: &str) -> Result<String> {
    privilege::require_admin()?;
    firewall::unblock_ip(ip)?;
    list.remove(ip);
    list.save_reporting();
    Ok(format!("bỏ chặn IP {ip}"))
}

/// Bỏ chặn toàn bộ.
///
/// Xóa quy tắc của từng IP một. Một IP gỡ lỗi không được phép làm dừng cả
/// vòng lặp: phần còn lại vẫn phải được gỡ, và con số báo về phải là số thật
/// sự đã gỡ được.
pub fn unblock_all(list: &mut BlockList) -> Result<String> {
    privilege::require_admin()?;

    let ips: Vec<String> = list.all().iter().map(|e| e.ip.clone()).collect();
    let total = ips.len();
    if total == 0 {
        return Ok("danh sách chặn vốn đã trống".to_string());
    }

    let mut failed = 0;
    for ip in &ips {
        if firewall::unblock_ip(ip).is_ok() {
            list.remove(ip);
        } else {
            failed += 1;
        }
    }
    list.save_reporting();

    if failed == 0 {
        Ok(format!("bỏ chặn toàn bộ {total} IP"))
    } else {
        Ok(format!(
            "bỏ chặn {} IP, {failed} IP không gỡ được quy tắc tường lửa",
            total - failed
        ))
    }
}

/// Quét nhật ký và chặn các IP đang dò mật khẩu.
///
/// Trả về câu mô tả kết quả — kể cả khi không chặn ai, vì "không phát hiện
/// gì" cũng là một câu trả lời người dùng cần nghe.
pub fn auto_block(list: &mut BlockList, threshold: u32) -> Result<String> {
    privilege::require_admin()?;

    let suspects = eventlog::brute_force_suspects(threshold, BRUTE_FORCE_WINDOW_MIN, SCAN_LIMIT)?;
    if suspects.is_empty() {
        return Ok(format!(
            "quét {BRUTE_FORCE_WINDOW_MIN} phút gần nhất: không có IP nào sai quá {threshold} lần"
        ));
    }

    let mut blocked = Vec::new();
    for (ip, count) in suspects {
        if list.contains(&ip) {
            continue;
        }
        if firewall::is_protected(&ip).is_some() {
            continue;
        }
        if firewall::block_ip(&ip).is_ok() {
            list.insert(
                &ip,
                format!("Tự động chặn: sai {count} lần trong {BRUTE_FORCE_WINDOW_MIN} phút"),
                count,
            );
            blocked.push(ip);
        }
    }

    if blocked.is_empty() {
        return Ok("các IP đáng ngờ đều đã nằm trong danh sách chặn".to_string());
    }

    list.save_reporting();
    Ok(format!(
        "chặn {} IP đang dò mật khẩu: {}",
        blocked.len(),
        blocked.join(", ")
    ))
}
