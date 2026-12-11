//! Ghép tường lửa, danh sách chặn và nhật ký đăng nhập thành các thao tác mà
//! tab "Bảo mật" cần.
//!
//! **Tệp danh sách là nguồn sự thật, tường lửa là hình chiếu của nó.** Trước
//! đây ngược lại — mỗi IP một quy tắc nên quy tắc tự nó đã nói đủ. Từ khi
//! gộp nhiều địa chỉ vào một quy tắc (xem [`firewall::apply_blocks`]) thì từ
//! quy tắc không suy ngược ra từng địa chỉ được nữa, nên mọi thay đổi đều là
//! "sửa danh sách rồi ghi lại toàn bộ".
//!
//! Đổi lại, thứ tự an toàn đảo chiều: ghi tường lửa TRƯỚC, lưu tệp SAU. Ghi
//! tường lửa hỏng thì tệp không đổi, nên màn hình vẫn đúng với thực tế.

use crate::blocklist::BlockList;
use crate::error::{CoreError, Result};
use crate::ops::{eventlog, firewall};
use crate::{log, privilege, session};

/// Cửa sổ thời gian khi tìm dấu hiệu dò mật khẩu.
pub const BRUTE_FORCE_WINDOW_MIN: i64 = 30;
/// Số bản ghi nhật ký đọc mỗi lần quét.
const SCAN_LIMIT: usize = 400;
/// Số địa chỉ tối đa nhận trong một lần dán danh sách.
const MAX_BULK: usize = 400;

/// Kết quả một lượt quét và chặn tự động.
#[derive(Debug, Clone, Default)]
pub struct AutoBlockReport {
    /// Các IP vừa bị chặn trong lượt này.
    pub blocked: Vec<String>,
    /// Số IP đáng ngờ đã nằm sẵn trong danh sách.
    pub already: usize,
    /// Số IP bỏ qua vì từng đăng nhập thành công hoặc là IP đang kết nối.
    pub spared: usize,
}

impl AutoBlockReport {
    pub fn is_empty(&self) -> bool {
        self.blocked.is_empty()
    }

    pub fn summary(&self, threshold: u32) -> String {
        if !self.blocked.is_empty() {
            return format!(
                "chặn {} IP đang dò mật khẩu: {}",
                self.blocked.len(),
                self.blocked.join(", ")
            );
        }
        if self.already > 0 {
            return format!(
                "{} IP đáng ngờ đều đã nằm trong danh sách chặn",
                self.already
            );
        }
        if self.spared > 0 {
            return format!(
                "bỏ qua {} IP vì từng đăng nhập thành công hoặc đang là đường vào của bạn",
                self.spared
            );
        }
        format!(
            "quét {BRUTE_FORCE_WINDOW_MIN} phút gần nhất: không có IP nào sai quá {threshold} lần"
        )
    }
}

/// Ghi danh sách hiện tại ra tường lửa rồi lưu tệp.
fn commit(list: &mut BlockList) -> Result<()> {
    let ips: Vec<String> = list.all().iter().map(|e| e.ip.clone()).collect();
    firewall::apply_blocks(&ips)?;
    list.save_reporting();
    Ok(())
}

/// Chặn một hoặc nhiều IP do người dùng nhập.
///
/// Nhận cả danh sách dán vào: dấu phẩy, khoảng trắng và xuống dòng đều là
/// dấu phân cách. Chặn từng dải một là việc người ta làm hàng trăm lần khi
/// dọn một đợt dò mật khẩu, và mỗi lần lại phải chờ một lệnh `netsh`.
pub fn block(list: &mut BlockList, input: &str, reason: &str) -> Result<String> {
    // Kiểm tra dữ liệu TRƯỚC khi kiểm tra quyền: người dùng đang nhìn vào ô
    // vừa gõ, nên lỗi ở ô đó là thứ cần nói trước. Báo "cần quyền admin" cho
    // một địa chỉ vốn đã sai khiến họ đi cài lại quyền rồi gặp đúng lỗi cũ.
    let ips = parse_list(input)?;
    privilege::require_admin()?;

    let mut added = 0;
    for ip in &ips {
        if list.contains(ip) {
            continue;
        }
        list.insert(ip, reason, 0);
        added += 1;
    }

    if added == 0 {
        return Ok(format!(
            "{} địa chỉ đều đã nằm trong danh sách chặn",
            ips.len()
        ));
    }

    commit(list)?;

    if added == 1 {
        Ok(format!("chặn IP {}", ips[0]))
    } else {
        Ok(format!(
            "chặn thêm {added} địa chỉ (gửi vào {} mục)",
            ips.len()
        ))
    }
}

/// Tách và kiểm tra danh sách địa chỉ người dùng nhập.
pub fn parse_list(input: &str) -> Result<Vec<String>> {
    let mut out: Vec<String> = Vec::new();

    for part in input.split([',', ';', ' ', '\t', '\n', '\r']) {
        let item = part.trim();
        if item.is_empty() {
            continue;
        }
        let ip = firewall::validate(item)?;
        if !out.iter().any(|x| x.eq_ignore_ascii_case(&ip)) {
            out.push(ip);
        }
    }

    if out.is_empty() {
        return Err(CoreError::other(
            "Chưa có địa chỉ nào — nhập một IP hoặc dán cả danh sách dải CIDR",
        ));
    }
    if out.len() > MAX_BULK {
        return Err(CoreError::other(format!(
            "Tối đa {MAX_BULK} địa chỉ một lần; đang có {}",
            out.len()
        )));
    }
    Ok(out)
}

/// Bỏ chặn một IP.
pub fn unblock(list: &mut BlockList, ip: &str) -> Result<String> {
    privilege::require_admin()?;
    list.remove(ip);
    commit(list)?;
    // Bản cũ tạo mỗi IP một quy tắc; gỡ luôn để nó không chặn tiếp.
    firewall::delete_legacy_block_rule(ip);
    Ok(format!("bỏ chặn IP {ip}"))
}

/// Bỏ chặn toàn bộ.
pub fn unblock_all(list: &mut BlockList) -> Result<String> {
    privilege::require_admin()?;

    let ips: Vec<String> = list.all().iter().map(|e| e.ip.clone()).collect();
    let total = ips.len();
    if total == 0 {
        return Ok("danh sách chặn vốn đã trống".to_string());
    }

    for ip in &ips {
        list.remove(ip);
    }
    commit(list)?;
    for ip in &ips {
        firewall::delete_legacy_block_rule(ip);
    }

    Ok(format!("bỏ chặn toàn bộ {total} IP"))
}

/// Ghi lại danh sách ra tường lửa.
///
/// Dùng khi khởi động: quy tắc tường lửa có thể đã bị xóa bằng tay, bị một
/// công cụ khác dọn, hoặc chưa bao giờ được tạo vì lần chặn trước chạy không
/// có quyền. Danh sách trên màn hình phải đúng với thứ đang thật sự chặn.
pub fn reapply(list: &mut BlockList) -> Result<String> {
    privilege::require_admin()?;
    let count = list.all().len();
    commit(list)?;
    Ok(format!("áp lại {count} địa chỉ vào tường lửa"))
}

/// Quét nhật ký và chặn các IP đang dò mật khẩu.
///
/// Hai lớp bảo vệ để không bao giờ tự chặn mất đường vào của người quản trị:
///
/// 1. **IP của phiên đang điều khiển máy** không bao giờ bị chặn, kể cả khi
///    nó vừa gõ sai mật khẩu vài lần.
/// 2. **IP từng đăng nhập THÀNH CÔNG** trong cùng cửa sổ thời gian cũng được
///    tha. Kẻ dò mật khẩu không đăng nhập được; ai đăng nhập được thì gõ sai
///    mấy lần đầu cũng chỉ là người quên mật khẩu.
pub fn auto_block(list: &mut BlockList, threshold: u32) -> Result<AutoBlockReport> {
    privilege::require_admin()?;

    let suspects = eventlog::brute_force_suspects(threshold, BRUTE_FORCE_WINDOW_MIN, SCAN_LIMIT)?;
    let mut report = AutoBlockReport::default();
    if suspects.is_empty() {
        return Ok(report);
    }

    let spared = trusted_ips();

    for (ip, count) in suspects {
        if list.contains(&ip) {
            report.already += 1;
            continue;
        }
        if firewall::is_protected(&ip).is_some() {
            report.spared += 1;
            continue;
        }
        if spared.iter().any(|t| t.eq_ignore_ascii_case(&ip)) {
            log::warn(&format!(
                "Không chặn {ip}: đang là đường vào hoặc vừa đăng nhập thành công"
            ));
            report.spared += 1;
            continue;
        }

        list.insert(
            &ip,
            format!("Tự động chặn: sai {count} lần trong {BRUTE_FORCE_WINDOW_MIN} phút"),
            count,
        );
        report.blocked.push(ip);
    }

    if !report.blocked.is_empty() {
        commit(list)?;
    }
    Ok(report)
}

/// Những IP không bao giờ được chặn tự động.
fn trusted_ips() -> Vec<String> {
    let mut out = Vec::new();

    // Đường vào của chính người đang dùng máy.
    if let Some(ip) = session::client_ip() {
        out.push(ip);
    }

    // Ai đăng nhập được thì không phải đang dò mật khẩu.
    let (events, _) = eventlog::recent_logins(SCAN_LIMIT);
    for e in events {
        if e.success && !e.ip.is_empty() && !out.iter().any(|x| x == &e.ip) {
            out.push(e.ip.clone());
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tach_danh_sach_nhieu_dia_chi() {
        let list = parse_list("1.2.3.4, 5.6.7.0/24\n8.8.8.8").unwrap();
        assert_eq!(list, ["1.2.3.4", "5.6.7.0/24", "8.8.8.8"]);
    }

    #[test]
    fn bo_dia_chi_trung_lap() {
        assert_eq!(parse_list("1.2.3.4 1.2.3.4").unwrap(), ["1.2.3.4"]);
    }

    #[test]
    fn tu_choi_danh_sach_rong_hoac_sai() {
        assert!(parse_list("").is_err());
        assert!(parse_list("  \n ").is_err());
        assert!(parse_list("1.2.3.4, khong-phai-ip").is_err());
        // Địa chỉ của chính máy này vẫn bị từ chối kể cả khi dán cả danh sách.
        assert!(parse_list("1.2.3.4, 127.0.0.1").is_err());
        assert!(
            parse_list("0.0.0.0/0").is_ok(),
            "chặn toàn bộ là lựa chọn hợp lệ"
        );
    }

    #[test]
    fn tu_choi_danh_sach_qua_dai() {
        let many: Vec<String> = (1..=MAX_BULK + 1)
            .map(|i| format!("10.{}.{}.1", i / 256, i % 256))
            .collect();
        assert!(parse_list(&many.join(",")).is_err());
    }

    #[test]
    fn cau_mo_ta_phan_biet_duoc_cac_ket_qua() {
        let mut r = AutoBlockReport::default();
        assert!(r.summary(5).contains("không có IP nào"));

        r.spared = 2;
        assert!(r.summary(5).contains("bỏ qua 2 IP"));

        r.already = 3;
        assert!(r.summary(5).contains("3 IP đáng ngờ"));

        r.blocked.push("1.2.3.4".to_string());
        assert!(r.summary(5).contains("1.2.3.4"));
    }
}
