//! Giới hạn IP được phép kết nối RDP (whitelist).
//!
//! Đây là thao tác dễ tự khóa mình ra ngoài nhất trong cả chương trình: một
//! danh sách thiếu đúng địa chỉ của người đang quản trị là mất đường vào máy
//! chủ, và không có cách sửa từ xa vì chính đường từ xa vừa bị đóng.
//!
//! Vì vậy ở đây:
//!
//! - **Phạm vi gắn vào quy tắc CHO PHÉP, không thêm quy tắc chặn.** Xem
//!   [`crate::ops::firewall::allow_rdp_port`] để biết vì sao.
//! - **Đặt whitelist cũng tắt nhóm Remote Desktop dựng sẵn của Windows.**
//!   Không có bước đó thì whitelist không giới hạn được ai: Windows Firewall
//!   hợp nhất các quy tắc cho phép, nên nhóm dựng sẵn với phạm vi "mọi địa
//!   chỉ" vẫn cho cả Internet vào. Xem
//!   [`crate::ops::firewall::disable_builtin_rdp`].
//! - **Danh sách được lưu ra đĩa** và là nguồn sự thật để hiển thị. Đọc lại
//!   phạm vi từ `netsh` sẽ phải bóc chuỗi kết quả, mà tên các trường trong
//!   đó đổi theo ngôn ngữ Windows — bản tiền nhiệm vấp đúng chỗ này khi đọc
//!   `net accounts` bằng biểu thức chính quy.
//! - **[`clear`] không cần danh sách và không cần gì đọc được**, để đường
//!   quay lại trạng thái "mở cho mọi IP" luôn chạy được kể cả khi tệp danh
//!   sách hỏng.
//! - **Không có hàm nào tự áp dụng khi khởi động.** Chương trình chỉ đổi
//!   tường lửa khi người dùng bấm.

use crate::error::{CoreError, Result};
use crate::ops::{firewall, rdp};
use crate::{fsx, log, paths, privilege};

/// Số địa chỉ tối đa trong whitelist.
///
/// `netsh` nhận `remoteip` dạng danh sách ngăn bằng dấu phẩy; danh sách quá
/// dài vừa khó kiểm lại bằng mắt vừa dễ vượt giới hạn độ dài tham số.
const MAX_ENTRIES: usize = 32;

/// Đọc whitelist đang lưu. Danh sách rỗng nghĩa là mở cho mọi IP.
///
/// Không bao giờ trả lỗi: tệp hỏng hoặc chưa có đều có nghĩa "chưa giới hạn",
/// và đó cũng là trạng thái an toàn hơn cho đường vào của người quản trị.
pub fn current() -> Vec<String> {
    let path = paths::rdp_scope_file();
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return Vec::new();
    };
    match serde_json::from_str::<Vec<String>>(&raw) {
        Ok(list) => list,
        Err(e) => {
            log::warn(&format!(
                "Danh sách IP cho phép {} không đọc được ({e}), coi như chưa giới hạn",
                path.display()
            ));
            Vec::new()
        }
    }
}

/// Đang giới hạn IP hay không.
pub fn is_active() -> bool {
    !current().is_empty()
}

/// Câu mô tả trạng thái hiện tại, cho giao diện.
pub fn summary() -> String {
    describe(&current())
}

/// Câu mô tả một danh sách bất kỳ.
///
/// Tách khỏi [`summary`] để kiểm thử được: `summary` đọc tệp thật của người
/// dùng nên kết quả của nó phụ thuộc vào máy đang chạy test.
fn describe(list: &[String]) -> String {
    match list.len() {
        0 => "Mọi IP đều kết nối được".to_string(),
        1 => format!("Chỉ {} kết nối được", list[0]),
        n => format!("Chỉ {n} địa chỉ kết nối được: {}", list.join(", ")),
    }
}

/// Tách và kiểm tra danh sách người dùng gõ vào.
///
/// Nhận dấu phẩy, khoảng trắng và xuống dòng làm dấu phân cách, vì người
/// dùng dán danh sách từ nhiều nguồn khác nhau.
pub fn parse(input: &str) -> Result<Vec<String>> {
    let mut out: Vec<String> = Vec::new();

    for part in input.split([',', ';', ' ', '\t', '\n', '\r']) {
        let item = part.trim();
        if item.is_empty() {
            continue;
        }
        if !firewall::valid_ip_or_cidr(item) {
            return Err(CoreError::other(format!(
                "'{item}' không phải địa chỉ IP hợp lệ (ví dụ 14.241.12.34 hoặc 1.2.3.0/24)"
            )));
        }
        // Trùng lặp chỉ làm quy tắc dài thêm, không đổi ý nghĩa.
        if !out.iter().any(|x| x.eq_ignore_ascii_case(item)) {
            out.push(item.to_string());
        }
    }

    if out.is_empty() {
        return Err(CoreError::other(
            "Chưa có địa chỉ nào — nhập ít nhất một IP, hoặc bấm 'Mở cho mọi IP' để bỏ giới hạn",
        ));
    }
    if out.len() > MAX_ENTRIES {
        return Err(CoreError::other(format!(
            "Tối đa {MAX_ENTRIES} địa chỉ; đang có {}",
            out.len()
        )));
    }
    // Một whitelist gồm 0.0.0.0/0 không giới hạn gì cả nhưng lại hiện ra như
    // đang giới hạn — tệ hơn là không bật, vì nó tạo cảm giác an toàn sai.
    if let Some(all) = out
        .iter()
        .find(|x| x.as_str() == "0.0.0.0/0" || x.as_str() == "::/0")
    {
        return Err(CoreError::other(format!(
            "'{all}' là toàn bộ Internet, không phải một giới hạn — dùng 'Mở cho mọi IP' nếu muốn vậy"
        )));
    }

    Ok(out)
}

/// Đặt whitelist: chỉ các địa chỉ trong danh sách được kết nối RDP.
///
/// Ghi tường lửa TRƯỚC rồi mới lưu tệp. Nếu `netsh` thất bại thì tệp không
/// đổi, nên màn hình vẫn đúng với thực tế; làm ngược lại sẽ hiện ra một
/// whitelist không tồn tại trên tường lửa.
pub fn set(list: &[String]) -> Result<String> {
    if list.is_empty() {
        return clear();
    }
    privilege::require_admin()?;

    // Tường lửa tắt thì quy tắc này không chặn được ai, nhưng nó NẰM LẠI
    // trên máy. Tới lúc có người bật tường lửa lên — bạn, nhà cung cấp, hay
    // một bản cập nhật Windows — nó bỗng có hiệu lực và khoá mọi địa chỉ
    // ngoài danh sách. Người bật lúc đó chẳng liên quan gì tới cái danh sách
    // viết từ nhiều tháng trước. Đã xảy ra thật, nên thà không ghi.
    let off = firewall::disabled_profiles();
    if !off.is_empty() {
        return Err(CoreError::other(format!(
            "Tường lửa Windows đang tắt ({}). Đặt danh sách IP lúc này không chặn được ai, \
             mà sẽ khoá máy khi có người bật tường lửa lên — bật tường lửa rồi thử lại.",
            off.join(", ")
        )));
    }

    let port = rdp::status().port;
    firewall::allow_rdp_port(port, list)?;
    save(list)?;

    // Hẹp quy tắc của mình lại là chưa đủ: nhóm Remote Desktop dựng sẵn của
    // Windows vẫn cho mọi địa chỉ vào cổng 3389, và Windows Firewall hợp
    // nhất các quy tắc cho phép. Phải tắt nhóm đó thì whitelist mới có
    // nghĩa — xem [`firewall::disable_builtin_rdp`].
    //
    // Tắt SAU khi đã mở quy tắc whitelist, không phải trước: làm ngược lại
    // thì giữa hai bước không còn đường nào vào máy.
    let mut message = format!(
        "chỉ cho {} địa chỉ kết nối RDP vào cổng {port}: {}",
        list.len(),
        list.join(", ")
    );

    // Không hủy cả thao tác khi bước này hỏng: whitelist đã áp xong và
    // người dùng vẫn vào được. Nhưng phải nói thẳng rằng giới hạn chưa có
    // hiệu lực thật, vì một giới hạn tưởng là có mới là thứ nguy hiểm.
    if let Err(e) = firewall::disable_builtin_rdp() {
        log::warn(&format!("Không tắt được nhóm Remote Desktop dựng sẵn: {e}"));
        message.push_str(
            ". CẢNH BÁO: chưa tắt được nhóm quy tắc Remote Desktop dựng sẵn của Windows, \
             nên các địa chỉ ngoài danh sách có thể vẫn kết nối được",
        );
    }

    Ok(message)
}

/// Bỏ giới hạn, mở cổng RDP cho mọi IP.
pub fn clear() -> Result<String> {
    privilege::require_admin()?;

    let port = rdp::status().port;
    firewall::allow_rdp_port(port, &[])?;
    save(&[])?;

    let mut message = format!("mở cổng RDP {port} cho mọi IP");

    // Trả lại nhóm dựng sẵn đúng như lúc chưa giới hạn. Chỉ bật lại nếu
    // chính chương trình đã tắt nó.
    if let Err(e) = firewall::restore_builtin_rdp() {
        log::warn(&format!("Không bật lại được nhóm Remote Desktop dựng sẵn: {e}"));
        message.push_str(
            ". Nhóm quy tắc Remote Desktop dựng sẵn của Windows vẫn đang tắt, \
             hãy bật lại trong Windows Firewall nếu cần",
        );
    }

    Ok(message)
}

fn save(list: &[String]) -> Result<()> {
    paths::ensure_dirs()?;
    let json = serde_json::to_string_pretty(list)?;
    fsx::write_atomic(&paths::rdp_scope_file(), &json)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tach_nhieu_kieu_dau_phan_cach() {
        let list = parse("1.2.3.4, 5.6.7.8\n9.10.11.0/24  2001:db8::1").unwrap();
        assert_eq!(list, ["1.2.3.4", "5.6.7.8", "9.10.11.0/24", "2001:db8::1"]);
    }

    #[test]
    fn bo_dia_chi_trung_lap() {
        let list = parse("1.2.3.4, 1.2.3.4").unwrap();
        assert_eq!(list, ["1.2.3.4"]);
    }

    #[test]
    fn tu_choi_danh_sach_rong() {
        assert!(parse("").is_err());
        assert!(parse("   ,  ,\n").is_err());
    }

    #[test]
    fn tu_choi_dia_chi_sai() {
        assert!(parse("1.2.3.4, khong-phai-ip").is_err());
        assert!(parse("999.1.1.1").is_err());
        assert!(parse("1.2.3.0/33").is_err());
    }

    #[test]
    fn tu_choi_whitelist_gom_toan_bo_internet() {
        assert!(parse("0.0.0.0/0").is_err(), "không phải một giới hạn");
        assert!(parse("1.2.3.4, ::/0").is_err());
    }

    #[test]
    fn tu_choi_danh_sach_qua_dai() {
        let many: Vec<String> = (1..=40).map(|i| format!("10.0.0.{i}")).collect();
        assert!(parse(&many.join(",")).is_err());
        let ok: Vec<String> = (1..=32).map(|i| format!("10.0.0.{i}")).collect();
        assert!(parse(&ok.join(",")).is_ok());
    }

    #[test]
    fn mo_ta_phan_biet_duoc_ba_trang_thai() {
        let none: Vec<String> = Vec::new();
        assert_eq!(describe(&none), "Mọi IP đều kết nối được");

        let one = vec!["1.2.3.4".to_string()];
        assert_eq!(describe(&one), "Chỉ 1.2.3.4 kết nối được");

        let two = vec!["1.2.3.4".to_string(), "5.6.7.0/24".to_string()];
        let text = describe(&two);
        assert!(text.contains("2 địa chỉ"), "{text}");
        assert!(
            text.contains("1.2.3.4") && text.contains("5.6.7.0/24"),
            "{text}"
        );
    }
}
