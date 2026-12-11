//! Lịch sử đăng nhập RDP, đọc từ Windows Event Log.
//!
//! Dùng API truy vấn hiện đại (`EvtQuery`/`EvtNext`/`EvtRender`) thay cho
//! `wevtutil.exe`: không có tiến trình con, và lọc ngay ở tầng Windows nên
//! không phải đọc hết hàng chục nghìn bản ghi rồi loại bỏ.
//!
//! Hai nguồn, vì không nguồn nào đủ một mình:
//!
//! - `Security` (sự kiện 4625) — các lần đăng nhập THẤT BẠI, kèm IP nguồn.
//!   Đây là nguồn duy nhất phát hiện được dò mật khẩu. Chỉ đọc được khi có
//!   quyền Administrator.
//! - `TerminalServices-LocalSessionManager` (21, 25) — các phiên RDP đã vào
//!   được, kèm IP. Đọc được không cần quyền cao.
//!
//! XML của Event Log được bóc bằng cách tìm thẻ, không dùng regex: mỗi trường
//! cần lấy chỉ có đúng một dạng, nên một bộ phân tích đầy đủ là thừa.

use crate::error::{CoreError, Result};
use crate::time::LocalTime;
use crate::winstr::wide;
use windows::core::PCWSTR;
use windows::Win32::System::EventLog::{
    EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection, EvtRender,
    EvtRenderEventXml, EVT_HANDLE,
};

const CHANNEL_SECURITY: &str = "Security";
const CHANNEL_RDP: &str = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational";

/// Số bản ghi lấy mỗi lượt gọi `EvtNext`.
const BATCH: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginEvent {
    pub at: LocalTime,
    pub username: String,
    /// Chuỗi rỗng khi sự kiện không ghi IP (ví dụ đăng nhập tại console).
    pub ip: String,
    pub success: bool,
}

impl LoginEvent {
    /// Nhãn IP để hiển thị.
    pub fn ip_label(&self) -> &str {
        if self.ip.is_empty() {
            "Tại máy"
        } else {
            &self.ip
        }
    }
}

struct EvtGuard(EVT_HANDLE);

impl Drop for EvtGuard {
    fn drop(&mut self) {
        if self.0 .0 != 0 {
            unsafe {
                let _ = EvtClose(self.0);
            }
        }
    }
}

/// Đọc tối đa `limit` sự kiện gần nhất từ một kênh.
fn query_channel(channel: &str, xpath: &str, limit: usize) -> Result<Vec<String>> {
    let ch = wide(channel);
    let q = wide(xpath);

    let handle = unsafe {
        EvtQuery(
            None,
            PCWSTR(ch.as_ptr()),
            PCWSTR(q.as_ptr()),
            // Đọc ngược từ mới nhất: bản ghi cần luôn nằm ở đầu, không phải
            // duyệt hết lịch sử.
            EvtQueryChannelPath.0 | EvtQueryReverseDirection.0,
        )
    }
    .map_err(|e| {
        // 5 = ACCESS_DENIED. Kênh Security chỉ Administrator đọc được.
        if e.code().0 as u32 & 0xFFFF == 5 {
            CoreError::NeedAdmin
        } else {
            CoreError::other(format!("Không đọc được nhật ký {channel}"))
        }
    })?;
    let _guard = EvtGuard(handle);

    let mut out = Vec::new();
    while out.len() < limit {
        let mut events = [0isize; BATCH];
        let mut returned: u32 = 0;
        let want = BATCH.min(limit - out.len());

        if unsafe { EvtNext(handle, &mut events[..want], 0, 0, &mut returned) }.is_err() {
            // Hết bản ghi: đây là cách API báo kết thúc, không phải lỗi.
            break;
        }
        if returned == 0 {
            break;
        }

        for raw in events.iter().take(returned as usize) {
            let event = EvtGuard(EVT_HANDLE(*raw));
            if let Some(xml) = render(event.0) {
                out.push(xml);
            }
        }
    }
    Ok(out)
}

/// Kết xuất một bản ghi thành XML.
fn render(event: EVT_HANDLE) -> Option<String> {
    let mut used: u32 = 0;
    let mut count: u32 = 0;

    // Gọi lần đầu với buffer rỗng chỉ để biết cần bao nhiêu byte.
    let _ = unsafe {
        EvtRender(
            None,
            event,
            EvtRenderEventXml.0,
            0,
            None,
            &mut used,
            &mut count,
        )
    };
    if used == 0 {
        return None;
    }

    let mut buf = vec![0u16; (used as usize).div_ceil(2) + 1];
    unsafe {
        EvtRender(
            None,
            event,
            EvtRenderEventXml.0,
            used,
            Some(buf.as_mut_ptr() as *mut core::ffi::c_void),
            &mut used,
            &mut count,
        )
    }
    .ok()?;

    Some(crate::winstr::from_wide(&buf))
}

/// Lấy nội dung giữa `<thẻ ...>` và `</thẻ>`.
///
/// Phải khớp đúng tên thẻ: tìm thô chuỗi `<User` sẽ trúng `<UserData>` đứng
/// trước nó trong XML của kênh RDP và trả về rác.
fn tag_value(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}");
    let mut from = 0;
    let start = loop {
        let at = xml[from..].find(&open)? + from;
        // Ký tự ngay sau tên thẻ phải kết thúc tên: `>`, khoảng trắng, hoặc
        // `/` của thẻ rỗng. Bất kỳ chữ cái nào nghĩa là một thẻ khác.
        match xml[at + open.len()..].chars().next() {
            Some(c) if c == '>' || c == '/' || c.is_whitespace() => break at,
            Some(_) => from = at + open.len(),
            None => return None,
        }
    };
    // Bỏ qua phần thuộc tính của thẻ mở.
    let after_attrs = xml[start..].find('>')? + start + 1;
    let close = format!("</{tag}>");
    let end = xml[after_attrs..].find(&close)? + after_attrs;
    Some(xml[after_attrs..end].to_string())
}

/// Lấy `<Data Name="X">giá trị</Data>` — dạng riêng của kênh Security.
fn data_value(xml: &str, name: &str) -> Option<String> {
    let needle = format!("Name=\"{name}\"");
    let at = xml.find(&needle)?;
    let after = xml[at..].find('>')? + at + 1;
    let end = xml[after..].find("</Data>")? + after;
    Some(xml[after..end].to_string())
}

/// `<TimeCreated SystemTime="2026-12-11T02:48:26.123Z"/>` → giờ địa phương.
///
/// Event Log ghi theo UTC. Quy đổi bằng chính độ lệch múi giờ mà Windows
/// đang dùng, không tự suy đoán.
fn parse_time(xml: &str) -> LocalTime {
    let Some(at) = xml.find("SystemTime=\"") else {
        return LocalTime::now();
    };
    let rest = &xml[at + 12..];
    let Some(end) = rest.find('"') else {
        return LocalTime::now();
    };
    crate::time::parse_utc_iso8601(&rest[..end]).unwrap_or_else(LocalTime::now)
}

fn clean_user(raw: &str) -> String {
    // `DOMAIN\user` → `user`
    raw.rsplit('\\').next().unwrap_or(raw).trim().to_string()
}

fn clean_ip(raw: &str) -> String {
    let s = raw.trim();
    if s.is_empty() || s == "-" || s.eq_ignore_ascii_case("LOCAL") {
        String::new()
    } else {
        s.to_string()
    }
}

/// Các lần đăng nhập THẤT BẠI gần nhất (sự kiện 4625).
pub fn failed_logins(limit: usize) -> Result<Vec<LoginEvent>> {
    let xmls = query_channel(CHANNEL_SECURITY, "*[System[EventID=4625]]", limit)?;
    Ok(xmls
        .iter()
        .map(|xml| LoginEvent {
            at: parse_time(xml),
            username: clean_user(&data_value(xml, "TargetUserName").unwrap_or_default()),
            ip: clean_ip(&data_value(xml, "IpAddress").unwrap_or_default()),
            success: false,
        })
        .collect())
}

/// Các phiên RDP đã vào được gần nhất (sự kiện 21 và 25).
pub fn successful_logins(limit: usize) -> Result<Vec<LoginEvent>> {
    let xmls = query_channel(CHANNEL_RDP, "*[System[(EventID=21 or EventID=25)]]", limit)?;
    Ok(xmls
        .iter()
        .map(|xml| LoginEvent {
            at: parse_time(xml),
            username: clean_user(&tag_value(xml, "User").unwrap_or_default()),
            ip: clean_ip(&tag_value(xml, "Address").unwrap_or_default()),
            success: true,
        })
        .collect())
}

/// Địa chỉ nguồn của các phiên RDP gần đây, theo mã phiên, mới nhất trước.
///
/// Đây là địa chỉ **máy chủ thật sự nhìn thấy**, khác hẳn `WTSClientAddress`
/// vốn do chính máy khách tự khai — sau NAT thì máy khách khai địa chỉ LAN
/// của nó (192.168.x.x), một con số máy chủ không bao giờ thấy và cũng không
/// dùng để mở tường lửa được.
pub fn session_addresses(limit: usize) -> Vec<(u32, String)> {
    let Ok(xmls) = query_channel(CHANNEL_RDP, "*[System[(EventID=21 or EventID=25)]]", limit)
    else {
        return Vec::new();
    };
    xmls.iter()
        .filter_map(|xml| {
            let sid = tag_value(xml, "SessionID")?.trim().parse::<u32>().ok()?;
            let ip = clean_ip(&tag_value(xml, "Address")?);
            if ip.is_empty() {
                None
            } else {
                Some((sid, ip))
            }
        })
        .collect()
}

/// Toàn bộ lịch sử đăng nhập, mới nhất trước.
///
/// Thiếu quyền đọc kênh Security không làm hỏng cả danh sách: phần đăng nhập
/// thành công vẫn hiện, kèm một lời nhắc đúng nguyên nhân.
pub fn recent_logins(limit: usize) -> (Vec<LoginEvent>, Option<String>) {
    let mut all = Vec::new();
    let mut warning = None;

    match failed_logins(limit) {
        Ok(mut v) => all.append(&mut v),
        Err(CoreError::NeedAdmin) => {
            warning = Some("Cần quyền Administrator để đọc các lần đăng nhập thất bại.".to_string())
        }
        Err(e) => warning = Some(e.to_string()),
    }

    if let Ok(mut v) = successful_logins(limit) {
        all.append(&mut v);
    }

    all.sort_by_key(|e| std::cmp::Reverse(e.at));
    all.truncate(limit);
    (all, warning)
}

/// Các IP đăng nhập sai nhiều hơn `threshold` lần trong `minutes` phút qua.
///
/// Bỏ qua sự kiện không có IP: đăng nhập sai tại console không phải dò mật
/// khẩu từ xa, và "chặn" một IP rỗng sẽ tạo quy tắc tường lửa vô nghĩa.
pub fn brute_force_suspects(
    threshold: u32,
    minutes: i64,
    limit: usize,
) -> Result<Vec<(String, u32)>> {
    let events = failed_logins(limit)?;
    let now = LocalTime::now();

    let mut counts: Vec<(String, u32)> = Vec::new();
    for e in events {
        if e.ip.is_empty() || now.minutes_since(&e.at) > minutes {
            continue;
        }
        match counts.iter_mut().find(|(ip, _)| *ip == e.ip) {
            Some((_, n)) => *n += 1,
            None => counts.push((e.ip.clone(), 1)),
        }
    }

    counts.retain(|(_, n)| *n >= threshold);
    counts.sort_by_key(|c| std::cmp::Reverse(c.1));
    Ok(counts)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECURITY_XML: &str = r#"<Event><System><EventID>4625</EventID>
        <TimeCreated SystemTime="2026-12-11T02:48:26.1234567Z"/></System>
        <EventData><Data Name="TargetUserName">Administrator</Data>
        <Data Name="IpAddress">103.21.44.7</Data></EventData></Event>"#;

    const RDP_XML: &str = r#"<Event><System><EventID>21</EventID>
        <TimeCreated SystemTime="2026-12-11T02:50:00.0000000Z"/></System>
        <UserData><EventXML><User>LAPTOP\ASUS</User>
        <Address>14.241.12.34</Address></EventXML></UserData></Event>"#;

    #[test]
    fn boc_duoc_truong_cua_kenh_security() {
        assert_eq!(
            data_value(SECURITY_XML, "TargetUserName").unwrap(),
            "Administrator"
        );
        assert_eq!(
            data_value(SECURITY_XML, "IpAddress").unwrap(),
            "103.21.44.7"
        );
        assert_eq!(data_value(SECURITY_XML, "KhongCo"), None);
    }

    #[test]
    fn boc_duoc_truong_cua_kenh_rdp() {
        // `<User>` nằm sau `<UserData>`: khớp thô tên thẻ sẽ lấy nhầm.
        assert_eq!(tag_value(RDP_XML, "User").unwrap(), "LAPTOP\\ASUS");
        assert_eq!(tag_value(RDP_XML, "Address").unwrap(), "14.241.12.34");
        assert_eq!(tag_value(RDP_XML, "EventID").unwrap(), "21");
        assert_eq!(
            tag_value(RDP_XML, "Addr"),
            None,
            "tên thẻ phải khớp trọn vẹn"
        );
    }

    #[test]
    fn bo_ten_mien_khoi_ten_nguoi_dung() {
        assert_eq!(clean_user("LAPTOP\\ASUS"), "ASUS");
        assert_eq!(clean_user("ASUS"), "ASUS");
        assert_eq!(clean_user(""), "");
    }

    #[test]
    fn coi_ip_rong_va_dau_gach_la_khong_co_ip() {
        assert_eq!(clean_ip("-"), "");
        assert_eq!(clean_ip(" "), "");
        assert_eq!(clean_ip("LOCAL"), "");
        assert_eq!(clean_ip("103.21.44.7"), "103.21.44.7");
    }

    #[test]
    fn doc_duoc_moc_thoi_gian() {
        let t = parse_time(SECURITY_XML);
        assert_eq!((t.year, t.month, t.day), (2026, 12, 11));
    }
}
