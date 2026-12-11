//! Phiên đăng nhập hiện tại.
//!
//! Tồn tại vì đúng một câu hỏi: **địa chỉ nào đang điều khiển máy này?**
//! Chương trình phải biết nó để không bao giờ tự chặn mất đường vào của
//! người đang dùng. Một bộ chặn tự động chặn nhầm IP của chính người quản
//! trị thì nguy hiểm hơn hẳn kẻ nó định chặn: kẻ kia còn đường khác, người
//! quản trị thì không.

use windows::Win32::System::RemoteDesktop::{
    WTSActive, WTSClientAddress, WTSEnumerateSessionsW, WTSFreeMemory,
    WTSQuerySessionInformationW, WTS_CLIENT_ADDRESS, WTS_CURRENT_SERVER_HANDLE,
    WTS_CURRENT_SESSION, WTS_SESSION_INFOW,
};

/// Mã họ địa chỉ của Windows (giống `AF_INET`/`AF_INET6`).
const AF_INET: u32 = 2;
const AF_INET6: u32 = 23;

/// Địa chỉ IP mà phiên hiện tại đang kết nối từ đó.
///
/// `None` khi đang ngồi trực tiếp trước máy (phiên console) hoặc khi Windows
/// không cho biết — và `None` có nghĩa là "không biết", không phải "không có
/// ai". Người gọi phải xử lý nó như một ẩn số, đừng coi là an toàn.
pub fn client_ip() -> Option<String> {
    let mut buffer: windows::core::PWSTR = windows::core::PWSTR::null();
    let mut returned: u32 = 0;

    // Dù khai báo trả về PWSTR, với `WTSClientAddress` Windows trả về một
    // `WTS_CLIENT_ADDRESS` nhị phân. Đây là cách API này vốn được định nghĩa:
    // một con trỏ chung dùng cho mọi lớp thông tin.
    unsafe {
        WTSQuerySessionInformationW(
            Some(WTS_CURRENT_SERVER_HANDLE),
            WTS_CURRENT_SESSION,
            WTSClientAddress,
            &mut buffer,
            &mut returned,
        )
        .ok()?;
    }

    if buffer.is_null() || (returned as usize) < std::mem::size_of::<WTS_CLIENT_ADDRESS>() {
        unsafe { free(buffer) };
        return None;
    }

    let addr = unsafe { *(buffer.0 as *const WTS_CLIENT_ADDRESS) };
    unsafe { free(buffer) };

    format_address(addr.AddressFamily, &addr.Address)
}

/// Địa chỉ của MỌI phiên từ xa đang hoạt động trên máy.
///
/// Khác [`client_ip`] ở chỗ nó không hỏi về phiên của chính tiến trình gọi.
/// Dịch vụ nền chạy dưới SYSTEM nằm ở phiên 0, nên hỏi "phiên của tôi" thì
/// chẳng bao giờ ra ai; nó phải duyệt hết bảng phiên.
///
/// Dùng để gia hạn quyền truy cập khi người dùng còn đang làm việc: quy tắc
/// tường lửa bị viết lại sẽ khiến Windows xét lại cả những kết nối đang mở
/// và cắt chúng, nên quyền hết hạn giữa chừng là đá người dùng ra ngoài.
pub fn active_client_ips() -> Vec<String> {
    let mut list: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
    let mut count: u32 = 0;

    if unsafe {
        WTSEnumerateSessionsW(
            Some(WTS_CURRENT_SERVER_HANDLE),
            0,
            1,
            &mut list,
            &mut count,
        )
    }
    .is_err()
        || list.is_null()
    {
        return Vec::new();
    }

    let sessions = unsafe { std::slice::from_raw_parts(list, count as usize) };
    let mut out: Vec<String> = Vec::new();
    for s in sessions {
        // Chỉ phiên đang hoạt động. Phiên đã ngắt vẫn còn trong bảng một lúc,
        // mà người đã rời đi thì không có lý do gì giữ cửa mở cho họ.
        if s.State != WTSActive {
            continue;
        }
        if let Some(ip) = session_client_ip(s.SessionId) {
            if !out.iter().any(|x| x == &ip) {
                out.push(ip);
            }
        }
    }
    unsafe { WTSFreeMemory(list as *mut core::ffi::c_void) };
    out
}

/// Địa chỉ của một phiên cụ thể.
fn session_client_ip(session: u32) -> Option<String> {
    let mut buffer: windows::core::PWSTR = windows::core::PWSTR::null();
    let mut returned: u32 = 0;

    unsafe {
        WTSQuerySessionInformationW(
            Some(WTS_CURRENT_SERVER_HANDLE),
            session,
            WTSClientAddress,
            &mut buffer,
            &mut returned,
        )
        .ok()?;
    }

    if buffer.is_null() || (returned as usize) < std::mem::size_of::<WTS_CLIENT_ADDRESS>() {
        unsafe { free(buffer) };
        return None;
    }

    let addr = unsafe { *(buffer.0 as *const WTS_CLIENT_ADDRESS) };
    unsafe { free(buffer) };

    format_address(addr.AddressFamily, &addr.Address)
}

unsafe fn free(buffer: windows::core::PWSTR) {
    if !buffer.is_null() {
        unsafe { WTSFreeMemory(buffer.0 as *mut core::ffi::c_void) };
    }
}

/// Dựng chuỗi địa chỉ từ phần nhị phân Windows trả về.
///
/// Tách riêng để kiểm thử được: hàm gọi API ở trên không chạy ngoài một phiên
/// Windows thật.
fn format_address(family: u32, bytes: &[u8; 20]) -> Option<String> {
    match family {
        // IPv4: bốn byte nằm ở vị trí 2..6, không phải từ đầu mảng. Hai byte
        // đầu là phần cổng của `sockaddr`, luôn bằng 0 ở đây.
        AF_INET => {
            let ip = std::net::Ipv4Addr::new(bytes[2], bytes[3], bytes[4], bytes[5]);
            if ip.is_unspecified() {
                None
            } else {
                Some(ip.to_string())
            }
        }
        AF_INET6 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&bytes[2..18]);
            let ip = std::net::Ipv6Addr::from(octets);
            if ip.is_unspecified() {
                None
            } else {
                Some(ip.to_string())
            }
        }
        // Phiên console hoặc họ địa chỉ không phải IP.
        _ => None,
    }
}

/// Tên máy khách đang kết nối, nếu có.
pub fn client_name() -> Option<String> {
    use windows::Win32::System::RemoteDesktop::WTSClientName;

    let mut buffer: windows::core::PWSTR = windows::core::PWSTR::null();
    let mut returned: u32 = 0;
    unsafe {
        WTSQuerySessionInformationW(
            Some(WTS_CURRENT_SERVER_HANDLE),
            WTS_CURRENT_SESSION,
            WTSClientName,
            &mut buffer,
            &mut returned,
        )
        .ok()?;
    }

    let name = if buffer.is_null() {
        String::new()
    } else {
        unsafe { buffer.to_string() }.unwrap_or_default()
    };
    unsafe { free(buffer) };

    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make(family: u32, parts: &[u8]) -> [u8; 20] {
        let mut b = [0u8; 20];
        b[2..2 + parts.len()].copy_from_slice(parts);
        let _ = family;
        b
    }

    #[test]
    fn doc_dia_chi_ipv4_bo_qua_hai_byte_dau() {
        let bytes = make(AF_INET, &[14, 241, 12, 34]);
        assert_eq!(
            format_address(AF_INET, &bytes).as_deref(),
            Some("14.241.12.34")
        );
    }

    #[test]
    fn doc_dia_chi_ipv6() {
        let mut parts = [0u8; 16];
        parts[0] = 0x20;
        parts[1] = 0x01;
        parts[2] = 0x0d;
        parts[3] = 0xb8;
        parts[15] = 1;
        let bytes = make(AF_INET6, &parts);
        assert_eq!(
            format_address(AF_INET6, &bytes).as_deref(),
            Some("2001:db8::1")
        );
    }

    #[test]
    fn dia_chi_rong_hoac_la_deu_tra_ve_khong_biet() {
        // Phiên console: Windows trả về họ địa chỉ 0.
        assert_eq!(format_address(0, &[0u8; 20]), None);
        // IPv4 toàn số 0 không phải một máy khách thật.
        assert_eq!(format_address(AF_INET, &[0u8; 20]), None);
        assert_eq!(format_address(AF_INET6, &[0u8; 20]), None);
    }
}
