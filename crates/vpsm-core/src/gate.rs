//! Duyệt đăng nhập RDP: cổng đóng sẵn, chỉ mở cho địa chỉ vừa được duyệt.
//!
//! Khác với [`crate::ops::ipscope`] ở một điểm: whitelist là danh sách tĩnh
//! bạn tự gõ, còn ở đây là **quyền truy cập có hạn** do bạn duyệt qua Telegram.
//! Hai thứ cộng lại mới thành phạm vi thật của quy tắc tường lửa.
//!
//! # Vì sao phải có đúng một nơi ghi tường lửa
//!
//! Quy tắc `VPSManager_RDP` là một quy tắc duy nhất, và mỗi lần ghi là xoá
//! rồi tạo lại ([`crate::ops::firewall::allow_rdp_port`]). Hai tiến trình
//! cùng ghi sẽ có lúc không còn quy tắc nào, và mỗi bên tin vào danh sách
//! của riêng mình. Nên khi duyệt đăng nhập bật, **dịch vụ nền là chủ duy nhất** của
//! quy tắc đó; giao diện chỉ ghi ý muốn ra tệp rồi đợi.
//!
//! # Vì sao quyền truy cập và whitelist nằm ở hai tệp
//!
//! `rdp-allowed-ips.json` là ý muốn lâu dài của bạn, bạn sửa bằng tay.
//! `rdp-leases.json` là quyền truy cập tạm, dịch vụ nền sinh ra và tự dọn. Gộp
//! chung thì mỗi lần bấm "Áp dụng" trên giao diện là xoá sạch quyền truy cập đang
//! có, và mỗi lần duyệt một IP là whitelist của bạn tự dài ra.
//!
//! # Đóng cổng nghĩa là KHÔNG có quy tắc cho phép nào
//!
//! Không phải là một quy tắc với phạm vi rỗng: trong
//! [`crate::ops::firewall::allow_rdp_port`], danh sách rỗng lại có nghĩa
//! `remoteip=any`, đúng ngược lại điều mình muốn. Windows chặn mọi kết nối
//! vào không khớp quy tắc nào, nên xoá quy tắc đi là đóng.

use crate::error::Result;
use crate::ops::{firewall, ipscope, rdp};
use crate::settings::MachineSettings;
use crate::time::LocalTime;
use crate::{fsx, log, paths};
use serde::{Deserialize, Serialize};

/// Số quyền truy cập tối đa cùng lúc.
///
/// Phạm vi của quy tắc tường lửa là whitelist tĩnh cộng quyền truy cập, mà
/// `netsh` nhận tham số dài có hạn và [`ipscope`] đã giới hạn whitelist ở 32
/// mục. Giữ quyền truy cập ở mức này thì tổng vẫn còn cách giới hạn rất xa.
pub const MAX_LEASES: usize = 16;

/// Một lần cho phép một địa chỉ đăng nhập.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lease {
    /// IP hoặc dải CIDR được mở.
    pub ip: String,
    /// Mở từ lúc nào.
    pub since: LocalTime,
    /// Hết hạn lúc nào.
    pub until: LocalTime,
    /// Ai duyệt — `telegram:<id>` hoặc `giao diện`.
    pub by: String,
}

impl Lease {
    /// Còn bao nhiêu phút nữa thì hết hạn. Âm nghĩa là đã quá hạn.
    pub fn minutes_left(&self, now: &LocalTime) -> i64 {
        self.until.minutes_since(now)
    }

    /// Nhãn ngắn cho giao diện và cho tin nhắn Telegram.
    pub fn label(&self, now: &LocalTime) -> String {
        let left = self.minutes_left(now);
        if left <= 0 {
            format!("{} — đã hết hạn", self.ip)
        } else {
            format!("{} — còn {left} phút", self.ip)
        }
    }
}

/// Duyệt đăng nhập có đang bật không.
///
/// Dùng để các đường ghi tường lửa khác tự từ chối: khi duyệt đăng nhập bật thì
/// dịch vụ nền là chủ duy nhất của quy tắc `VPSManager_RDP`, và mọi thay đổi
/// từ nơi khác sẽ bị nó ghi đè trong vài giây — lặng lẽ, nên khó hiểu hơn
/// hẳn một lời từ chối thẳng thắn.
pub fn is_enabled() -> bool {
    MachineSettings::load().gate_enabled
}

/// Lời từ chối chung cho các thao tác đụng tường lửa RDP khi duyệt đăng nhập đang bật.
pub fn refuse_if_enabled(what: &str) -> Result<()> {
    if is_enabled() {
        return Err(crate::CoreError::other(format!(
            "{what} đang do duyệt đăng nhập quản lý — tắt duyệt đăng nhập ở tab Đăng nhập nâng cao trước"
        )));
    }
    Ok(())
}

/// Đọc danh sách quyền truy cập. Tệp hỏng hoặc chưa có đều là "không có giấy
/// phép nào" — trạng thái chặt hơn, nên an toàn khi nghi ngờ.
pub fn leases() -> Vec<Lease> {
    let path = paths::rdp_leases_file();
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return Vec::new();
    };
    serde_json::from_str(&raw).unwrap_or_else(|e| {
        log::warn(&format!(
            "Danh sách quyền truy cập {} không đọc được ({e}), coi như chưa có",
            path.display()
        ));
        Vec::new()
    })
}

pub fn save_leases(list: &[Lease]) -> Result<()> {
    paths::ensure_dirs()?;
    let json = serde_json::to_string_pretty(list)?;
    fsx::write_atomic(&paths::rdp_leases_file(), &json)
}

/// Tách danh sách thành phần còn hiệu lực và phần đã hết hạn.
///
/// Hàm thuần để kiểm thử được mà không cần đồng hồ thật.
pub fn prune(list: Vec<Lease>, now: &LocalTime) -> (Vec<Lease>, Vec<Lease>) {
    list.into_iter().partition(|l| l.minutes_left(now) > 0)
}

/// Phạm vi thật của quy tắc tường lửa: whitelist tĩnh cộng quyền truy cập.
///
/// Trả về danh sách rỗng nghĩa là **đóng hẳn**, không phải "mở cho mọi IP".
/// Người gọi phải hiểu đúng chỗ này; xem ghi chú đầu tệp.
pub fn effective_scope(static_list: &[String], leases: &[Lease]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for ip in static_list.iter().chain(leases.iter().map(|l| &l.ip)) {
        if !out.iter().any(|x| x.eq_ignore_ascii_case(ip)) {
            out.push(ip.clone());
        }
    }
    out
}

/// Tường lửa đang ở trạng thái nào.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Applied {
    /// Duyệt đăng nhập tắt — quy tắc do giao diện quản lý như trước.
    Unmanaged,
    /// Không có quy tắc cho phép nào: cổng đóng với mọi địa chỉ.
    Closed,
    /// Đang mở cho đúng các địa chỉ này.
    Open(Vec<String>),
    /// Mất đường duyệt quá lâu nên đã lùi về danh sách IP tĩnh.
    ///
    /// Duyệt đăng nhập vẫn bật, nhưng không còn ai duyệt được thì giữ cửa đóng chỉ
    /// là tự khoá mình ra ngoài. Lùi về đúng thứ giao diện quản lý trước đó.
    Fallback(Vec<String>),
}

impl Applied {
    pub fn summary(&self) -> String {
        match self {
            Applied::Unmanaged => "Duyệt đăng nhập đang tắt".to_string(),
            Applied::Closed => "Cổng RDP đang khoá với mọi địa chỉ".to_string(),
            Applied::Open(list) => format!("Đang mở cho {}: {}", list.len(), list.join(", ")),
            Applied::Fallback(list) if list.is_empty() => {
                "Mất đường duyệt Telegram — đã mở lại cho mọi IP vì không có danh sách tĩnh"
                    .to_string()
            }
            Applied::Fallback(list) => format!(
                "Mất đường duyệt Telegram — đã lùi về danh sách IP tĩnh: {}",
                list.join(", ")
            ),
        }
    }
}

/// Cấp một quyền truy cập mới.
///
/// Kiểm tra địa chỉ trước khi ghi: một chuỗi lạ lọt xuống `netsh` sẽ tạo ra
/// quy tắc vô nghĩa mà người dùng tưởng là đã mở.
pub fn grant(ip: &str, minutes: u32, by: &str) -> Result<Lease> {
    let ip = firewall::validate(ip)?;
    let now = LocalTime::now();

    let mut list: Vec<Lease> = prune(leases(), &now).0;
    // Cấp lại cho một IP đang có quyền truy cập là gia hạn, không phải thêm dòng.
    list.retain(|l| !l.ip.eq_ignore_ascii_case(&ip));

    if list.len() >= MAX_LEASES {
        return Err(crate::CoreError::other(format!(
            "đã có {MAX_LEASES} quyền truy cập cùng lúc, hãy đóng bớt trước"
        )));
    }

    let lease = Lease {
        ip: ip.clone(),
        since: now,
        until: now.plus_minutes(minutes.max(1) as i64),
        by: by.to_string(),
    };
    list.push(lease.clone());
    save_leases(&list)?;
    Ok(lease)
}

/// Đẩy hạn của những quyền đang có phiên làm việc sống.
///
/// Vì sao cần: viết lại quy tắc tường lửa khiến Windows **xét lại cả những
/// kết nối đang mở** — tài liệu WFP gọi là ALE reauthorization, gói tin kế
/// tiếp của luồng sẽ bị phân loại lại theo chính sách mới. Quyền hết hạn
/// giữa chừng vì thế không chỉ cấm kết nối mới, nó cắt luôn phiên RDP người
/// dùng đang làm việc.
///
/// Nên chừng nào còn phiên sống từ địa chỉ đó, hạn cứ được đẩy tới. Người
/// dùng ngắt kết nối thì lần đẩy cuối hết hiệu lực sau `minutes` phút nữa.
///
/// Trả về số quyền vừa gia hạn.
pub fn renew_active(active: &[String], minutes: u32, now: &LocalTime) -> Result<usize> {
    if active.is_empty() {
        return Ok(0);
    }
    let mut list = leases();
    let mut renewed = 0;
    for l in &mut list {
        if !active.iter().any(|ip| ip.eq_ignore_ascii_case(&l.ip)) {
            continue;
        }
        let until = now.plus_minutes(minutes.max(1) as i64);
        // Chỉ đẩy tới, không bao giờ kéo lùi: ai đó vừa cấp quyền dài hơn
        // thì đừng cắt ngắn lại.
        if until > l.until {
            l.until = until;
            renewed += 1;
        }
    }
    if renewed > 0 {
        save_leases(&list)?;
    }
    Ok(renewed)
}

/// Thu hồi quyền truy cập của một địa chỉ. Trả về `true` nếu có thứ để thu.
pub fn revoke(ip: &str) -> Result<bool> {
    let before = leases();
    let after: Vec<Lease> = before
        .iter()
        .filter(|l| !l.ip.eq_ignore_ascii_case(ip))
        .cloned()
        .collect();
    let changed = after.len() != before.len();
    if changed {
        save_leases(&after)?;
    }
    Ok(changed)
}

/// Thu hồi tất cả quyền truy cập. Dùng cho lệnh `/close`.
pub fn revoke_all() -> Result<usize> {
    let count = leases().len();
    save_leases(&[])?;
    Ok(count)
}

/// Áp trạng thái hiện tại lên tường lửa.
///
/// Gọi được nhiều lần mà không hại gì: người gọi tự so với lần trước để
/// khỏi chạy `netsh` mỗi hai giây.
pub fn apply(cfg: &MachineSettings, link_down_minutes: Option<u32>) -> Result<Applied> {
    let now = LocalTime::now();
    let (keep, expired) = prune(leases(), &now);
    if !expired.is_empty() {
        for l in &expired {
            log::info(&format!("Quyền truy cập hết hạn: {} (do {})", l.ip, l.by));
        }
        save_leases(&keep)?;
    }

    if !cfg.gate_enabled {
        return Ok(Applied::Unmanaged);
    }

    // Không còn ai duyệt được mà vẫn giữ cửa đóng thì duyệt đăng nhập thôi gác máy
    // chủ, nó khoá chính chủ ra ngoài. Quá hạn chờ thì trả tường lửa về đúng
    // thứ giao diện quản lý, và nói rõ trong nhật ký là đã lùi.
    if should_fall_back(cfg, link_down_minutes) {
        let statics = ipscope::current();
        let port = rdp::status().port;
        firewall::allow_rdp_port(port, &statics)?;
        if statics.is_empty() {
            firewall::restore_builtin_rdp()?;
        }
        return Ok(Applied::Fallback(statics));
    }

    let scope = effective_scope(&ipscope::current(), &keep);
    let port = rdp::status().port;

    if scope.is_empty() {
        firewall::close_rdp_port()?;
        firewall::disable_builtin_rdp()?;
        Ok(Applied::Closed)
    } else {
        firewall::allow_rdp_port(port, &scope)?;
        firewall::disable_builtin_rdp()?;
        Ok(Applied::Open(scope))
    }
}

/// Duyệt đăng nhập có phải lùi về danh sách IP tĩnh không.
///
/// Tách ra khỏi [`apply`] để kiểm thử được: `apply` còn gọi `netsh`, không
/// chạy được trong bài kiểm thử.
pub fn should_fall_back(cfg: &MachineSettings, link_down_minutes: Option<u32>) -> bool {
    link_down_minutes.is_some_and(|m| m >= cfg.offline_grace_minutes())
}

/// Trả tường lửa về cho giao diện quản lý: dùng khi tắt duyệt đăng nhập hoặc khi
/// dịch vụ dừng có kiểm soát.
///
/// **Không bao giờ để máy đứng lại với cổng đóng mà không còn ai mở được.**
/// Dịch vụ dừng là mất đường duyệt qua Telegram, nên phải trả về đúng thứ
/// mà giao diện hiểu: whitelist tĩnh, hoặc mở cho mọi IP nếu không có
/// whitelist.
pub fn release() -> Result<()> {
    let statics = ipscope::current();
    let port = rdp::status().port;
    firewall::allow_rdp_port(port, &statics)?;
    if statics.is_empty() {
        firewall::restore_builtin_rdp()?;
    }
    Ok(())
}

/// Những gì giao diện cần biết về duyệt đăng nhập, gom lại một chỗ.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Status {
    /// Lần cuối dịch vụ nền cập nhật tệp này.
    pub updated: Option<LocalTime>,
    /// Dịch vụ nền có gọi được máy chủ trung chuyển ở lượt gần nhất không.
    pub relay_ok: bool,
    /// Máy đã liên kết với một tài khoản Telegram chưa.
    pub linked: bool,
    /// Tên tài khoản đang liên kết, để hiện lại cho người dùng.
    pub linked_name: String,
    /// Tên bot chung, không có `@`. Máy chủ nói cho máy biết, để giao diện
    /// chỉ đúng chỗ cho người dùng tìm.
    pub bot_name: String,
    /// Kết quả lần gõ mã gần nhất, hiện ngay dưới ô nhập. Rỗng nghĩa là
    /// chưa gõ lần nào.
    pub claim_note: String,
    /// Lỗi gần nhất, rỗng nghĩa là không có.
    pub last_error: String,
    /// Tường lửa đang ở trạng thái nào.
    pub applied: String,
    /// Số quyền truy cập đang hiệu lực.
    pub lease_count: usize,
}

impl Status {
    pub fn load() -> Self {
        let Ok(raw) = std::fs::read_to_string(paths::gate_status_file()) else {
            return Self::default();
        };
        serde_json::from_str(&raw).unwrap_or_default()
    }

    pub fn save(&self) {
        let path = paths::gate_status_file();
        let result = paths::ensure_dirs()
            .and_then(|_| serde_json::to_string_pretty(self).map_err(Into::into))
            .and_then(|json| fsx::write_atomic(&path, &json));
        if let Err(e) = result {
            log::error(&format!("Không ghi được trạng thái duyệt đăng nhập: {e}"));
        }
    }

    /// Dịch vụ nền có còn sống không.
    ///
    /// Nó ghi lại tệp này mỗi vài giây; quá hai phút không thấy động tĩnh
    /// thì hoặc nó chết, hoặc nó chưa từng chạy.
    pub fn alive(&self, now: &LocalTime) -> bool {
        self.updated
            .as_ref()
            .is_some_and(|u| now.minutes_since(u) <= 2)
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

    fn lease(ip: &str, until: LocalTime) -> Lease {
        Lease {
            ip: ip.to_string(),
            since: at(10, 0),
            until,
            by: "telegram:1".to_string(),
        }
    }

    #[test]
    fn loai_giay_phep_het_han() {
        let now = at(12, 0);
        let list = vec![
            lease("1.1.1.1", at(12, 15)),
            lease("2.2.2.2", at(11, 59)),
            lease("3.3.3.3", at(12, 0)),
        ];
        let (keep, gone) = prune(list, &now);
        assert_eq!(keep.len(), 1);
        assert_eq!(keep[0].ip, "1.1.1.1");
        assert_eq!(gone.len(), 2, "đúng hạn cũng là hết hạn");
    }

    #[test]
    fn pham_vi_la_whitelist_cong_giay_phep() {
        let statics = vec!["10.0.0.1".to_string()];
        let list = vec![lease("1.1.1.1", at(12, 15))];
        assert_eq!(
            effective_scope(&statics, &list),
            vec!["10.0.0.1".to_string(), "1.1.1.1".to_string()]
        );
    }

    #[test]
    fn khong_lap_dia_chi_da_co_trong_whitelist() {
        let statics = vec!["1.1.1.1".to_string()];
        let list = vec![lease("1.1.1.1", at(12, 15))];
        assert_eq!(effective_scope(&statics, &list).len(), 1);
    }

    #[test]
    fn pham_vi_rong_la_dong_han_khong_phai_mo_het() {
        // Ghi chú này tồn tại vì `firewall::allow_rdp_port` hiểu danh sách
        // rỗng là "mọi IP". Duyệt đăng nhập phải xoá quy tắc, không gọi hàm đó.
        assert!(effective_scope(&[], &[]).is_empty());
    }

    #[test]
    fn nhan_giay_phep_noi_ro_con_bao_lau() {
        let now = at(12, 0);
        assert_eq!(
            lease("1.1.1.1", at(12, 15)).label(&now),
            "1.1.1.1 — còn 15 phút"
        );
        assert_eq!(
            lease("1.1.1.1", at(11, 0)).label(&now),
            "1.1.1.1 — đã hết hạn"
        );
    }

    #[test]
    fn trang_thai_cu_coi_nhu_dich_vu_da_chet() {
        let now = at(12, 0);
        let mut s = Status {
            updated: Some(at(11, 55)),
            ..Status::default()
        };
        assert!(!s.alive(&now), "5 phút không cập nhật là đã chết");
        s.updated = Some(at(11, 59));
        assert!(s.alive(&now));
        s.updated = None;
        assert!(!s.alive(&now), "chưa từng chạy cũng là không sống");
    }

    #[test]
    fn chi_day_han_cho_dia_chi_con_phien_lam_viec() {
        let now = LocalTime::now();
        let mut list = vec![
            Lease {
                ip: "1.1.1.1".into(),
                since: now,
                until: now.plus_minutes(2),
                by: "telegram".into(),
            },
            Lease {
                ip: "2.2.2.2".into(),
                since: now,
                until: now.plus_minutes(2),
                by: "telegram".into(),
            },
            Lease {
                ip: "3.3.3.3".into(),
                since: now,
                until: now.plus_minutes(600),
                by: "giao diện".into(),
            },
        ];

        // Bắt chước phần việc của `renew_active` mà không đụng tới đĩa.
        let active = ["1.1.1.1".to_string(), "3.3.3.3".to_string()];
        let mut renewed = 0;
        for l in &mut list {
            if !active.iter().any(|ip| ip.eq_ignore_ascii_case(&l.ip)) {
                continue;
            }
            let until = now.plus_minutes(15);
            if until > l.until {
                l.until = until;
                renewed += 1;
            }
        }

        assert_eq!(renewed, 1, "chỉ 1.1.1.1 được đẩy hạn");
        assert_eq!(list[0].until, now.plus_minutes(15), "đang có phiên thì đẩy tới");
        assert_eq!(list[1].until, now.plus_minutes(2), "không có phiên thì để yên");
        assert_eq!(
            list[2].until,
            now.plus_minutes(600),
            "hạn dài hơn thì không bị kéo ngắn lại"
        );
    }

    #[test]
    fn mat_duong_duyet_qua_han_thi_lui_ve_danh_sach_tinh() {
        let mut cfg = MachineSettings {
            gate_enabled: true,
            offline_grace_minutes: 10,
            ..Default::default()
        };

        assert!(!should_fall_back(&cfg, None), "đang lành thì cứ gác");
        assert!(!should_fall_back(&cfg, Some(9)), "chưa hết hạn chờ");
        assert!(should_fall_back(&cfg, Some(10)), "đúng hạn là lùi");
        assert!(should_fall_back(&cfg, Some(600)));

        // Giá trị vô nghĩa bị kẹp lại, không biến thành "không bao giờ lùi".
        cfg.offline_grace_minutes = 0;
        assert!(
            should_fall_back(&cfg, Some(1)),
            "0 phút bị kẹp lên 1, chứ không thành vô hạn"
        );
    }
}
