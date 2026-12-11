//! Luồng nói chuyện với máy chủ trung chuyển.
//!
//! Tách khỏi [`crate::worker`] vì hai việc khác nhịp hẳn nhau: vòng chính
//! canh tường lửa mỗi hai giây, còn vòng này chờ mạng và có thể treo hàng
//! chục giây ở một lượt gọi.
//!
//! Ranh giới trách nhiệm: luồng này KHÔNG tự sửa tường lửa hay quyền truy cập.
//! Nó chỉ đẩy lệnh đã duyệt sang vòng chính qua kênh, vì chỉ nên có đúng một
//! luồng đọc-sửa-ghi tệp quyền truy cập.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use vpsm_core::relay::{self, Client, Identity, SyncReq};
use vpsm_core::settings::MachineSettings;
use vpsm_core::time::LocalTime;
use vpsm_core::{dpapi, log, server};

/// Chờ bấy nhiêu rồi thử lại khi gọi máy chủ lỗi.
const RETRY: Duration = Duration::from_secs(5);

/// Số sự kiện chờ gửi tối đa. Mất mạng cả ngày thì tin của hôm qua cũng
/// không còn ai cần đọc.
const MAX_PENDING: usize = 32;

/// Sau khi bị từ chối vì danh tính cũ, chờ bấy nhiêu rồi mới đăng ký lại.
///
/// Không có mức chờ này thì một máy chủ hỏng sẽ khiến agent đăng ký lại
/// liên tục, đẻ ra hàng nghìn máy ma.
const REREGISTER_EVERY: Duration = Duration::from_secs(300);

/// Những gì giao diện cần biết về đường liên kết.
#[derive(Debug, Clone, Default)]
pub struct LinkState {
    /// Lượt gọi máy chủ gần nhất có thành công không.
    pub ok: bool,
    pub linked: bool,
    pub name: String,
    /// Tên bot chung, máy chủ nói cho.
    pub bot: String,
    /// Kết quả lần gõ mã gần nhất, để giao diện hiện ngay dưới ô nhập.
    pub note: String,
    pub error: String,
}

/// Chỗ hai luồng gặp nhau.
#[derive(Default)]
pub struct Shared {
    events: Mutex<Vec<relay::Event>>,
    acks: Mutex<Vec<String>>,
    link: Mutex<LinkState>,
    status: Mutex<String>,
    /// Giây (đồng hồ hệ thống) của lần cuối đường duyệt còn lành lặn:
    /// gọi được máy chủ **và** máy đang liên kết với một người.
    healthy_at: AtomicU64,
}

impl Shared {
    pub fn new(now: u64) -> Self {
        Self {
            healthy_at: AtomicU64::new(now),
            ..Default::default()
        }
    }

    /// Xếp một sự kiện chờ gửi. Đầy thì bỏ cái cũ nhất.
    pub fn push_event(&self, e: relay::Event) {
        let mut v = self.events.lock().expect("hàng sự kiện bị nhiễm độc");
        if v.len() >= MAX_PENDING {
            v.remove(0);
        }
        v.push(e);
    }

    /// Báo đã làm xong một lệnh, để máy chủ bỏ nó khỏi hàng chờ.
    pub fn push_ack(&self, id: &str) {
        if id.is_empty() {
            return;
        }
        let mut v = self.acks.lock().expect("hàng xác nhận bị nhiễm độc");
        if !v.iter().any(|x| x == id) {
            v.push(id.to_string());
        }
    }

    pub fn set_status(&self, s: String) {
        *self.status.lock().expect("dòng trạng thái bị nhiễm độc") = s;
    }

    pub fn link(&self) -> LinkState {
        self.link.lock().expect("trạng thái liên kết bị nhiễm độc").clone()
    }

    fn set_link(&self, f: impl FnOnce(&mut LinkState)) {
        f(&mut self.link.lock().expect("trạng thái liên kết bị nhiễm độc"));
    }

    /// Đường duyệt đã hỏng bao nhiêu phút. `None` nghĩa là đang lành.
    pub fn down_minutes(&self, now: u64) -> Option<u32> {
        let at = self.healthy_at.load(Ordering::Relaxed);
        let secs = now.saturating_sub(at);
        if secs < 60 {
            None
        } else {
            Some((secs / 60) as u32)
        }
    }

    /// Đánh dấu đường duyệt còn lành: gọi được, và có người nhận tin.
    pub fn mark_healthy(&self, now: u64) {
        self.healthy_at.store(now, Ordering::Relaxed);
    }

}

/// Vòng lặp chính của luồng, chạy tới khi `stop` bật.
pub fn run(stop: Arc<AtomicBool>, shared: Arc<Shared>, tx: Sender<relay::Cmd>) {
    let mut last_reregister = std::time::Instant::now() - REREGISTER_EVERY;

    while !stop.load(Ordering::Relaxed) {
        let cfg = MachineSettings::load();
        let base = cfg.relay_url();
        let mut ident = Identity::load();

        if !ident.registered_with(&base) {
            if last_reregister.elapsed() < REREGISTER_EVERY && !ident.machine_id.is_empty() {
                sleep_until(&stop, RETRY);
                continue;
            }
            last_reregister = std::time::Instant::now();
            match register(&base) {
                Ok(fresh) => {
                    log::info(&format!("Đã đăng ký máy với {base}"));
                    ident = fresh;
                }
                Err(e) => {
                    fail(&shared, &format!("Không đăng ký được với {base}: {e}"));
                    sleep_until(&stop, RETRY);
                    continue;
                }
            }
        }

        let Ok(secret) = dpapi::unprotect(&ident.secret) else {
            fail(&shared, "Bí mật của máy không giải mã được — sẽ đăng ký lại");
            ident.secret.clear();
            ident.save_reporting();
            sleep_until(&stop, RETRY);
            continue;
        };

        let client = match Client::new(&base, &ident.machine_id, &secret) {
            Ok(c) => c,
            Err(e) => {
                fail(&shared, &format!("Địa chỉ máy chủ không dùng được: {e}"));
                sleep_until(&stop, Duration::from_secs(30));
                continue;
            }
        };

        handle_requests(&client, &cfg, &mut ident, &shared);

        let wait = sync_once(&client, &shared, &tx, &mut ident, cfg.lease_minutes());
        sleep_until(&stop, wait);
    }
}

/// Đăng ký máy và cất danh tính xuống đĩa.
fn register(base: &str) -> vpsm_core::error::Result<Identity> {
    let (id, secret) = Client::register(base, &server::hostname(), &server::os_name())?;
    let ident = Identity {
        machine_id: id,
        secret: dpapi::protect(&secret)?,
        base_url: base.to_string(),
        last_claim_request: None,
        last_unlink_request: None,
    };
    ident.save()?;
    Ok(ident)
}

/// Xử lý hai nút giao diện có thể vừa bấm: gõ mã nhận máy, và huỷ liên kết.
///
/// Giao diện chỉ ghi mốc thời gian vào `agent.json`; dịch vụ nền nhớ mốc nó
/// đã làm trong tệp danh tính của riêng mình. Nhờ vậy hai tiến trình không
/// bao giờ ghi đè tệp của nhau.
fn handle_requests(
    client: &Client,
    cfg: &MachineSettings,
    ident: &mut Identity,
    shared: &Shared,
) {
    if newer(&cfg.claim_request, &ident.last_claim_request) {
        // Đánh dấu đã xử lý TRƯỚC khi gọi: mã sai thì gọi lại bao nhiêu lần
        // cũng sai, mà mỗi lượt vòng lặp lại gọi một lần thì thành đánh máy
        // chủ. Người dùng muốn thử lại thì bấm lại, và mốc sẽ mới hơn.
        ident.last_claim_request = cfg.claim_request;
        ident.save_reporting();

        match client.claim(&cfg.claim_code) {
            Ok(r) => {
                log::info(&format!("Đã liên kết máy với {}", r.chat_name));
                shared.set_link(|l| {
                    l.linked = true;
                    l.name = r.chat_name.clone();
                    l.note = format!("Đã liên kết với {}", r.chat_name);
                    l.error.clear();
                });
            }
            Err(e) => {
                let why = e.to_string();
                log::warn(&format!("Gõ mã nhận máy không thành: {why}"));
                shared.set_link(|l| l.note = why);
            }
        }
    }

    if newer(&cfg.unlink_request, &ident.last_unlink_request) {
        ident.last_unlink_request = cfg.unlink_request;
        ident.save_reporting();

        match client.unlink() {
            Ok(()) => {
                log::info("Đã huỷ liên kết Telegram theo yêu cầu từ giao diện");
                shared.set_link(|l| {
                    l.linked = false;
                    l.name.clear();
                    l.note.clear();
                    l.error.clear();
                });
            }
            Err(e) => fail(shared, &format!("Không huỷ được liên kết: {e}")),
        }
    }
}

/// Một lượt đồng bộ. Trả về khoảng chờ trước lượt sau.
fn sync_once(
    client: &Client,
    shared: &Shared,
    tx: &Sender<relay::Cmd>,
    ident: &mut Identity,
    lease_minutes: u32,
) -> Duration {
    // Chỉ xoá khỏi hàng SAU khi máy chủ nhận được: lượt gọi hỏng thì tin
    // nhắn "có người xin đăng nhập" phải còn đó để gửi lại.
    let events = shared.events.lock().expect("hàng sự kiện bị nhiễm độc").clone();
    let acks = shared.acks.lock().expect("hàng xác nhận bị nhiễm độc").clone();
    let status = shared.status.lock().expect("dòng trạng thái bị nhiễm độc").clone();

    let req = SyncReq {
        ack: acks.clone(),
        status,
        lease_minutes,
        events: events.clone(),
    };

    match client.sync(&req) {
        Ok(res) => {
            drop_front(&shared.events, events.len());
            drop_front(&shared.acks, acks.len());

            let now = unix_now();
            shared.set_link(|l| {
                l.ok = true;
                l.linked = res.linked;
                l.name = res.chat_name.clone();
                l.bot = res.bot.clone();
                l.error.clear();
                // KHÔNG đụng vào `note` ở đây. Lượt đồng bộ chạy ngay sau
                // một lần gõ mã hỏng; xoá ở đây thì câu "mã đã quá hạn" biến
                // mất trước khi người dùng kịp đọc. Lời nhắn chỉ bị thay khi
                // họ gõ mã lần nữa, hoặc khi huỷ liên kết.
            });
            // Gọi được máy chủ mà chưa ai nhận máy thì vẫn là không có ai
            // duyệt được — với duyệt đăng nhập, hai chuyện đó hỏng như nhau.
            if res.linked {
                shared.mark_healthy(now);
            }

            for c in res.commands {
                if tx.send(c).is_err() {
                    return RETRY;
                }
            }
            Duration::from_secs(res.next_poll.clamp(1, 60) as u64)
        }
        Err(e) => {
            let text = e.to_string();
            if relay::is_unauthorized(&e) {
                log::warn("Máy chủ không nhận danh tính này nữa — sẽ đăng ký lại");
                ident.machine_id.clear();
                ident.secret.clear();
                ident.save_reporting();
            }
            fail(shared, &format!("Không gọi được máy chủ: {text}"));
            RETRY
        }
    }
}

fn drop_front<T>(q: &Mutex<Vec<T>>, n: usize) {
    let mut v = q.lock().expect("hàng chờ bị nhiễm độc");
    let n = n.min(v.len());
    v.drain(..n);
}

/// Ghi nhận một lượt hỏng: nhớ lý do cho giao diện, và chỉ ghi nhật ký khi
/// lý do đổi, để mất mạng một tiếng không đẻ ra bảy trăm dòng giống nhau.
fn fail(shared: &Shared, why: &str) {
    let mut first = false;
    shared.set_link(|l| {
        l.ok = false;
        if l.error != why {
            l.error = why.to_string();
            first = true;
        }
    });
    if first {
        log::warn(why);
    }
}

/// Giao diện có yêu cầu mới hơn mốc dịch vụ đã xử lý không.
fn newer(request: &Option<LocalTime>, done: &Option<LocalTime>) -> bool {
    match (request, done) {
        (None, _) => false,
        (Some(_), None) => true,
        (Some(r), Some(d)) => r != d,
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Ngủ nhưng vẫn tỉnh dậy nhanh khi được yêu cầu dừng.
fn sleep_until(stop: &AtomicBool, total: Duration) {
    let step = Duration::from_millis(250);
    let mut slept = Duration::ZERO;
    while slept < total && !stop.load(Ordering::Relaxed) {
        std::thread::sleep(step);
        slept += step;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chi_coi_la_yeu_cau_moi_khi_moc_doi() {
        let a = LocalTime::now();
        let b = a.plus_minutes(1);
        assert!(!newer(&None, &None));
        assert!(!newer(&None, &Some(a)));
        assert!(newer(&Some(a), &None), "lần đầu thì phải làm");
        assert!(!newer(&Some(a), &Some(a)), "đã làm rồi thì thôi");
        assert!(newer(&Some(b), &Some(a)), "bấm lần nữa thì làm lại");
    }

    #[test]
    fn hang_su_kien_khong_phinh_vo_han() {
        let s = Shared::new(0);
        for i in 0..100 {
            s.push_event(relay::Event::knock(&format!("10.0.0.{i}")));
        }
        let v = s.events.lock().expect("đọc được");
        assert_eq!(v.len(), MAX_PENDING);
        assert_eq!(v[0].ip, "10.0.0.68", "sự kiện cũ nhất bị đẩy ra trước");
    }

    #[test]
    fn khong_xac_nhan_trung_mot_lenh() {
        let s = Shared::new(0);
        s.push_ack("abc");
        s.push_ack("abc");
        s.push_ack("");
        assert_eq!(s.acks.lock().expect("đọc được").len(), 1);
    }

    #[test]
    fn chi_xoa_dung_phan_may_chu_da_nhan() {
        let s = Shared::new(0);
        s.push_event(relay::Event::knock("1.1.1.1"));
        s.push_event(relay::Event::knock("2.2.2.2"));
        // Lượt gửi lấy hai sự kiện; trong lúc chờ mạng có thêm cái thứ ba.
        s.push_event(relay::Event::knock("3.3.3.3"));
        drop_front(&s.events, 2);
        let v = s.events.lock().expect("đọc được");
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].ip, "3.3.3.3", "sự kiện đến sau không được mất");
    }

    #[test]
    fn dem_thoi_gian_duong_duyet_hong() {
        let s = Shared::new(1_000);
        assert_eq!(s.down_minutes(1_000), None);
        assert_eq!(s.down_minutes(1_059), None, "dưới một phút chưa tính");
        assert_eq!(s.down_minutes(1_060), Some(1));
        assert_eq!(s.down_minutes(1_600), Some(10));
        s.mark_healthy(1_600);
        assert_eq!(s.down_minutes(1_600), None, "liên lạc lại thì đồng hồ về 0");
    }
}
