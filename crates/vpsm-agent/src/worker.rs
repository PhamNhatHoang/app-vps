//! Thân của dịch vụ nền: canh tường lửa, báo tin và nhận lệnh đã duyệt.
//!
//! Chạy dưới SYSTEM, độc lập với mọi phiên đăng nhập — đó là lý do tồn tại
//! của cả tiến trình này. Giao diện chỉ ghi ý muốn ra tệp trong
//! `%ProgramData%`; ai ghi tường lửa thì chỉ có một mình chỗ này.
//!
//! Không nói chuyện thẳng với Telegram: mọi thứ đi qua máy chủ trung chuyển
//! ở [`crate::link`]. Lý do nằm ở đầu `vpsm_core::relay`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use vpsm_core::blocklist::BlockList;
use vpsm_core::gate::{self, Applied};
use vpsm_core::log;
use vpsm_core::ops::{eventlog, knock, rdp, security};
use vpsm_core::relay;
use vpsm_core::session;
use vpsm_core::settings::MachineSettings;
use vpsm_core::time::LocalTime;

use crate::link::{self, Shared};

/// Nhịp của vòng lặp chính.
const TICK: Duration = Duration::from_secs(2);

/// Khoảng giữa hai lượt quét nhật ký tìm IP dò mật khẩu.
const SCAN_EVERY: Duration = Duration::from_secs(60);

/// Bao lâu thì viết lại tệp trạng thái cho giao diện đọc.
const STATUS_EVERY: Duration = Duration::from_secs(5);

/// Đổi cài đặt ghi nhật ký tường lửa trượt thì chờ bấy nhiêu mới thử lại.
const LOGGING_RETRY: Duration = Duration::from_secs(60);

/// Khoảng giữa hai lượt đọc nhật ký tường lửa tìm người xin đăng nhập.
///
/// Mỗi lượt đọc 256 KiB cuối của tệp, nên không nên dày hơn mức này.
const KNOCK_EVERY: Duration = Duration::from_secs(10);

/// Khoảng giữa hai lượt soi nhật ký phiên RDP tìm người vừa đăng nhập.
const LOGIN_EVERY: Duration = Duration::from_secs(30);

/// Cùng một IP xin đăng nhập lại trong khoảng này thì không báo nữa. Máy chủ còn
/// lọc thêm một lần nữa, đây chỉ để đỡ tốn lượt gọi.
const KNOCK_QUIET: Duration = Duration::from_secs(60);

/// Cùng một tài khoản vào lại từ cùng một địa chỉ trong khoảng này thì không
/// báo nữa. Đủ dài để gộp hai bản ghi của một lần đăng nhập.
const LOGIN_QUIET: Duration = Duration::from_secs(300);

/// Chạy cho tới khi `stop` được bật.
pub fn run(stop: Arc<AtomicBool>) {
    log::info("Dịch vụ nền bắt đầu chạy");

    let shared = Arc::new(Shared::new(unix_now()));

    let (tx_cmd, rx_cmd) = mpsc::channel::<relay::Cmd>();
    let linker = {
        let stop = stop.clone();
        let shared = shared.clone();
        std::thread::spawn(move || link::run(stop, shared, tx_cmd))
    };

    let mut last_scan = Instant::now() - SCAN_EVERY;
    let mut last_status = Instant::now() - STATUS_EVERY;
    let mut last_knock = Instant::now() - KNOCK_EVERY;
    let mut last_login_check = Instant::now();
    let mut last_applied: Option<Applied> = None;
    let mut last_logging: Option<bool> = None;
    let mut last_logging_try = Instant::now() - LOGGING_RETRY;
    let mut last_logging_err = String::new();
    let mut last_error = String::new();
    let mut told: HashMap<String, Instant> = HashMap::new();
    let mut logins = LoginWatch::default();

    while !stop.load(Ordering::Relaxed) {
        let cfg = MachineSettings::load();
        let link_state = shared.link();

        // --- Giữ quyền cho ai đang làm việc ---
        //
        // Trước khi áp tường lửa: hạn hết giữa chừng là Windows xét lại
        // luồng đang mở rồi cắt phiên RDP của người dùng. Đẩy hạn trước,
        // rồi mới áp.
        if cfg.gate_enabled {
            let active = session::active_client_ips();
            match gate::renew_active(&active, cfg.lease_minutes(), &LocalTime::now()) {
                Ok(n) if n > 0 => log::info(&format!("Gia hạn {n} quyền còn phiên làm việc")),
                Ok(_) => {}
                Err(e) => log::warn(&format!("Không gia hạn được quyền truy cập: {e}")),
            }
        }

        // --- Tường lửa ---
        //
        // Không còn ai duyệt được thì duyệt đăng nhập phải tự lùi, nếu không nó
        // khoá chính chủ ra ngoài.
        let down = shared.down_minutes(unix_now());
        match gate::apply(&cfg, down) {
            Ok(applied) => {
                if last_applied.as_ref() != Some(&applied) {
                    log::info(&applied.summary());
                    last_applied = Some(applied);
                }
                last_error.clear();
            }
            Err(e) => {
                let text = format!("Không áp được trạng thái duyệt đăng nhập: {e}");
                if last_error != text {
                    log::error(&text);
                    last_error = text.clone();
                }
            }
        }

        // --- Nhật ký gói bị chặn, để biết ai vừa xin đăng nhập ---
        //
        // Đổi không được thì KHÔNG thử lại ngay ở vòng sau. Chạy không đủ
        // quyền là lần nào cũng trượt, mà vòng lặp hai giây một nhịp thì chỉ
        // trong một giờ đã đẻ ra một nghìn tám trăm dòng nhật ký giống hệt
        // nhau, lấp hết những dòng đáng đọc.
        let want_logging = cfg.gate_enabled && cfg.knock_log_enabled;
        if last_logging != Some(want_logging) && last_logging_try.elapsed() >= LOGGING_RETRY {
            last_logging_try = Instant::now();
            match knock::set_logging(want_logging) {
                Ok(()) => {
                    last_logging = Some(want_logging);
                    last_logging_err.clear();
                }
                Err(e) => {
                    let text = format!("Không đổi được ghi nhật ký tường lửa: {e}");
                    if last_logging_err != text {
                        log::warn(&text);
                        last_logging_err = text;
                    }
                }
            }
        }

        // --- Quét IP dò mật khẩu ---
        if cfg.auto_block_enabled && last_scan.elapsed() >= SCAN_EVERY {
            last_scan = Instant::now();
            scan_once(&cfg, &shared);
        }

        // --- Ai đang xin đăng nhập, ai vừa đăng nhập ---
        //
        // Chưa liên kết thì không soi làm gì: không có ai để nhắn, mà mỗi
        // lượt soi là một lần đọc 256 KiB nhật ký tường lửa.
        if link_state.linked {
            if want_logging && last_knock.elapsed() >= KNOCK_EVERY {
                last_knock = Instant::now();
                report_knocks(&shared, &mut told);
            }
            if last_login_check.elapsed() >= LOGIN_EVERY {
                last_login_check = Instant::now();
                report_logins(&shared, &mut logins);
            }
        }

        // --- Lệnh đã duyệt, từ máy chủ trung chuyển ---
        while let Ok(cmd) = rx_cmd.try_recv() {
            run_command(&cfg, &cmd);
            shared.push_ack(&cmd.id);
        }

        // --- Trạng thái cho giao diện và cho máy chủ ---
        if last_status.elapsed() >= STATUS_EVERY {
            last_status = Instant::now();
            let applied = last_applied.as_ref().map(Applied::summary).unwrap_or_default();
            shared.set_status(applied.clone());
            gate::Status {
                updated: Some(LocalTime::now()),
                relay_ok: link_state.ok,
                linked: link_state.linked,
                linked_name: link_state.name.clone(),
                bot_name: link_state.bot.clone(),
                claim_note: link_state.note.clone(),
                last_error: first_error(&last_error, &link_state.error),
                applied,
                lease_count: gate::leases().len(),
            }
            .save();
        }

        std::thread::sleep(TICK);
    }

    // Dừng có kiểm soát: trả tường lửa về cho giao diện quản lý. Để máy
    // đứng lại với cổng đóng mà dịch vụ đã chết là tự khoá mình ra ngoài.
    //
    // Chỉ trả lại thứ chính mình đã đổi: dịch vụ chạy suốt một vòng đời mà
    // duyệt đăng nhập không bật thì nó chưa từng chạm vào tường lửa, và viết lại quy
    // tắc lúc này là đạp lên cấu hình của người khác.
    let managed = matches!(
        last_applied,
        Some(Applied::Closed) | Some(Applied::Open(_)) | Some(Applied::Fallback(_))
    );
    if managed {
        if let Err(e) = gate::release() {
            log::error(&format!("Không trả lại được tường lửa khi dừng: {e}"));
        }
    }
    if last_logging == Some(true) {
        let _ = knock::set_logging(false);
    }
    let _ = linker.join();
    log::info("Dịch vụ nền đã dừng");
}

/// Lỗi nào nên hiện cho người dùng: lỗi tường lửa trước, vì nó nặng hơn.
fn first_error(firewall: &str, link: &str) -> String {
    if firewall.is_empty() {
        link.to_string()
    } else {
        firewall.to_string()
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Quét một lượt nhật ký và chặn IP vượt ngưỡng.
fn scan_once(cfg: &MachineSettings, shared: &Shared) {
    let mut list = BlockList::load();
    match security::auto_block(&mut list, cfg.block_threshold()) {
        Ok(report) if !report.is_empty() => {
            log::info(&format!(
                "Tự chặn IP: {}",
                report.summary(cfg.block_threshold())
            ));
            for ip in &report.blocked {
                shared.push_event(relay::Event::blocked(ip, cfg.block_threshold()));
            }
        }
        Ok(_) => {}
        Err(e) => log::warn(&format!("Lượt quét chặn IP thất bại: {e}")),
    }
}

/// Báo những địa chỉ vừa xin đăng nhập vào cổng RDP đang khoá.
fn report_knocks(shared: &Shared, told: &mut HashMap<String, Instant>) {
    let port = rdp::status().port;
    let now = LocalTime::now();
    // Cửa sổ 2 phút, rộng hơn nhịp đọc 10 giây, nên không bỏ sót ai; phần
    // lặp lại do `told` lọc.
    for k in knock::recent(port, 2, &now) {
        let fresh = told
            .get(&k.ip)
            .is_none_or(|at| at.elapsed() >= KNOCK_QUIET);
        if fresh {
            told.insert(k.ip.clone(), Instant::now());
            shared.push_event(relay::Event::knock(&k.ip));
        }
    }
    // Quên những địa chỉ đã im lâu, để bảng không phình theo một đợt quét.
    told.retain(|_, at| at.elapsed() < Duration::from_secs(3600));
}

/// Báo những lần vừa có người vào được máy.
///
/// Một lần đăng nhập RDP sinh ra HAI bản ghi (sự kiện 21 rồi 25), cách nhau
/// vài giây. Báo thẳng từng bản ghi là người dùng nhận hai tin giống hệt cho
/// cùng một việc, nên phải gộp theo (tài khoản, địa chỉ) trong một khoảng
/// lặng.
fn report_logins(shared: &Shared, state: &mut LoginWatch) {
    let logins = match eventlog::successful_logins(5) {
        Ok(v) => v,
        Err(e) => {
            log::warn(&format!("Không đọc được nhật ký phiên RDP: {e}"));
            return;
        }
    };

    // Mốc là bản ghi MỚI NHẤT đọc được, lấy bằng max chứ không dựa vào thứ
    // tự Windows trả về: dựa vào thứ tự là một giả định không ai kiểm, mà sai
    // thì mốc tụt về quá khứ và cả danh sách được báo lại sau mỗi lượt quét.
    let Some(top) = logins.iter().map(|l| l.at).max() else {
        return;
    };

    // Lượt đầu chỉ ghi nhớ mốc, không báo: nếu không, cứ khởi động lại dịch
    // vụ là người dùng nhận lại năm tin nhắn của tuần trước.
    let Some(mark) = state.newest else {
        state.newest = Some(top);
        return;
    };

    let mut fresh: Vec<&eventlog::LoginEvent> = logins.iter().filter(|l| l.at > mark).collect();
    fresh.sort_by_key(|l| l.at);

    for l in fresh {
        let key = format!("{}@{}", l.username, l.ip_label());
        let quiet = state
            .told
            .get(&key)
            .is_some_and(|at| at.elapsed() < LOGIN_QUIET);
        if !quiet {
            state.told.insert(key, Instant::now());
            shared.push_event(relay::Event::login(&l.username, l.ip_label()));
        }
    }

    state.newest = Some(top);
    state.told.retain(|_, at| at.elapsed() < Duration::from_secs(3600));
}

/// Những gì cần nhớ giữa hai lượt soi nhật ký đăng nhập.
#[derive(Default)]
struct LoginWatch {
    /// Bản ghi mới nhất đã thấy. `None` nghĩa là chưa soi lần nào.
    newest: Option<LocalTime>,
    /// Lần cuối đã báo cho mỗi cặp (tài khoản, địa chỉ).
    told: HashMap<String, Instant>,
}

/// Thi hành một lệnh người dùng đã duyệt trên Telegram.
fn run_command(cfg: &MachineSettings, cmd: &relay::Cmd) {
    match cmd.kind.as_str() {
        "open" => {
            let minutes = if cmd.minutes == 0 {
                cfg.lease_minutes()
            } else {
                cmd.minutes
            };
            match gate::grant(&cmd.ip, minutes, &cmd.by) {
                Ok(l) => log::info(&format!(
                    "Duyệt từ Telegram: mở {} tới {} (do {})",
                    l.ip,
                    l.until.hm(),
                    cmd.by
                )),
                Err(e) => log::warn(&format!("Không mở được cho {}: {e}", cmd.ip)),
            }
        }
        // Chặn hẳn một địa chỉ: người dùng vừa nhìn tin báo và nói "không
        // phải tôi". Thu luôn quyền truy cập của chính địa chỉ đó nếu có — quy
        // tắc chặn vốn thắng quy tắc cho phép, nhưng để lại một quyền truy cập
        // chết trong danh sách thì giao diện vẫn khoe là đang mở.
        "block" => {
            let mut list = BlockList::load();
            match security::block(&mut list, &cmd.ip, "Chặn từ Telegram") {
                Ok(msg) => {
                    let _ = gate::revoke(&cmd.ip);
                    log::info(&format!("Chặn từ Telegram: {msg} (do {})", cmd.by));
                }
                Err(e) => log::warn(&format!("Không chặn được {}: {e}", cmd.ip)),
            }
        }
        // Gỡ chặn: lối thoát khi bấm nhầm. Phải làm được từ Telegram, vì
        // chặn nhầm chính địa chỉ của mình là mất luôn đường vào máy để mở
        // giao diện ra mà gỡ.
        "unblock" => {
            let mut list = BlockList::load();
            match security::unblock(&mut list, &cmd.ip) {
                Ok(msg) => log::info(&format!("Telegram {msg} (do {})", cmd.by)),
                Err(e) => log::warn(&format!("Không bỏ chặn được {}: {e}", cmd.ip)),
            }
        }
        "close" => match gate::revoke_all() {
            Ok(n) => log::info(&format!("Duyệt từ Telegram: thu {n} quyền truy cập (do {})", cmd.by)),
            Err(e) => log::warn(&format!("Không thu được quyền truy cập: {e}")),
        },
        // Huỷ liên kết từ phía Telegram: không còn ai duyệt được nữa, nên
        // phải tắt duyệt đăng nhập ngay chứ không đợi hết hạn chờ — người dùng vừa
        // tự tay bỏ đường duyệt, họ cần cửa mở lại theo danh sách tĩnh.
        "unlink" => {
            let mut fresh = MachineSettings::load();
            if fresh.gate_enabled {
                fresh.gate_enabled = false;
                fresh.save_reporting();
            }
            if let Err(e) = gate::release() {
                log::error(&format!("Không trả lại được tường lửa sau khi huỷ liên kết: {e}"));
            }
            log::info("Đã huỷ liên kết Telegram — duyệt đăng nhập tắt, tường lửa về danh sách tĩnh");
        }
        other => log::warn(&format!("Lệnh lạ từ máy chủ: {other}")),
    }
}
