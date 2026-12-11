//! Thân của dịch vụ nền: canh tường lửa và trả lời Telegram.
//!
//! Chạy dưới SYSTEM, độc lập với mọi phiên đăng nhập — đó là lý do tồn tại
//! của cả tiến trình này. Giao diện chỉ ghi ý muốn ra tệp trong
//! `%ProgramData%`; ai ghi tường lửa thì chỉ có một mình chỗ này.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};

use vpsm_core::blocklist::BlockList;
use vpsm_core::gate::{self, Applied};
use vpsm_core::ops::{knock, rdp, security};
use vpsm_core::settings::MachineSettings;
use vpsm_core::telegram::{Bot, Button, Event, Update};
use vpsm_core::time::LocalTime;
use vpsm_core::{dpapi, log};

use crate::command::{self, Command, Press};

/// Nhịp của vòng lặp chính.
const TICK: Duration = Duration::from_secs(2);

/// Khoảng giữa hai lượt quét nhật ký tìm IP dò mật khẩu.
const SCAN_EVERY: Duration = Duration::from_secs(60);

/// Bao lâu thì viết lại tệp trạng thái cho giao diện đọc.
const STATUS_EVERY: Duration = Duration::from_secs(5);

/// Chờ bao lâu rồi thử lại khi Telegram lỗi, để không quay vòng liên tục.
const TELEGRAM_RETRY: Duration = Duration::from_secs(5);

/// Chạy cho tới khi `stop` được bật.
pub fn run(stop: Arc<AtomicBool>) {
    log::info("Dịch vụ nền bắt đầu chạy");

    let (tx, rx) = mpsc::channel::<Update>();
    let poller_stop = stop.clone();
    let telegram_ok = Arc::new(AtomicBool::new(false));
    let poller_ok = telegram_ok.clone();
    let poller = std::thread::spawn(move || poll_telegram(poller_stop, poller_ok, tx));

    let mut last_scan = Instant::now() - SCAN_EVERY;
    let mut last_status = Instant::now() - STATUS_EVERY;
    let mut last_applied: Option<Applied> = None;
    let mut last_logging: Option<bool> = None;
    let mut last_error = String::new();

    while !stop.load(Ordering::Relaxed) {
        let cfg = MachineSettings::load();

        // --- Tường lửa ---
        match gate::apply(&cfg) {
            Ok(applied) => {
                if last_applied.as_ref() != Some(&applied) {
                    log::info(&applied.summary());
                    last_applied = Some(applied);
                }
                last_error.clear();
            }
            Err(e) => {
                let text = format!("Không áp được trạng thái cổng gác: {e}");
                if last_error != text {
                    log::error(&text);
                    last_error = text.clone();
                }
            }
        }

        // --- Nhật ký gói bị chặn, để biết ai vừa gõ cửa ---
        let want_logging = cfg.gate_enabled && cfg.knock_log_enabled;
        if last_logging != Some(want_logging) {
            match knock::set_logging(want_logging) {
                Ok(()) => last_logging = Some(want_logging),
                Err(e) => log::warn(&format!("Không đổi được ghi nhật ký tường lửa: {e}")),
            }
        }

        // --- Quét IP dò mật khẩu ---
        if cfg.auto_block_enabled && last_scan.elapsed() >= SCAN_EVERY {
            last_scan = Instant::now();
            scan_once(&cfg);
        }

        // --- Lệnh từ Telegram ---
        while let Ok(update) = rx.try_recv() {
            handle(&update);
        }

        // --- Trạng thái cho giao diện ---
        if last_status.elapsed() >= STATUS_EVERY {
            last_status = Instant::now();
            gate::Status {
                updated: Some(LocalTime::now()),
                telegram_ok: telegram_ok.load(Ordering::Relaxed),
                last_error: last_error.clone(),
                applied: last_applied
                    .as_ref()
                    .map(Applied::summary)
                    .unwrap_or_default(),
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
    // cổng gác không bật thì nó chưa từng chạm vào tường lửa, và viết lại quy
    // tắc lúc này là đạp lên cấu hình của người khác.
    let managed = matches!(last_applied, Some(Applied::Closed) | Some(Applied::Open(_)));
    if managed {
        if let Err(e) = gate::release() {
            log::error(&format!("Không trả lại được tường lửa khi dừng: {e}"));
        }
    }
    if last_logging == Some(true) {
        let _ = knock::set_logging(false);
    }
    let _ = poller.join();
    log::info("Dịch vụ nền đã dừng");
}

/// Quét một lượt nhật ký và chặn IP vượt ngưỡng.
fn scan_once(cfg: &MachineSettings) {
    let mut list = BlockList::load();
    match security::auto_block(&mut list, cfg.block_threshold()) {
        Ok(report) if !report.is_empty() => {
            log::info(&format!(
                "Tự chặn IP: {}",
                report.summary(cfg.block_threshold())
            ));
        }
        Ok(_) => {}
        Err(e) => log::warn(&format!("Lượt quét chặn IP thất bại: {e}")),
    }
}

/// Vòng chờ cập nhật từ Telegram, chạy ở luồng riêng.
///
/// Đọc lại cấu hình mỗi vòng: người dùng đổi token hay ghép máy mới trên
/// giao diện là có hiệu lực ngay, không phải khởi động lại dịch vụ.
fn poll_telegram(stop: Arc<AtomicBool>, ok: Arc<AtomicBool>, tx: Sender<Update>) {
    let mut offset: i64 = 0;

    while !stop.load(Ordering::Relaxed) {
        let cfg = MachineSettings::load();
        let token = dpapi::unprotect(&cfg.telegram_token).unwrap_or_default();

        if token.is_empty() {
            ok.store(false, Ordering::Relaxed);
            sleep_until(&stop, TELEGRAM_RETRY);
            continue;
        }

        let bot = match Bot::new(&token) {
            Ok(b) => b,
            Err(e) => {
                log::warn(&format!("Token bot không dùng được: {e}"));
                ok.store(false, Ordering::Relaxed);
                sleep_until(&stop, TELEGRAM_RETRY);
                continue;
            }
        };

        match bot.updates(offset) {
            Ok(updates) => {
                ok.store(true, Ordering::Relaxed);
                for u in updates {
                    offset = u.id + 1;
                    if tx.send(u).is_err() {
                        return;
                    }
                }
            }
            Err(e) => {
                ok.store(false, Ordering::Relaxed);
                log::warn(&format!("Không nhận được cập nhật Telegram: {e}"));
                sleep_until(&stop, TELEGRAM_RETRY);
            }
        }
    }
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

/// Trả lời một cập nhật.
fn handle(update: &Update) {
    let cfg = MachineSettings::load();
    let now = LocalTime::now();

    let Ok(token) = dpapi::unprotect(&cfg.telegram_token) else {
        return;
    };
    let Ok(bot) = Bot::new(&token) else {
        return;
    };

    // Ghép máy là lệnh duy nhất người lạ gửi được, và nó đòi mã chỉ hiện
    // trên màn hình của máy chủ.
    if let Event::Text(text) = &update.event {
        if let Command::Pair(code) = command::parse(text) {
            let reply = pair(&mut cfg.clone(), update.from, &code, &now);
            let _ = bot.send(update.chat, &reply, &[]);
            return;
        }
    }

    if !cfg.allows(update.from) {
        log::warn(&format!(
            "Bỏ qua lệnh Telegram từ chat lạ {} — máy chưa ghép với người này",
            update.from
        ));
        return;
    }

    match &update.event {
        Event::Text(text) => {
            let (reply, buttons) = answer(&cfg, command::parse(text), &now);
            let _ = bot.send(update.chat, &reply, &buttons);
        }
        Event::Pressed { callback_id, data } => {
            let reply = match command::decode(data, &now) {
                Some(Press::Open { ip, minutes }) => open(&cfg, &ip, Some(minutes)),
                Some(Press::Close) => close(),
                None => "Yêu cầu đã hết hạn, hãy gõ /open lần nữa.".to_string(),
            };
            let _ = bot.answer(callback_id, "Đã nhận");
            let _ = bot.send(update.chat, &reply, &[]);
        }
    }
}

/// Ghép máy với người gửi, nếu mã đúng và còn hạn.
fn pair(cfg: &mut MachineSettings, from: i64, code: &str, now: &LocalTime) -> String {
    let expired = cfg
        .pair_code_until
        .as_ref()
        .is_none_or(|until| until.minutes_since(now) <= 0);

    if cfg.pair_code.is_empty() || expired {
        return "Chưa có mã ghép nào đang chờ. Mở VPS Manager, thẻ Cổng gác Telegram, \
                bấm 'Tạo mã ghép' rồi gửi lại."
            .to_string();
    }
    if cfg.pair_code != code.trim() {
        log::warn(&format!("Mã ghép sai từ chat {from}"));
        return "Mã ghép không đúng.".to_string();
    }

    if !cfg.telegram_chats.contains(&from) {
        cfg.telegram_chats.push(from);
    }
    cfg.pair_code.clear();
    cfg.pair_code_until = None;
    cfg.save_reporting();
    log::info(&format!("Đã ghép máy với chat Telegram {from}"));

    "Đã ghép xong. Từ giờ bạn duyệt được kết nối RDP vào máy này. Gõ /help để xem các lệnh."
        .to_string()
}

/// Soạn câu trả lời cho một lệnh.
fn answer(cfg: &MachineSettings, cmd: Command, now: &LocalTime) -> (String, Vec<Button>) {
    match cmd {
        Command::Status => (status_text(cfg, now), Vec::new()),
        Command::Close => (close(), Vec::new()),
        Command::Help => (help_text(), Vec::new()),
        Command::Open { ip: Some(ip), minutes } => (open(cfg, &ip, minutes), Vec::new()),
        Command::Open { ip: None, .. } => choose_knock(cfg, now),
        Command::Pair(_) => (String::new(), Vec::new()),
        Command::Unknown => ("Không hiểu lệnh. Gõ /help để xem danh sách.".to_string(), Vec::new()),
    }
}

/// Đề nghị mở cho những địa chỉ vừa gõ cửa mà bị chặn.
fn choose_knock(cfg: &MachineSettings, now: &LocalTime) -> (String, Vec<Button>) {
    let port = rdp::status().port;
    let knocks = knock::recent(port, 15, now);

    if knocks.is_empty() {
        return (
            format!(
                "Chưa thấy ai gõ cửa cổng {port} trong 15 phút qua.\n\
                 Hãy bấm Kết nối trên máy của bạn một lần cho nó bị chặn, rồi gõ /open lại — \
                 hoặc gõ thẳng: /open <IP của bạn>"
            ),
            Vec::new(),
        );
    }

    let minutes = cfg.lease_minutes();
    let buttons: Vec<Button> = knocks
        .iter()
        .take(3)
        .map(|k| {
            Button::new(
                format!("Mở {} ({} lần)", k.ip, k.times),
                command::encode(
                    &Press::Open {
                        ip: k.ip.clone(),
                        minutes,
                    },
                    now,
                ),
            )
        })
        .collect();

    (
        format!("Những địa chỉ vừa bị chặn ở cổng {port}. Mở cho địa chỉ nào, {minutes} phút?"),
        buttons,
    )
}

/// Cấp giấy phép cho một địa chỉ.
fn open(cfg: &MachineSettings, ip: &str, minutes: Option<u32>) -> String {
    if !cfg.gate_enabled {
        return "Cổng gác đang tắt, nên không cần mở gì cả.".to_string();
    }

    let minutes = minutes.unwrap_or_else(|| cfg.lease_minutes()).clamp(1, 24 * 60);

    // Quy tắc chặn luôn thắng quy tắc cho phép, nên một IP đang bị chặn mà
    // được cấp giấy phép sẽ vẫn không vào được — im lặng là kiểu hỏng khó
    // hiểu nhất, phải nói ra.
    let blocked = BlockList::load().contains(ip);

    match gate::grant(ip, minutes, "telegram") {
        Ok(lease) => {
            let mut text = format!(
                "Đã mở cho {} trong {} phút (tới {}).",
                lease.ip,
                minutes,
                lease.until.hm()
            );
            if blocked {
                text.push_str(
                    "\nLƯU Ý: địa chỉ này đang nằm trong danh sách chặn, nên vẫn chưa vào được. \
                     Hãy bỏ chặn nó trong VPS Manager.",
                );
            }
            log::info(&format!("Telegram cấp giấy phép {} phút cho {}", minutes, lease.ip));
            text
        }
        Err(e) => format!("Không mở được: {e}"),
    }
}

/// Thu hồi hết giấy phép.
fn close() -> String {
    match gate::revoke_all() {
        Ok(0) => "Không có giấy phép nào đang mở.".to_string(),
        Ok(n) => {
            log::info(&format!("Telegram thu hồi {n} giấy phép"));
            format!("Đã thu hồi {n} giấy phép. Cổng đóng lại trong vài giây.")
        }
        Err(e) => format!("Không thu hồi được: {e}"),
    }
}

fn status_text(cfg: &MachineSettings, now: &LocalTime) -> String {
    let host = vpsm_core::server::hostname();
    let port = rdp::status().port;
    let leases = gate::prune(gate::leases(), now).0;

    let mut text = format!(
        "Máy: {host}\nCổng RDP: {port}\nCổng gác: {}",
        if cfg.gate_enabled {
            "đang bật"
        } else {
            "đang tắt"
        }
    );

    if leases.is_empty() {
        text.push_str("\nGiấy phép: không có — cổng đang đóng");
    } else {
        text.push_str("\nGiấy phép:");
        for l in &leases {
            text.push_str(&format!("\n  · {}", l.label(now)));
        }
    }
    text
}

fn help_text() -> String {
    "Các lệnh:\n\
     /status — xem máy và các giấy phép đang mở\n\
     /open — chọn trong những địa chỉ vừa gõ cửa\n\
     /open <IP> [phút] — mở thẳng cho một địa chỉ\n\
     /close — thu hồi hết, đóng cửa ngay"
        .to_string()
}
