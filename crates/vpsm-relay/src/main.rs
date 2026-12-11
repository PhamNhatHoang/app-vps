//! Máy chủ trung chuyển của VPS Manager.
//!
//! Vì sao phải có nó: `getUpdates` của Telegram là một hàng đợi MỘT người
//! đọc. Nếu trăm VPS cùng hỏi một bot thì mỗi tin chỉ rơi vào đúng một máy,
//! ngẫu nhiên — các máy cướp lệnh của nhau. Muốn dùng chung một bot thì phải
//! có đúng một tiến trình đọc hàng đợi ấy rồi chia lại cho từng máy. Đây là
//! tiến trình đó.
//!
//! Hệ quả cần biết rõ: token bot nằm ở đây và chỉ ở đây. Nhét token vào bản
//! cài đặt gửi cho khách thì ai mở tệp .exe ra cũng đọc được, và người đó
//! đọc được tin nhắn của mọi khách hàng khác.
//!
//! Chạy:
//!   VPSM_BOT_TOKEN=123:abc  vpsm-relay
//!
//! Biến môi trường:
//!   VPSM_BOT_TOKEN  bắt buộc, token từ @BotFather
//!   VPSM_BIND       mặc định 127.0.0.1:8787 (để sau reverse proxy lo TLS)
//!   VPSM_STATE      mặc định ./vpsm-relay.json
//!   VPSM_WORKERS    mặc định 8 luồng phục vụ HTTP
//!
//! `vpsm-relay --check` chỉ kiểm tra token rồi in tên bot và thoát.

mod api;
mod bot;
mod ids;
mod store;

use api::{Api, Notice};
use bot::Service;
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;
use std::time::Duration;
use store::Store;
use vpsm_tg::Bot;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let flag = |name: &str| args.iter().any(|a| a == name);

    // Chạy thử chỉ phần HTTP, không đụng tới Telegram.
    //
    // Dùng khi muốn kiểm chứng đường agent ↔ máy chủ trên một máy không có
    // token. Ở chế độ này KHÔNG AI nhận được tin nhắn nào, nên đừng chạy
    // thật bằng nó.
    let offline = flag("--no-telegram");

    let token = match std::env::var("VPSM_BOT_TOKEN") {
        Ok(t) if !t.trim().is_empty() => t,
        _ if offline => String::new(),
        _ => {
            eprintln!("Thiếu VPSM_BOT_TOKEN. Lấy token ở @BotFather rồi đặt vào biến môi trường.");
            std::process::exit(2);
        }
    };

    let bot = if offline {
        None
    } else {
        match Bot::new(&token) {
            Ok(b) => Some(b),
            Err(e) => {
                eprintln!("Token không dùng được: {e}");
                std::process::exit(2);
            }
        }
    };

    let username = match &bot {
        None => "chua-noi-telegram".to_string(),
        Some(b) => match b.me() {
            Ok(u) if !u.is_empty() => u,
            Ok(_) => {
                eprintln!("Telegram không trả về tên bot — token lạ.");
                std::process::exit(2);
            }
            Err(e) => {
                eprintln!("Không hỏi được Telegram: {e}");
                std::process::exit(2);
            }
        },
    };

    if flag("--check") {
        println!("Token hợp lệ. Bot là @{username}");
        return;
    }

    let bind = env_or("VPSM_BIND", "127.0.0.1:8787");
    let state = env_or("VPSM_STATE", "./vpsm-relay.json");
    let workers: usize = env_or("VPSM_WORKERS", "8").parse().unwrap_or(8).clamp(1, 64);

    let store = match Store::open(std::path::Path::new(&state)) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            eprintln!("Không mở được kho {state}: {e}");
            std::process::exit(2);
        }
    };

    // Danh sách lệnh chỉ là gợi ý trong giao diện Telegram; đặt không được
    // cũng không ảnh hưởng gì đến việc chạy.
    if let Some(b) = &bot {
        if let Err(e) = b.set_commands(bot::COMMANDS) {
            log(&format!("[WARN] không đặt được danh sách lệnh: {e}"));
        }
    }

    let service = bot.map(|bot| {
        Arc::new(Service {
            store: Arc::clone(&store),
            bot,
        })
    });

    let (tx, rx) = channel::<Notice>();
    let api = Arc::new(Api::new(Arc::clone(&store), tx, username.clone()));

    let server = match tiny_http::Server::http(&bind) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            eprintln!("Không mở được cổng {bind}: {e}");
            std::process::exit(2);
        }
    };

    let (all, linked) = store.counts();
    log(&format!(
        "Máy chủ trung chuyển chạy tại {bind}, bot @{username}, kho {state} — {all} máy, \
         {linked} đã liên kết"
    ));

    for i in 0..workers {
        let server = Arc::clone(&server);
        let api = Arc::clone(&api);
        std::thread::Builder::new()
            .name(format!("http-{i}"))
            .spawn(move || loop {
                match server.recv() {
                    Ok(rq) => api.serve(rq),
                    Err(e) => {
                        log(&format!("[WARN] nhận yêu cầu lỗi: {e}"));
                        std::thread::sleep(Duration::from_millis(200));
                    }
                }
            })
            .expect("tạo được luồng HTTP");
    }

    spawn_housekeeper(Arc::clone(&store));

    let Some(service) = service else {
        log("[WARN] Chạy ở chế độ --no-telegram: không ai nhận được tin nhắn nào");
        // Vẫn phải tiêu thụ hàng tin, nếu không kênh đầy rồi báo lỗi ở phía
        // HTTP mà chẳng vì lý do gì.
        for _ in rx {}
        return;
    };

    spawn_notifier(Arc::clone(&service), rx);

    // Luồng chính ôm vòng lặp Telegram: nó chết thì cả dịch vụ vô dụng, nên
    // để nó ở đây cho systemd nhìn thấy mà khởi động lại.
    poll_telegram(service);
}

/// Vòng đọc tin nhắn từ Telegram, chạy mãi.
fn poll_telegram(service: Arc<Service>) -> ! {
    let mut offset = service.store.tg_offset();
    let mut quiet = 0u32;
    loop {
        match service.bot.updates(offset) {
            Ok(updates) => {
                quiet = 0;
                for u in updates {
                    offset = u.id + 1;
                    service.handle(u);
                }
                if offset != service.store.tg_offset() {
                    service.store.set_tg_offset(offset);
                }
            }
            Err(e) => {
                // Mất mạng hay Telegram chặn tốc độ: lùi dần, tối đa một
                // phút, để không quay vòng gọi liên tục.
                quiet = (quiet + 1).min(12);
                log(&format!("[WARN] đọc Telegram lỗi: {e} — chờ {}s", quiet * 5));
                std::thread::sleep(Duration::from_secs(quiet as u64 * 5));
            }
        }
    }
}

/// Luồng gửi tin báo, tách khỏi luồng HTTP để Telegram chậm không giữ agent.
fn spawn_notifier(service: Arc<Service>, rx: Receiver<Notice>) {
    std::thread::Builder::new()
        .name("notifier".into())
        .spawn(move || {
            for n in rx {
                let mid = match &n {
                    Notice::Knock { mid, .. }
                    | Notice::Login { mid, .. }
                    | Notice::Blocked { mid, .. }
                    | Notice::Unlinked { mid }
                    | Notice::Claimed { mid } => mid.clone(),
                };
                let Some(m) = service.store.get(&mid) else {
                    continue;
                };
                match n {
                    Notice::Knock { ip, .. } => service.notify_knock(&m, &ip),
                    Notice::Login { user, ip, .. } => service.notify_login(&m, &user, &ip),
                    Notice::Blocked { ip, tries, .. } => service.notify_blocked(&m, &ip, tries),
                    Notice::Unlinked { .. } => service.notify_unlinked(&m),
                    Notice::Claimed { .. } => service.notify_claimed(&m),
                }
            }
        })
        .expect("tạo được luồng gửi tin");
}

/// Ghi kho xuống đĩa đều đặn, và dọn máy bỏ hoang mỗi giờ.
fn spawn_housekeeper(store: Arc<Store>) {
    std::thread::Builder::new()
        .name("housekeeper".into())
        .spawn(move || {
            let mut ticks = 0u64;
            loop {
                std::thread::sleep(Duration::from_secs(5));
                if let Err(e) = store.flush() {
                    log(&format!("[ERROR] không ghi được kho: {e}"));
                }
                ticks += 1;
                if ticks % 720 == 0 {
                    let gone = store.sweep();
                    if gone > 0 {
                        log(&format!("Đã dọn {gone} máy đăng ký rồi bỏ đó"));
                    }
                }
            }
        })
        .expect("tạo được luồng dọn dẹp");
}

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key)
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| default.to_string())
}

/// Một dòng nhật ký có giờ UTC. systemd/docker lo phần còn lại.
fn log(msg: &str) {
    println!("[{}] {msg}", utc_now());
}

/// Giờ UTC dạng `2026-12-11 16:30:00`.
///
/// Tự tính thay vì kéo thêm thư viện ngày tháng: cần đúng một định dạng, và
/// thuật toán đổi ngày của Howard Hinnant vừa ngắn vừa đã được soi kỹ.
fn utc_now() -> String {
    let secs = store::now();
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// Đổi số ngày kể từ 1970-01-01 thành (năm, tháng, ngày).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doi_ngay_dung_cac_moc_de_sai() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(59), (1970, 3, 1));
        // 2000 là năm nhuận, 1900 thì không — chỗ hay sai nhất.
        assert_eq!(civil_from_days(11016), (2000, 2, 29));
        assert_eq!(civil_from_days(20798), (2026, 12, 11));
        assert_eq!(civil_from_days(20819), (2027, 1, 1));
    }
}
