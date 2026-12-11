//! Tab "Cổng gác": nối global `Gate` với dịch vụ nền và lõi cổng gác.
//!
//! Giao diện ở đây **không ghi tường lửa**. Nó chỉ ghi ý muốn vào cấu hình
//! máy (`agent.json`) và danh sách giấy phép, rồi đọc lại trạng thái dịch vụ
//! nền báo về. Lý do nằm ở đầu `vpsm_core::gate`: quy tắc tường lửa chỉ
//! được phép có một người ghi.

use crate::job::Refresh;
use crate::state::App;
use crate::{AppWindow, Gate, LeaseRow};
use slint::{ComponentHandle, ModelRc, VecModel};
use std::rc::Rc;
use vpsm_core::audit::Category;
use vpsm_core::gate;
use vpsm_core::ops::{agent_service, ipscope, Outcome};
use vpsm_core::settings::MachineSettings;
use vpsm_core::time::LocalTime;
use vpsm_core::{dpapi, session};

/// Nhịp đọc lại trạng thái dịch vụ nền.
///
/// Dịch vụ ghi tệp trạng thái mỗi 5 giây; đọc dày hơn chỉ tốn công mà không
/// hiện ra gì mới.
const POLL: std::time::Duration = std::time::Duration::from_secs(3);

/// Mã ghép sống bao lâu.
const PAIR_MINUTES: i64 = 10;

impl App {
    pub fn install_gate(self: &Rc<Self>, ui: &AppWindow) {
        let g = ui.global::<Gate>();

        macro_rules! on0 {
            ($setter:ident, $body:expr) => {{
                let app = self.clone();
                let ui_weak = ui.as_weak();
                #[allow(clippy::redundant_closure_call)]
                g.$setter(move || {
                    if let Some(ui) = ui_weak.upgrade() {
                        ($body)(&app, &ui);
                    }
                });
            }};
        }

        on0!(on_install_service, |app: &Rc<App>, ui: &AppWindow| app
            .install_agent(ui));
        on0!(on_uninstall_service, |app: &Rc<App>, ui: &AppWindow| app
            .uninstall_agent(ui));
        on0!(on_make_pair_code, |app: &Rc<App>, ui: &AppWindow| app
            .make_pair_code(ui));
        on0!(on_open_current_ip, |app: &Rc<App>, ui: &AppWindow| app
            .open_current_ip(ui));
        on0!(on_close_all, |app: &Rc<App>, ui: &AppWindow| app
            .close_all_leases(ui));
        on0!(on_refresh, |app: &Rc<App>, ui: &AppWindow| app
            .refresh_gate(ui));

        {
            let app = self.clone();
            let ui_weak = ui.as_weak();
            g.on_save_token(move |token| {
                if let Some(ui) = ui_weak.upgrade() {
                    app.save_token(&ui, token.as_str());
                }
            });
        }
        {
            let app = self.clone();
            let ui_weak = ui.as_weak();
            g.on_toggle_gate(move |enable| {
                if let Some(ui) = ui_weak.upgrade() {
                    app.toggle_gate(&ui, enable);
                }
            });
        }

        // Trạng thái đến từ một tiến trình khác, nên phải hỏi lại đều đặn:
        // không có sự kiện nào báo cho giao diện biết dịch vụ vừa làm gì.
        let app = self.clone();
        let ui_weak = ui.as_weak();
        self.gate_timer
            .borrow()
            .start(slint::TimerMode::Repeated, POLL, move || {
                if let Some(ui) = ui_weak.upgrade() {
                    app.refresh_gate(&ui);
                }
            });

        self.refresh_gate(ui);
    }

    /// Đọc lại toàn bộ trạng thái của tab.
    pub fn refresh_gate(&self, ui: &AppWindow) {
        let g = ui.global::<Gate>();
        let cfg = MachineSettings::load();
        let now = LocalTime::now();

        // --- Dịch vụ nền ---
        let installed = agent_service::installed();
        let running = agent_service::running();
        g.set_service_installed(installed);
        g.set_service_running(running);
        g.set_service_summary(
            match (installed, running) {
                (false, _) => "Chưa cài — cổng gác chưa canh được gì".to_string(),
                (true, false) => "Đã cài nhưng chưa chạy".to_string(),
                (true, true) => format!("{} · chạy cùng Windows", agent_service::DISPLAY),
            }
            .into(),
        );

        // --- Bot ---
        g.set_token_saved(!cfg.telegram_token.is_empty());
        g.set_chat_count(cfg.telegram_chats.len() as i32);
        let code_alive = cfg
            .pair_code_until
            .as_ref()
            .is_some_and(|until| until.minutes_since(&now) > 0);
        g.set_pair_code(if code_alive {
            cfg.pair_code.clone().into()
        } else {
            "".into()
        });

        // --- Cổng gác ---
        let status = gate::Status::load();
        let alive = status.alive(&now);
        g.set_enabled(cfg.gate_enabled);
        g.set_lease_minutes(cfg.lease_minutes() as i32);

        let leases = gate::prune(gate::leases(), &now).0;
        let rows: Vec<LeaseRow> = leases
            .iter()
            .map(|l| LeaseRow {
                ip: l.ip.as_str().into(),
                left: format!("còn {} phút", l.minutes_left(&now).max(0)).into(),
                by: l.by.as_str().into(),
            })
            .collect();
        g.set_leases(ModelRc::from(Rc::new(VecModel::from(rows))));

        g.set_state_summary(
            if !cfg.gate_enabled {
                "Cổng RDP do tab Bảo mật quản lý như trước".to_string()
            } else if alive && !status.applied.is_empty() {
                status.applied.clone()
            } else {
                "Đang chờ dịch vụ nền báo về".to_string()
            }
            .into(),
        );

        // Cảnh báo theo đúng thứ tự nguy hiểm: mất đường duyệt nguy hiểm hơn
        // là chưa cấu hình xong.
        let warning = if cfg.gate_enabled && !alive {
            "Dịch vụ nền không phản hồi. Cổng có thể đang đóng mà không ai mở được — \
             hãy kiểm tra dịch vụ, hoặc tắt cổng gác."
                .to_string()
        } else if cfg.gate_enabled && !status.telegram_ok && alive {
            "Dịch vụ nền không gọi được Telegram. Chỉ còn vào được từ các IP trong \
             danh sách luôn được phép."
                .to_string()
        } else if !status.last_error.is_empty() {
            status.last_error.clone()
        } else {
            String::new()
        };
        g.set_warning(warning.into());
    }

    fn install_agent(self: &Rc<Self>, ui: &AppWindow) {
        if self.busy(ui) {
            return;
        }
        self.begin(ui, "gate-service", "Đang cài dịch vụ nền…");
        self.spawn(Refresh::Gate, || {
            Outcome::from_result(Category::Security, "Cài dịch vụ nền", agent_service::install())
        });
    }

    fn uninstall_agent(self: &Rc<Self>, ui: &AppWindow) {
        if self.busy(ui) {
            return;
        }
        // Gỡ dịch vụ khi cổng gác còn bật là bỏ máy lại với cổng đóng và
        // không còn ai mở. Tắt gác trước, rồi mới gỡ.
        let mut cfg = MachineSettings::load();
        if cfg.gate_enabled {
            cfg.gate_enabled = false;
            cfg.save_reporting();
            let _ = gate::release();
        }

        self.begin(ui, "gate-service", "Đang gỡ dịch vụ nền…");
        self.spawn(Refresh::Gate, || {
            Outcome::from_result(
                Category::Security,
                "Gỡ dịch vụ nền",
                agent_service::uninstall(),
            )
        });
    }

    /// Lưu token bot, đã mã hoá.
    fn save_token(&self, ui: &AppWindow, token: &str) {
        let token = token.trim();
        if token.is_empty() {
            return;
        }

        let outcome = match dpapi::protect(token) {
            Ok(encrypted) => {
                let mut cfg = MachineSettings::load();
                cfg.telegram_token = encrypted;
                match cfg.save() {
                    Ok(()) => {
                        ui.global::<Gate>().set_token_input("".into());
                        Outcome::ok(
                            Category::Security,
                            "Lưu token bot Telegram: đã mã hoá và lưu theo máy",
                        )
                    }
                    Err(e) => Outcome::fail(
                        Category::Security,
                        format!("Lưu token bot Telegram thất bại — {e}"),
                    ),
                }
            }
            Err(e) => Outcome::fail(
                Category::Security,
                format!("Lưu token bot Telegram thất bại — {e}"),
            ),
        };

        self.finish(ui, outcome, Refresh::Gate);
    }

    /// Sinh mã ghép để người dùng gửi cho bot.
    fn make_pair_code(&self, ui: &AppWindow) {
        let now = LocalTime::now();
        let code = pair_code(&now);

        let mut cfg = MachineSettings::load();
        cfg.pair_code = code.clone();
        cfg.pair_code_until = Some(now.plus_minutes(PAIR_MINUTES));

        let outcome = match cfg.save() {
            Ok(()) => Outcome::ok(
                Category::Security,
                format!("Tạo mã ghép Telegram: gửi /pair {code} cho bot trong {PAIR_MINUTES} phút"),
            ),
            Err(e) => Outcome::fail(Category::Security, format!("Tạo mã ghép thất bại — {e}")),
        };
        self.finish(ui, outcome, Refresh::Gate);
    }

    /// Bật/tắt cổng gác.
    fn toggle_gate(&self, ui: &AppWindow, enable: bool) {
        let mut cfg = MachineSettings::load();

        if enable {
            // Bật mà chưa ghép bot là tự khoá mình ra ngoài ngay lập tức.
            if cfg.telegram_chats.is_empty() {
                self.finish(
                    ui,
                    Outcome::fail(
                        Category::Security,
                        "Bật cổng gác thất bại — chưa ghép máy với Telegram nào",
                    ),
                    Refresh::Gate,
                );
                return;
            }

            // Thêm IP đang kết nối vào danh sách luôn được phép. Đây là sợi
            // dây an toàn: Telegram hỏng, dịch vụ chết, bot bị xoá — vẫn còn
            // đúng một đường vào máy.
            let note;
            match session::client_ip() {
                Some(ip) => {
                    let mut list = ipscope::current();
                    if !list.iter().any(|x| x.eq_ignore_ascii_case(&ip)) {
                        list.push(ip.clone());
                        match ipscope::set(&list) {
                            Ok(_) => note = format!("; đã thêm {ip} vào danh sách luôn được phép"),
                            Err(e) => note = format!("; KHÔNG thêm được {ip} vào danh sách ({e})"),
                        }
                    } else {
                        note = format!("; {ip} vốn đã ở trong danh sách luôn được phép");
                    }
                }
                None => {
                    note = "; bạn đang ngồi tại máy nên chưa có IP nào được ghi vào danh sách \
                            luôn được phép"
                        .to_string();
                }
            }

            cfg.gate_enabled = true;
            cfg.knock_log_enabled = true;
            let outcome = match cfg.save() {
                Ok(()) => Outcome::ok(
                    Category::Security,
                    format!("Bật cổng gác RDP: cổng đóng, duyệt từng lần qua Telegram{note}"),
                ),
                Err(e) => Outcome::fail(Category::Security, format!("Bật cổng gác thất bại — {e}")),
            };
            self.finish(ui, outcome, Refresh::Gate);
            return;
        }

        cfg.gate_enabled = false;
        let saved = cfg.save();
        // Trả tường lửa về ngay, không đợi dịch vụ nền: người dùng vừa tắt
        // gác thường là vì đang gặp trục trặc, và lúc đó mỗi giây đều đáng.
        let released = gate::release();

        let outcome = match (saved, released) {
            (Ok(()), Ok(())) => Outcome::ok(
                Category::Security,
                "Tắt cổng gác RDP: tường lửa trả về cho tab Bảo mật",
            ),
            (Err(e), _) | (_, Err(e)) => {
                Outcome::fail(Category::Security, format!("Tắt cổng gác thất bại — {e}"))
            }
        };
        self.finish(ui, outcome, Refresh::Gate);
    }

    /// Mở cửa cho chính địa chỉ đang kết nối.
    ///
    /// Đường thoát khi Telegram hỏng mà vẫn còn vào được máy bằng cách khác.
    fn open_current_ip(&self, ui: &AppWindow) {
        let cfg = MachineSettings::load();
        let outcome = match session::client_ip() {
            Some(ip) => Outcome::from_result(
                Category::Security,
                "Mở cổng cho IP đang dùng",
                gate::grant(&ip, cfg.lease_minutes(), "giao diện")
                    .map(|l| format!("{} tới {}", l.ip, l.until.hm())),
            ),
            None => Outcome::fail(
                Category::Security,
                "Mở cổng cho IP đang dùng thất bại — bạn đang ngồi tại máy, không qua RDP",
            ),
        };
        self.finish(ui, outcome, Refresh::Gate);
    }

    fn close_all_leases(&self, ui: &AppWindow) {
        let outcome = Outcome::from_result(
            Category::Security,
            "Đóng hết giấy phép",
            gate::revoke_all().map(|n| format!("thu hồi {n} giấy phép")),
        );
        self.finish(ui, outcome, Refresh::Gate);
    }
}

/// Mã ghép sáu chữ số.
///
/// Không cần bộ sinh số ngẫu nhiên mạnh: mã chỉ sống 10 phút, chỉ dùng được
/// một lần, và kẻ đoán mã phải đoán trúng trong lúc nó còn hiệu lực. Trộn
/// đồng hồ nano với địa chỉ một ô nhớ là đủ để hai lần bấm không ra cùng
/// một mã.
fn pair_code(now: &LocalTime) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0);
    let local = &nanos as *const u64 as u64;
    let mixed = nanos
        .wrapping_mul(2_654_435_761)
        .wrapping_add(local)
        .wrapping_add(now.total_minutes() as u64);
    format!("{:06}", mixed % 1_000_000)
}
