//! Tab "Đăng nhập nâng cao": nối global `Gate` với dịch vụ nền và lõi.
//!
//! Giao diện ở đây **không ghi tường lửa**. Nó chỉ ghi ý muốn vào cấu hình
//! máy (`agent.json`) và danh sách quyền truy cập, rồi đọc lại trạng thái dịch vụ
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
use vpsm_core::session;

/// Các mốc thời hạn cho một lần duyệt, và nhãn hiện trong ô chọn.
///
/// Không cho chọn dưới 5 phút: người dùng còn phải đọc tin nhắn, bấm nút,
/// rồi mở trình kết nối — ba phút là vừa kịp hụt.
const LEASE_CHOICES: [(u32, &str); 6] = [
    (5, "5 phút"),
    (15, "15 phút"),
    (30, "30 phút"),
    (60, "1 giờ"),
    (240, "4 giờ"),
    (1440, "24 giờ"),
];

/// Nhịp đọc lại trạng thái dịch vụ nền.
///
/// Dịch vụ ghi tệp trạng thái mỗi 5 giây; đọc dày hơn chỉ tốn công mà không
/// hiện ra gì mới.
const POLL: std::time::Duration = std::time::Duration::from_secs(3);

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
        on0!(on_open_current_ip, |app: &Rc<App>, ui: &AppWindow| app
            .open_current_ip(ui));
        on0!(on_close_all, |app: &Rc<App>, ui: &AppWindow| app
            .close_all_leases(ui));
        on0!(on_refresh, |app: &Rc<App>, ui: &AppWindow| app
            .refresh_gate(ui));
        on0!(on_unlink, |app: &Rc<App>, ui: &AppWindow| app.unlink(ui));

        {
            let app = self.clone();
            let ui_weak = ui.as_weak();
            g.on_lease_changed(move |i| {
                if let Some(ui) = ui_weak.upgrade() {
                    app.set_lease(&ui, i);
                }
            });
        }
        {
            let app = self.clone();
            let ui_weak = ui.as_weak();
            g.on_send_claim(move |code| {
                if let Some(ui) = ui_weak.upgrade() {
                    app.send_claim(&ui, code.as_str());
                }
            });
        }
        {
            let app = self.clone();
            let ui_weak = ui.as_weak();
            g.on_lease_changed(move |i| {
                if let Some(ui) = ui_weak.upgrade() {
                    app.set_lease(&ui, i);
                }
            });
        }
        {
            let app = self.clone();
            let ui_weak = ui.as_weak();
            g.on_send_claim(move |code| {
                if let Some(ui) = ui_weak.upgrade() {
                    app.send_claim(&ui, code.as_str());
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
                (false, _) => "Chưa cài — chưa duyệt được gì".to_string(),
                (true, false) => "Đã cài nhưng chưa chạy".to_string(),
                (true, true) => format!("{} · chạy cùng Windows", agent_service::DISPLAY),
            }
            .into(),
        );

        // --- Liên kết Telegram ---
        let status = gate::Status::load();
        let alive = status.alive(&now);

        g.set_linked(status.linked);
        g.set_linked_name(
            if status.linked_name.is_empty() {
                String::new()
            } else {
                format!("Đã liên kết với {}", status.linked_name)
            }
            .into(),
        );
        g.set_relay_bot(
            if status.bot_name.is_empty() {
                String::new()
            } else {
                format!("@{}", status.bot_name)
            }
            .into(),
        );
        g.set_claim_note(status.claim_note.clone().into());
        // Đã bấm Liên kết mà dịch vụ nền chưa trả lời: chưa liên kết được,
        // và cũng chưa có câu giải thích nào.
        g.set_link_pending(
            cfg.claim_request.is_some() && status.claim_note.is_empty() && !status.linked,
        );
        if status.linked {
            g.set_claim_input("".into());
        }

        // --- Duyệt đăng nhập ---
        g.set_enabled(cfg.gate_enabled);
        let labels: Vec<slint::SharedString> =
            LEASE_CHOICES.iter().map(|(_, l)| (*l).into()).collect();
        g.set_lease_options(ModelRc::from(Rc::new(VecModel::from(labels))));
        // Giá trị lạ trong tệp cấu hình thì chỉ về mốc gần nhất, đừng để ô
        // chọn hiện một mục không ăn nhập với thứ đang chạy.
        let now_min = cfg.lease_minutes();
        let idx = LEASE_CHOICES
            .iter()
            .position(|(m, _)| *m == now_min)
            .unwrap_or_else(|| {
                LEASE_CHOICES
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, (m, _))| m.abs_diff(now_min))
                    .map(|(i, _)| i)
                    .unwrap_or(1)
            });
        g.set_lease_index(idx as i32);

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
             hãy kiểm tra dịch vụ, hoặc tắt duyệt đăng nhập."
                .to_string()
        } else if cfg.gate_enabled && !status.relay_ok && alive {
            "Dịch vụ nền không gọi được máy chủ duyệt. Quá 10 phút thì duyệt đăng nhập tự lùi về \
             danh sách IP luôn được phép."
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
        // Gỡ dịch vụ khi duyệt đăng nhập còn bật là bỏ máy lại với cổng đóng và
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

    /// Đổi thời hạn mỗi lần duyệt.
    fn set_lease(&self, ui: &AppWindow, index: i32) {
        let Some((minutes, label)) = LEASE_CHOICES.get(index.max(0) as usize).copied() else {
            return;
        };
        let mut cfg = MachineSettings::load();
        if cfg.lease_minutes == minutes {
            return;
        }
        cfg.lease_minutes = minutes;
        let outcome = match cfg.save() {
            Ok(()) => Outcome::ok(
                Category::Security,
                format!("Đổi thời hạn mỗi lần duyệt thành {label}"),
            ),
            Err(e) => Outcome::fail(Category::Security, format!("Đổi thời hạn thất bại — {e}")),
        };
        self.finish(ui, outcome, Refresh::Gate);
    }

    /// Gửi mã nhận máy người dùng vừa dán.
    ///
    /// Giao diện không gọi máy chủ: nó chỉ ghi mã và mốc "tôi vừa bấm" vào
    /// cấu hình. Dịch vụ nền thấy mốc mới hơn mốc nó đã xử lý thì đi gọi.
    /// Nhờ vậy chỉ một tiến trình giữ bí mật của máy, và tiến trình đó là
    /// tiến trình chạy dưới SYSTEM.
    fn send_claim(&self, ui: &AppWindow, code: &str) {
        let code = code.trim();
        if code.is_empty() {
            return;
        }
        let mut cfg = MachineSettings::load();
        cfg.claim_code = code.to_string();
        cfg.claim_request = Some(LocalTime::now());

        let outcome = match cfg.save() {
            Ok(()) => {
                let g = ui.global::<Gate>();
                g.set_link_pending(true);
                g.set_claim_note("".into());
                Outcome::ok(
                    Category::Security,
                    "Gửi mã nhận máy: đang chờ máy chủ xác nhận",
                )
            }
            Err(e) => Outcome::fail(Category::Security, format!("Gửi mã thất bại — {e}")),
        };
        self.finish(ui, outcome, Refresh::Gate);
    }

    /// Huỷ liên kết với tài khoản Telegram.
    ///
    /// Tắt duyệt đăng nhập trước khi huỷ: không còn ai duyệt mà cổng vẫn đóng thì
    /// chính chủ bị khoá ngoài, và đây là thao tác người dùng chủ động làm
    /// nên họ đang ngồi chờ kết quả.
    fn unlink(&self, ui: &AppWindow) {
        let mut cfg = MachineSettings::load();
        let was_on = cfg.gate_enabled;
        cfg.gate_enabled = false;
        cfg.unlink_request = Some(LocalTime::now());

        let saved = cfg.save();
        let released = if was_on { gate::release() } else { Ok(()) };

        let outcome = match (saved, released) {
            (Ok(()), Ok(())) => Outcome::ok(
                Category::Security,
                "Huỷ liên kết Telegram: đã tắt duyệt đăng nhập và trả tường lửa về danh sách tĩnh",
            ),
            (Err(e), _) | (_, Err(e)) => {
                Outcome::fail(Category::Security, format!("Huỷ liên kết thất bại — {e}"))
            }
        };
        self.finish(ui, outcome, Refresh::Gate);
    }

    /// Bật/tắt duyệt đăng nhập.
    fn toggle_gate(&self, ui: &AppWindow, enable: bool) {
        let mut cfg = MachineSettings::load();

        if enable {
            // Bật mà chưa liên kết với ai là tự khoá mình ra ngoài ngay lập tức.
            if !gate::Status::load().linked {
                self.finish(
                    ui,
                    Outcome::fail(
                        Category::Security,
                        "Bật duyệt đăng nhập thất bại — chưa liên kết máy với Telegram nào",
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
                    format!("Bật duyệt đăng nhập RDP: cổng khoá, duyệt từng lần qua Telegram{note}"),
                ),
                Err(e) => Outcome::fail(Category::Security, format!("Bật duyệt đăng nhập thất bại — {e}")),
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
                "Tắt duyệt đăng nhập RDP: tường lửa trả về cho tab Bảo mật",
            ),
            (Err(e), _) | (_, Err(e)) => {
                Outcome::fail(Category::Security, format!("Tắt duyệt đăng nhập thất bại — {e}"))
            }
        };
        self.finish(ui, outcome, Refresh::Gate);
    }

    /// Cho chính địa chỉ đang kết nối vào.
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
            "Đóng hết quyền truy cập",
            gate::revoke_all().map(|n| format!("thu hồi {n} quyền truy cập")),
        );
        self.finish(ui, outcome, Refresh::Gate);
    }
}
