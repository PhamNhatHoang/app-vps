//! Tab "Bảo mật & RDP": nối global `Security` với các module bảo mật của lõi.

use crate::job::Refresh;
use crate::state::App;
use crate::{AppWindow, BlockedIpRow, LoginRow, Security};
use slint::{ComponentHandle, ModelRc, VecModel};
use std::rc::Rc;
use vpsm_core::audit::Category;
use vpsm_core::ops::{eventlog, lockout, rdp, security, Outcome};

/// Số bản ghi đăng nhập hiển thị.
const LOGIN_LIMIT: usize = 60;
/// Ngưỡng mặc định khi quét dò mật khẩu.
const BRUTE_FORCE_THRESHOLD: u32 = 5;

impl App {
    pub fn install_security(self: &Rc<Self>, ui: &AppWindow) {
        let g = ui.global::<Security>();

        macro_rules! on {
            ($setter:ident, $body:expr) => {{
                let app = self.clone();
                let ui_weak = ui.as_weak();
                #[allow(clippy::redundant_closure_call)]
                g.$setter(move |arg| {
                    if let Some(ui) = ui_weak.upgrade() {
                        ($body)(&app, &ui, arg);
                    }
                });
            }};
        }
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

        on!(on_set_port, |app: &Rc<App>, ui: &AppWindow, v: slint::SharedString| {
            app.set_rdp_port(ui, v.as_str())
        });
        on!(on_block_ip, |app: &Rc<App>, ui: &AppWindow, v: slint::SharedString| {
            app.block_ip(ui, v.as_str())
        });
        on!(on_unblock_ip, |app: &Rc<App>, ui: &AppWindow, v: slint::SharedString| {
            app.unblock_ip(ui, v.as_str())
        });
        on!(on_toggle_lockout, |app: &Rc<App>, ui: &AppWindow, v: bool| {
            app.toggle_lockout(ui, v)
        });

        on0!(on_enable_nla, |app: &Rc<App>, ui: &AppWindow| app.enable_nla(ui));
        on0!(on_reopen_firewall, |app: &Rc<App>, ui: &AppWindow| app
            .reopen_firewall(ui));
        on0!(on_unblock_all, |app: &Rc<App>, ui: &AppWindow| app.unblock_all(ui));
        on0!(on_auto_block, |app: &Rc<App>, ui: &AppWindow| app.auto_block(ui));
        on0!(on_refresh, |app: &Rc<App>, ui: &AppWindow| app.refresh_security(ui));

        self.refresh_security(ui);
    }

    /// Đọc lại toàn bộ trạng thái của tab.
    pub fn refresh_security(&self, ui: &AppWindow) {
        let g = ui.global::<Security>();

        let status = rdp::status();
        g.set_rdp_port(status.port as i32);
        g.set_nla_enabled(status.nla_enabled);
        g.set_rdp_enabled(status.enabled);

        match lockout::get() {
            Ok(l) => {
                g.set_lockout_summary(l.summary().into());
                g.set_lockout_enabled(l.enabled());
            }
            Err(e) => {
                g.set_lockout_summary(e.to_string().into());
                g.set_lockout_enabled(false);
            }
        }

        let blocked: Vec<BlockedIpRow> = self
            .blocklist
            .borrow()
            .all()
            .iter()
            .map(|e| BlockedIpRow {
                ip: e.ip.as_str().into(),
                at: e.at.dm_hm().into(),
                reason: e.reason.as_str().into(),
            })
            .collect();
        g.set_blocked(ModelRc::from(Rc::new(VecModel::from(blocked))));

        let (events, warning) = eventlog::recent_logins(LOGIN_LIMIT);
        let logins: Vec<LoginRow> = events
            .iter()
            .map(|e| LoginRow {
                at: e.at.dm_hm().into(),
                ip: e.ip_label().into(),
                user: e.username.as_str().into(),
                success: e.success,
            })
            .collect();
        g.set_logins(ModelRc::from(Rc::new(VecModel::from(logins))));
        g.set_login_warning(warning.unwrap_or_default().into());
    }

    // --- Thao tác ---

    fn set_rdp_port(&self, ui: &AppWindow, input: &str) {
        if self.busy(ui) {
            return;
        }
        // Kiểm tra cổng NGAY trên luồng giao diện: lỗi nhập liệu phải hiện ra
        // lập tức, không đáng để khóa màn hình rồi đợi một vòng luồng nền.
        let port = match rdp::validate_port(input) {
            Ok(p) => p,
            Err(e) => return self.reject(ui, "Đổi cổng RDP", &e.to_string()),
        };

        self.begin(ui, "set-rdp-port", "Đang đổi cổng RDP…");
        let weak = ui.as_weak();
        self.spawn(Refresh::Security, move || {
            let outcome =
                Outcome::from_result(Category::Security, "Đổi cổng RDP", rdp::set_port(port));
            if outcome.ok {
                // Xóa ô nhập khi đã đổi xong, để con số còn lại trên màn hình
                // không bị hiểu nhầm là cổng đang dùng.
                let w = weak.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = w.upgrade() {
                        ui.global::<Security>().set_port_input("".into());
                    }
                });
            }
            outcome
        });
    }

    fn enable_nla(&self, ui: &AppWindow) {
        if self.busy(ui) {
            return;
        }
        self.begin(ui, "enable-nla", "Đang bật Network Level Authentication…");
        self.spawn(Refresh::Security, || {
            Outcome::from_result(Category::Security, "Bật NLA", rdp::enable_nla())
        });
    }

    fn reopen_firewall(&self, ui: &AppWindow) {
        if self.busy(ui) {
            return;
        }
        self.begin(ui, "reopen-firewall", "Đang mở lại quy tắc tường lửa…");
        self.spawn(Refresh::Security, || {
            Outcome::from_result(
                Category::Network,
                "Mở lại tường lửa RDP",
                rdp::reopen_firewall(),
            )
        });
    }

    fn toggle_lockout(&self, ui: &AppWindow, enable: bool) {
        if self.busy(ui) {
            return;
        }
        self.begin(ui, "lockout", "Đang đặt chính sách khóa tài khoản…");
        self.spawn(Refresh::Security, move || {
            let label = if enable {
                "Bật tự khóa tài khoản"
            } else {
                "Tắt tự khóa tài khoản"
            };
            let result = if enable {
                lockout::enable_default()
            } else {
                lockout::disable()
            };
            Outcome::from_result(Category::Security, label, result)
        });
    }

    fn block_ip(&self, ui: &AppWindow, input: &str) {
        if self.busy(ui) {
            return;
        }
        let ip = input.trim().to_string();
        if ip.is_empty() {
            return;
        }

        // Chặn IP đụng tới tường lửa và danh sách lưu trên đĩa, cả hai đều
        // thuộc về luồng giao diện, nên thao tác này chạy thẳng tại đây.
        // `netsh` trả lời trong vài chục mili giây.
        let outcome = {
            let mut list = self.blocklist.borrow_mut();
            Outcome::from_result(
                Category::Security,
                "Chặn IP",
                security::block(&mut list, &ip, "Chặn thủ công"),
            )
        };
        if outcome.ok {
            ui.global::<Security>().set_ip_input("".into());
        }
        self.finish(ui, outcome, Refresh::Security);
    }

    fn unblock_ip(&self, ui: &AppWindow, ip: &str) {
        if self.busy(ui) {
            return;
        }
        let outcome = {
            let mut list = self.blocklist.borrow_mut();
            Outcome::from_result(
                Category::Security,
                "Bỏ chặn IP",
                security::unblock(&mut list, ip),
            )
        };
        self.finish(ui, outcome, Refresh::Security);
    }

    fn unblock_all(&self, ui: &AppWindow) {
        if self.busy(ui) {
            return;
        }
        let outcome = {
            let mut list = self.blocklist.borrow_mut();
            Outcome::from_result(
                Category::Security,
                "Bỏ chặn tất cả",
                security::unblock_all(&mut list),
            )
        };
        self.finish(ui, outcome, Refresh::Security);
    }

    fn auto_block(&self, ui: &AppWindow) {
        if self.busy(ui) {
            return;
        }
        // Quét nhật ký có thể mất vài giây trên máy chủ bị dò nhiều, nhưng
        // vẫn chạy tại chỗ vì nó phải sửa danh sách chặn — thứ luồng nền
        // không chạm tới được. Giao diện báo rõ là đang bận.
        self.begin(ui, "auto-block", "Đang quét nhật ký đăng nhập…");
        let outcome = {
            let mut list = self.blocklist.borrow_mut();
            Outcome::from_result(
                Category::Security,
                "Quét & chặn tự động",
                security::auto_block(&mut list, BRUTE_FORCE_THRESHOLD),
            )
        };
        self.finish(ui, outcome, Refresh::Security);
    }

    /// Từ chối một thao tác vì dữ liệu nhập sai, không khóa giao diện.
    fn reject(&self, ui: &AppWindow, label: &str, reason: &str) {
        let outcome = Outcome::fail(Category::Security, format!("{label} thất bại — {reason}"));
        self.finish(ui, outcome, Refresh::None);
    }
}
