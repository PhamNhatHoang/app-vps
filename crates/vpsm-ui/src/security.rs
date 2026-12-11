//! Tab "Bảo mật": nối global `Security` với các module bảo mật của lõi.
//!
//! Cổng RDP và tài khoản nằm ở `login.rs`; ở đây chỉ còn ba lớp phòng thủ:
//! ai được gõ cửa (whitelist IP), ai bị cấm hẳn (chặn IP), và sai mật khẩu
//! thì sao (khóa tài khoản).

use crate::job::Refresh;
use crate::state::{App, PendingJob};
use crate::{AppWindow, BlockedIpRow, LoginRow, Security, Shell};
use slint::{ComponentHandle, ModelRc, VecModel};
use std::rc::Rc;
use vpsm_core::audit::Category;
use vpsm_core::ops::{eventlog, ipscope, lockout, security, Outcome};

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

        on!(
            on_set_scope,
            |app: &Rc<App>, ui: &AppWindow, v: slint::SharedString| {
                app.set_ip_scope(ui, v.as_str())
            }
        );
        on!(
            on_block_ip,
            |app: &Rc<App>, ui: &AppWindow, v: slint::SharedString| {
                app.block_ip(ui, v.as_str())
            }
        );
        on!(
            on_unblock_ip,
            |app: &Rc<App>, ui: &AppWindow, v: slint::SharedString| {
                app.unblock_ip(ui, v.as_str())
            }
        );
        on!(on_toggle_lockout, |app: &Rc<App>,
                                ui: &AppWindow,
                                v: bool| {
            app.toggle_lockout(ui, v)
        });

        on0!(on_clear_scope, |app: &Rc<App>, ui: &AppWindow| app
            .clear_ip_scope(ui));
        on0!(on_unblock_all, |app: &Rc<App>, ui: &AppWindow| app
            .unblock_all(ui));
        on0!(on_auto_block, |app: &Rc<App>, ui: &AppWindow| app
            .auto_block(ui));
        on0!(on_refresh, |app: &Rc<App>, ui: &AppWindow| app
            .refresh_security(ui));

        self.refresh_security(ui);
    }

    /// Đọc lại toàn bộ trạng thái của tab.
    pub fn refresh_security(&self, ui: &AppWindow) {
        let g = ui.global::<Security>();

        g.set_scope_active(ipscope::is_active());
        g.set_scope_summary(ipscope::summary().into());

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

    /// Áp whitelist: chỉ các IP trong danh sách kết nối được RDP.
    fn set_ip_scope(&self, ui: &AppWindow, input: &str) {
        if self.busy(ui) {
            return;
        }
        // Kiểm tra danh sách NGAY trên luồng giao diện: một địa chỉ gõ sai
        // phải được báo trước hộp xác nhận, không để người dùng đồng ý một
        // việc sẽ thất bại — hoặc tệ hơn, thành công với danh sách thiếu.
        let list = match ipscope::parse(input) {
            Ok(l) => l,
            Err(e) => return self.reject(ui, "Giới hạn IP kết nối RDP", &e.to_string()),
        };

        let shown = list.join(", ");
        let ui_weak = ui.as_weak();
        let applied = list.clone();
        self.ask(
            ui,
            "Giới hạn IP kết nối RDP",
            &format!(
                "Chỉ cho {} địa chỉ sau kết nối RDP?\n\n{shown}\n\n\
                 Mọi địa chỉ khác sẽ bị tường lửa chặn. Nếu địa chỉ bạn đang \
                 kết nối từ đó không nằm trong danh sách, bạn sẽ mất đường vào \
                 máy chủ và chỉ vào lại được qua console của nhà cung cấp VPS.",
                list.len()
            ),
            "Áp dụng giới hạn",
            PendingJob {
                id: "set-ip-scope",
                label: "Giới hạn IP kết nối RDP".to_string(),
                running: "Đang áp giới hạn IP cho cổng RDP…".to_string(),
                refresh: Refresh::Security,
                job: Box::new(move || {
                    let result = ipscope::set(&applied);
                    let ok = result.is_ok();
                    let outcome =
                        Outcome::from_result(Category::Security, "Giới hạn IP kết nối RDP", result);
                    if ok {
                        // Danh sách đang áp dụng đã hiện ở dòng trạng thái
                        // của thẻ; để lại trong ô nhập chỉ gây nhầm là chưa
                        // áp dụng.
                        let w = ui_weak.clone();
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(ui) = w.upgrade() {
                                ui.global::<Security>().set_scope_input("".into());
                            }
                        });
                    }
                    outcome
                }),
            },
        );
    }

    /// Bỏ giới hạn, mở cổng RDP cho mọi IP.
    ///
    /// Không hỏi lại: đây là đường QUAY VỀ trạng thái mở, nên nó phải chạy
    /// được nhanh và không vướng gì. Người dùng bấm nó khi đang lo mất đường
    /// vào máy, không phải lúc để thêm một hộp thoại.
    fn clear_ip_scope(&self, ui: &AppWindow) {
        if self.busy(ui) {
            return;
        }
        self.begin(ui, "clear-ip-scope", "Đang mở cổng RDP cho mọi IP…");
        self.spawn(Refresh::Security, || {
            Outcome::from_result(
                Category::Security,
                "Mở cổng RDP cho mọi IP",
                ipscope::clear(),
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
    ///
    /// Không ghi vào nhật ký kiểm toán: gõ nhầm một ký tự không phải sự kiện
    /// bảo mật, và nhật ký đầy lỗi chính tả thì không còn đọc được nữa.
    /// `login.rs` từ chối theo đúng cách này.
    fn reject(&self, ui: &AppWindow, label: &str, reason: &str) {
        ui.global::<Shell>()
            .set_status_text(format!("{label} thất bại — {reason}.").into());
    }
}
