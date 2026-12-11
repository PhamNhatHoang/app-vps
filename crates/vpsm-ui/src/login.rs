//! Tab "Tài khoản & RDP": tài khoản Windows và cổng kết nối.
//!
//! Ba thao tác trên tab này — đổi tên đăng nhập, đổi mật khẩu, đổi cổng RDP —
//! đều có thể cắt đường vào máy chủ của chính người dùng, nên cả ba đi qua
//! hộp xác nhận nhắc lại đúng giá trị vừa nhập.
//!
//! Mật khẩu đi một đường thẳng: ô nhập → tham số của `account::set_password`
//! → Win32. Nó không được ghi vào nhật ký kiểm toán, không vào câu trạng
//! thái, không vào tệp nào. Hai ô nhập được xóa ngay sau khi bấm, kể cả khi
//! thao tác thất bại.

use crate::job::Refresh;
use crate::state::{App, PendingJob};
use crate::{AccountRow, AppWindow, Login, Shell};
use slint::{ComponentHandle, ModelRc, VecModel};
use std::rc::Rc;
use vpsm_core::audit::Category;
use vpsm_core::ops::{account, rdp, Outcome};

impl App {
    pub fn install_login(self: &Rc<Self>, ui: &AppWindow) {
        let g = ui.global::<Login>();

        {
            let ui_weak = ui.as_weak();
            g.on_select(move |name| {
                if let Some(ui) = ui_weak.upgrade() {
                    let g = ui.global::<Login>();
                    g.set_selected(name);
                    // Đổi tài khoản là đổi hẳn ngữ cảnh: giá trị gõ cho tài
                    // khoản trước không được dùng lại cho tài khoản sau.
                    g.set_rename_input("".into());
                    clear_password(&ui);
                }
            });
        }

        macro_rules! on {
            ($setter:ident, $body:expr) => {{
                let app = self.clone();
                let ui_weak = ui.as_weak();
                #[allow(clippy::redundant_closure_call)]
                g.$setter(move |a| {
                    if let Some(ui) = ui_weak.upgrade() {
                        ($body)(&app, &ui, a);
                    }
                });
            }};
        }

        on!(
            on_set_port,
            |app: &Rc<App>, ui: &AppWindow, v: slint::SharedString| {
                app.set_rdp_port(ui, v.as_str())
            }
        );

        {
            let app = self.clone();
            let ui_weak = ui.as_weak();
            g.on_rename(move |user, new_name| {
                if let Some(ui) = ui_weak.upgrade() {
                    app.rename_account(&ui, user.as_str(), new_name.as_str());
                }
            });
        }
        {
            let app = self.clone();
            let ui_weak = ui.as_weak();
            g.on_set_password(move |user, pw, confirm| {
                if let Some(ui) = ui_weak.upgrade() {
                    app.set_account_password(&ui, user.as_str(), pw.as_str(), confirm.as_str());
                }
            });
        }
        {
            let app = self.clone();
            let ui_weak = ui.as_weak();
            g.on_reopen_firewall(move || {
                if let Some(ui) = ui_weak.upgrade() {
                    app.reopen_firewall(&ui);
                }
            });
        }
        {
            let app = self.clone();
            let ui_weak = ui.as_weak();
            g.on_refresh(move || {
                if let Some(ui) = ui_weak.upgrade() {
                    app.refresh_login(&ui);
                }
            });
        }

        self.refresh_login(ui);
    }

    /// Đọc lại danh sách tài khoản và trạng thái RDP.
    pub fn refresh_login(&self, ui: &AppWindow) {
        let g = ui.global::<Login>();

        let accounts = account::list().unwrap_or_default();
        let rows: Vec<AccountRow> = accounts
            .iter()
            .map(|a| AccountRow {
                name: a.name.as_str().into(),
                role: a.role_label().into(),
                state: if a.disabled {
                    "Đã tắt"
                } else {
                    "Đang bật"
                }
                .into(),
                current: a.current,
            })
            .collect();

        // Giữ lựa chọn cũ nếu tài khoản đó còn; nếu không, chọn tài khoản
        // đang dùng. Để trống thì mọi nút đều mờ và trang trông như hỏng.
        let selected = g.get_selected();
        let still_there = accounts
            .iter()
            .any(|a| a.name.as_str() == selected.as_str());
        if !still_there {
            let fallback = accounts
                .iter()
                .find(|a| a.current)
                .or_else(|| accounts.first())
                .map(|a| a.name.clone())
                .unwrap_or_default();
            g.set_selected(fallback.into());
        }

        g.set_accounts(ModelRc::from(Rc::new(VecModel::from(rows))));

        let status = rdp::status();
        g.set_rdp_port(status.port as i32);
        g.set_rdp_enabled(status.enabled);
    }

    // --- Thao tác ---

    fn rename_account(&self, ui: &AppWindow, user: &str, new_name: &str) {
        if self.busy(ui) || user.is_empty() {
            return;
        }
        // Kiểm tra tên NGAY trên luồng giao diện: lỗi nhập liệu phải hiện ra
        // trước hộp xác nhận, không để người dùng đồng ý một việc sẽ thất bại.
        let new_name = match account::validate_username(new_name) {
            Ok(n) => n,
            Err(e) => return self.reject_login(ui, "Đổi tên đăng nhập", &e.to_string()),
        };

        let is_current = self.is_current_account(ui, user);
        let note = if is_current {
            "\n\nĐây là tài khoản bạn đang dùng. Lần đăng nhập RDP tới phải gõ tên mới."
        } else {
            ""
        };

        let old = user.to_string();
        let target = new_name.clone();
        let ui_weak = ui.as_weak();
        self.ask(
            ui,
            "Đổi tên đăng nhập",
            &format!("Đổi tên tài khoản '{old}' thành '{new_name}'?{note}"),
            "Đổi tên",
            PendingJob {
                id: "rename-account",
                label: "Đổi tên đăng nhập".to_string(),
                running: format!("Đang đổi tên {old} → {new_name}…"),
                refresh: Refresh::Login,
                job: Box::new(move || {
                    let result = account::rename(&old, &target);
                    let ok = result.is_ok();
                    let outcome =
                        Outcome::from_result(Category::Security, "Đổi tên đăng nhập", result);
                    if ok {
                        // Tên cũ không còn tồn tại; chuyển lựa chọn sang tên
                        // mới để hai ô nhập bên dưới không trỏ vào hư không.
                        let w = ui_weak.clone();
                        let picked = target.clone();
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(ui) = w.upgrade() {
                                let g = ui.global::<Login>();
                                g.set_selected(picked.into());
                                g.set_rename_input("".into());
                            }
                        });
                    }
                    outcome
                }),
            },
        );
    }

    fn set_account_password(&self, ui: &AppWindow, user: &str, pw: &str, confirm: &str) {
        if self.busy(ui) || user.is_empty() {
            return;
        }

        if pw.is_empty() {
            return self.reject_login(ui, "Đặt mật khẩu", "Mật khẩu không được để trống");
        }
        if pw != confirm {
            // Không xóa ô ở đây: người dùng cần thấy lại để sửa.
            return self.reject_login(ui, "Đặt mật khẩu", "Hai ô mật khẩu chưa khớp");
        }

        let is_current = self.is_current_account(ui, user);
        let note = if is_current {
            "\n\nĐây là tài khoản bạn đang dùng. Hãy chắc chắn bạn nhớ mật khẩu mới trước khi đóng phiên RDP hiện tại."
        } else {
            ""
        };

        let target = user.to_string();
        let secret = pw.to_string();
        self.ask(
            ui,
            "Đặt mật khẩu mới",
            &format!("Đặt mật khẩu mới cho tài khoản '{target}'?{note}"),
            "Đặt mật khẩu",
            PendingJob {
                id: "set-password",
                label: "Đặt mật khẩu".to_string(),
                running: format!("Đang đặt mật khẩu cho {target}…"),
                refresh: Refresh::Login,
                job: Box::new(move || {
                    Outcome::from_result(
                        Category::Security,
                        "Đặt mật khẩu",
                        account::set_password(&target, &secret),
                    )
                }),
            },
        );

        // Xóa hai ô ngay khi đã chuyển mật khẩu vào việc đang chờ, không đợi
        // kết quả. Nếu người dùng bấm Hủy thì mật khẩu cũng không nằm lại
        // trên màn hình — và họ gõ lại là xong.
        clear_password(ui);
    }

    fn set_rdp_port(&self, ui: &AppWindow, input: &str) {
        if self.busy(ui) {
            return;
        }
        let port = match rdp::validate_port(input) {
            Ok(p) => p,
            Err(e) => return self.reject_login(ui, "Đổi cổng RDP", &e.to_string()),
        };

        let current = rdp::status().port;
        let ui_weak = ui.as_weak();
        self.ask(
            ui,
            "Đổi cổng RDP",
            &format!(
                "Đổi cổng Remote Desktop từ {current} sang {port}?\n\n\
                 Cổng mới chỉ có hiệu lực sau khi khởi động lại máy chủ. \
                 Lần kết nối sau phải gõ địa-chỉ:{port}."
            ),
            "Đổi cổng",
            PendingJob {
                id: "set-rdp-port",
                label: "Đổi cổng RDP".to_string(),
                running: "Đang đổi cổng RDP…".to_string(),
                refresh: Refresh::Login,
                job: Box::new(move || {
                    let result = rdp::set_port(port);
                    let ok = result.is_ok();
                    let outcome = Outcome::from_result(Category::Security, "Đổi cổng RDP", result);
                    if ok {
                        // Xóa ô nhập khi đã đổi xong, để con số còn lại trên
                        // màn hình không bị hiểu nhầm là cổng đang dùng.
                        let w = ui_weak.clone();
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(ui) = w.upgrade() {
                                ui.global::<Login>().set_port_input("".into());
                            }
                        });
                    }
                    outcome
                }),
            },
        );
    }

    fn reopen_firewall(&self, ui: &AppWindow) {
        if self.busy(ui) {
            return;
        }
        self.begin(ui, "reopen-firewall", "Đang mở lại quy tắc tường lửa…");
        self.spawn(Refresh::Login, || {
            Outcome::from_result(
                Category::Network,
                "Mở lại tường lửa RDP",
                rdp::reopen_firewall(),
            )
        });
    }

    /// Tài khoản này có phải tài khoản đang chạy chương trình không.
    fn is_current_account(&self, ui: &AppWindow, name: &str) -> bool {
        use slint::Model;
        ui.global::<Login>()
            .get_accounts()
            .iter()
            .any(|a| a.current && a.name.as_str() == name)
    }

    /// Từ chối một thao tác vì dữ liệu nhập sai, không khóa giao diện.
    fn reject_login(&self, ui: &AppWindow, label: &str, reason: &str) {
        let shell = ui.global::<Shell>();
        shell.set_status_text(format!("{label} thất bại — {reason}.").into());
    }
}

/// Xóa cả hai ô mật khẩu.
fn clear_password(ui: &AppWindow) {
    let g = ui.global::<Login>();
    g.set_password_input("".into());
    g.set_password_confirm("".into());
}
