//! Lớp kết nối giữa `vpsm-core` và giao diện Slint.
//!
//! Giao diện không bao giờ gọi thẳng Win32: mọi dữ liệu đi qua đây, và mọi
//! thao tác người dùng đều được ghi vào nhật ký kiểm toán.

use crate::actions::{self, Action};
use crate::format;
use crate::{ActivityItem, AppWindow, InfoRow};
use crossbeam_channel::{Receiver, Sender};
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Duration;
use vpsm_core::audit::{AuditLog, Category};
use vpsm_core::metrics::{self, cpu::CpuSampler};
use vpsm_core::ops::Outcome;
use vpsm_core::server::{self, ServerInfo};
use vpsm_core::settings::Settings;

/// Ngưỡng cảnh báo RAM — trên mức này thẻ chuyển đỏ và hiện nhãn "Cao".
const RAM_WARN_PERCENT: u32 = 85;

/// Vị trí các dòng thay đổi theo thời gian trong bảng Server.
const ROW_UPTIME: usize = 4;
const ROW_SYSTIME: usize = 6;

pub const RAM_INTERVALS: &[(&str, u64)] = &[
    ("Tắt", 0),
    ("30 giây", 30),
    ("1 phút", 60),
    ("5 phút", 300),
    ("15 phút", 900),
    ("30 phút", 1800),
    ("60 phút", 3600),
];

pub struct App {
    sampler: RefCell<CpuSampler>,
    audit: RefCell<AuditLog>,
    server: RefCell<ServerInfo>,
    settings: RefCell<Settings>,
    server_rows: RefCell<Option<Rc<VecModel<InfoRow>>>>,
    activities: RefCell<Option<Rc<VecModel<ActivityItem>>>>,
    activities_dirty: Cell<bool>,

    /// Luồng nền gửi kết quả về đây; luồng giao diện lấy ra ở mỗi nhịp đồng
    /// hồ. Không dùng `invoke_from_event_loop` vì kết quả còn phải ghi vào
    /// nhật ký — thứ chỉ luồng giao diện được chạm tới.
    outcome_tx: Sender<Outcome>,
    outcome_rx: Receiver<Outcome>,

    /// Thao tác đang chờ người dùng xác nhận.
    pending: RefCell<Option<&'static Action>>,
    /// Hẹn giờ tự dọn RAM. Giữ lại để dừng được khi đổi chu kỳ.
    auto_ram: RefCell<slint::Timer>,
}

impl App {
    pub fn new() -> Self {
        let _ = vpsm_core::paths::ensure_dirs();
        let (outcome_tx, outcome_rx) = crossbeam_channel::unbounded();
        Self {
            sampler: RefCell::new(CpuSampler::new()),
            audit: RefCell::new(AuditLog::load()),
            server: RefCell::new(server::collect().unwrap_or_default()),
            settings: RefCell::new(Settings::load()),
            server_rows: RefCell::new(None),
            activities: RefCell::new(None),
            activities_dirty: Cell::new(true),
            outcome_tx,
            outcome_rx,
            pending: RefCell::new(None),
            auto_ram: RefCell::new(slint::Timer::default()),
        }
    }

    /// Gắn dữ liệu tĩnh và các callback vào cửa sổ.
    pub fn install(self: &Rc<Self>, ui: &AppWindow) {
        let info = self.server.borrow().clone();

        ui.set_page_title("Tổng quan".into());
        ui.set_page_subtitle(format!("{} · {}", info.hostname, info.os_name).into());
        ui.set_footer_user(format!("{} · RDP {}", info.username, info.rdp_port).into());
        ui.set_disk_label(
            format!(
                "Ổ ĐĨA {}",
                vpsm_core::metrics::disk::system_drive().trim_end_matches('\\')
            )
            .into(),
        );

        // Bảng Server: dựng một lần, sau đó chỉ cập nhật đúng ô thay đổi.
        let rows: Vec<InfoRow> = vec![
            row("Hostname", &info.hostname),
            row("OS", &info.os_name),
            row("User", &info.username),
            row("RDP port", &info.rdp_port.to_string()),
            row("Uptime", &info.uptime_text()),
            row("Time zone", &info.timezone),
            row("System time", &info.system_time.hms()),
        ];
        let rows = Rc::new(VecModel::from(rows));
        ui.set_server_rows(ModelRc::from(rows.clone()));
        *self.server_rows.borrow_mut() = Some(rows);

        // Danh sách chu kỳ tự dọn RAM, và khôi phục lựa chọn đã lưu.
        let intervals: Vec<SharedString> = RAM_INTERVALS
            .iter()
            .map(|(label, _)| SharedString::from(*label))
            .collect();
        ui.set_ram_intervals(ModelRc::from(Rc::new(VecModel::from(intervals))));

        let saved_secs = self.settings.borrow().ram_auto_clean_secs;
        let saved_index = RAM_INTERVALS
            .iter()
            .position(|(_, secs)| *secs == saved_secs)
            .unwrap_or(0);
        ui.set_ram_interval_index(saved_index as i32);
        self.apply_ram_interval(ui, saved_index, false);

        let activities = Rc::new(VecModel::from(Vec::<ActivityItem>::new()));
        ui.set_activities(ModelRc::from(activities.clone()));
        *self.activities.borrow_mut() = Some(activities);

        self.audit
            .borrow_mut()
            .success(Category::System, "Khởi động VPS Manager");
        self.activities_dirty.set(true);

        // Nói rõ ngay từ đầu nếu thiếu quyền, thay vì để người dùng phát hiện
        // khi bấm nút và nhận lỗi.
        if !vpsm_core::privilege::is_elevated() {
            ui.set_status_text(
                "Đang chạy không có quyền Administrator — một số thao tác sẽ bị từ chối.".into(),
            );
        }

        // --- Callback ---
        {
            let app = self.clone();
            let ui_weak = ui.as_weak();
            ui.on_action(move |name| {
                if let Some(ui) = ui_weak.upgrade() {
                    app.handle_action(&ui, name.as_str());
                }
            });
        }
        {
            let app = self.clone();
            let ui_weak = ui.as_weak();
            ui.on_ram_interval_changed(move |index| {
                if let Some(ui) = ui_weak.upgrade() {
                    app.handle_ram_interval(&ui, index);
                }
            });
        }
        {
            let app = self.clone();
            let ui_weak = ui.as_weak();
            ui.on_confirm_accepted(move || {
                if let Some(ui) = ui_weak.upgrade() {
                    app.handle_confirm(&ui, true);
                }
            });
        }
        {
            let app = self.clone();
            let ui_weak = ui.as_weak();
            ui.on_confirm_dismissed(move || {
                if let Some(ui) = ui_weak.upgrade() {
                    app.handle_confirm(&ui, false);
                }
            });
        }
        {
            let ui_weak = ui.as_weak();
            ui.on_nav_changed(move |index| {
                if let Some(ui) = ui_weak.upgrade() {
                    let (title, subtitle) = page_header(index);
                    ui.set_page_title(title.into());
                    if index != 0 {
                        ui.set_page_subtitle(subtitle.into());
                    }
                }
            });
        }

        self.refresh(ui);
    }

    /// Cập nhật số liệu theo nhịp đồng hồ.
    pub fn refresh(&self, ui: &AppWindow) {
        if let Ok(snap) = metrics::collect(&mut self.sampler.borrow_mut()) {
            ui.set_cpu_value(format::percent1(snap.cpu_percent).into());
            ui.set_cpu_ratio(snap.cpu_percent / 100.0);

            let ram = snap.memory.load_percent;
            ui.set_ram_value(format::percent0(ram as f32).into());
            ui.set_ram_ratio(ram as f32 / 100.0);
            ui.set_ram_caption(format::free_gb(snap.memory.avail_gb()).into());
            ui.set_ram_high(ram >= RAM_WARN_PERCENT);

            ui.set_disk_value(format::percent0(snap.disk.used_percent).into());
            ui.set_disk_ratio(snap.disk.used_percent / 100.0);
            ui.set_disk_caption(format::free_gb(snap.disk.free_gb()).into());
        }

        // Đồng hồ và uptime
        let now = vpsm_core::time::LocalTime::now();
        let uptime = server::uptime_secs();
        ui.set_clock(now.hms().into());

        if let Some(rows) = self.server_rows.borrow().as_ref() {
            let mut info = self.server.borrow_mut();
            info.uptime_secs = uptime;
            info.system_time = now;
            rows.set_row_data(ROW_UPTIME, row("Uptime", &info.uptime_text()));
            rows.set_row_data(ROW_SYSTIME, row("System time", &now.hms()));
        }

        self.drain_outcomes(ui);

        if self.activities_dirty.replace(false) {
            self.rebuild_activities();
        }
    }

    fn rebuild_activities(&self) {
        let Some(model) = self.activities.borrow().clone() else {
            return;
        };
        let now = vpsm_core::time::LocalTime::now();
        let items: Vec<ActivityItem> = self
            .audit
            .borrow()
            .recent(40)
            .into_iter()
            .map(|e| ActivityItem {
                message: e.message.into(),
                category: e.category.label().into(),
                time: e.at.feed_label(&now).into(),
                color: parse_color(if e.ok { e.category.color() } else { "#EF4444" }),
            })
            .collect();
        model.set_vec(items);
    }

    // --- Thao tác ---

    fn handle_action(&self, ui: &AppWindow, name: &str) {
        let Some(action) = actions::find(name) else {
            ui.set_status_text(format!("Thao tác không xác định: {name}").into());
            return;
        };

        // Một thao tác tại một thời điểm. Nút bấm đã bị khóa khi đang bận,
        // nhưng chu kỳ tự dọn RAM cũng gọi vào đây nên vẫn phải chặn ở đây.
        if !ui.get_busy_action().is_empty() {
            return;
        }

        match &action.confirm {
            Some(confirm) => {
                *self.pending.borrow_mut() = Some(action);
                ui.set_confirm_title(confirm.title.into());
                ui.set_confirm_message(confirm.message.into());
                ui.set_confirm_label(confirm.button.into());
                ui.set_confirm_open(true);
            }
            None => self.start(ui, action),
        }
    }

    fn handle_confirm(&self, ui: &AppWindow, accepted: bool) {
        ui.set_confirm_open(false);
        let Some(action) = self.pending.borrow_mut().take() else {
            return;
        };
        if accepted {
            self.start(ui, action);
        } else {
            ui.set_status_text(format!("Đã hủy: {}.", action.label).into());
        }
    }

    /// Bắt đầu chạy một thao tác đã được quyết định.
    fn start(&self, ui: &AppWindow, action: &'static Action) {
        ui.set_busy_action(action.id.into());
        ui.set_status_text(action.running.into());

        if action.background {
            // Thao tác chậm: đẩy sang luồng nền để cửa sổ không đứng hình.
            // Luồng này chỉ gọi hàm lõi và gửi kết quả qua kênh — không chạm
            // tới bất kỳ đối tượng Slint nào.
            let tx = self.outcome_tx.clone();
            std::thread::spawn(move || {
                let outcome = actions::run(action);
                let _ = tx.send(outcome);
            });
        } else {
            // Thao tác nhanh: chạy thẳng, kết quả có ngay trong nhịp này.
            self.finish(ui, actions::run(action));
        }
    }

    /// Ghi nhận kết quả một thao tác và mở khóa giao diện.
    fn finish(&self, ui: &AppWindow, outcome: Outcome) {
        ui.set_busy_action("".into());
        ui.set_status_text(capitalize(&outcome.message).into());
        self.audit
            .borrow_mut()
            .push(outcome.category, outcome.message, outcome.ok);
        self.activities_dirty.set(true);
        // Nhật ký kiểm toán chỉ có giá trị nếu nó còn lại sau khi máy tắt đột
        // ngột — mà "Khởi động lại" thì làm đúng việc đó.
        self.audit.borrow().save_reporting();
    }

    /// Lấy kết quả các thao tác nền đã xong.
    fn drain_outcomes(&self, ui: &AppWindow) {
        while let Ok(outcome) = self.outcome_rx.try_recv() {
            self.finish(ui, outcome);
        }
    }

    // --- Tự dọn RAM ---

    fn handle_ram_interval(self: &Rc<Self>, ui: &AppWindow, index: i32) {
        let idx = (index.max(0) as usize).min(RAM_INTERVALS.len() - 1);
        self.apply_ram_interval(ui, idx, true);
    }

    /// Đặt lại chu kỳ tự dọn RAM.
    ///
    /// `announce` tắt khi khôi phục lựa chọn lúc khởi động: người dùng không
    /// vừa làm gì cả nên không có gì để ghi vào nhật ký.
    fn apply_ram_interval(self: &Rc<Self>, ui: &AppWindow, index: usize, announce: bool) {
        let (label, secs) = RAM_INTERVALS[index];

        self.auto_ram.borrow().stop();
        if secs > 0 {
            let app = self.clone();
            let ui_weak = ui.as_weak();
            self.auto_ram.borrow().start(
                slint::TimerMode::Repeated,
                Duration::from_secs(secs),
                move || {
                    if let Some(ui) = ui_weak.upgrade() {
                        app.handle_action(&ui, "optimize-ram");
                    }
                },
            );
        }

        self.settings.borrow_mut().ram_auto_clean_secs = secs;

        if !announce {
            return;
        }

        self.settings.borrow().save_reporting();
        let message = if secs == 0 {
            "Tắt tự động dọn RAM".to_string()
        } else {
            format!("Đặt tự động dọn RAM mỗi {label}")
        };
        ui.set_status_text(format!("{message}.").into());
        self.audit.borrow_mut().success(Category::System, message);
        self.activities_dirty.set(true);
    }

    pub fn shutdown(&self) {
        self.audit.borrow().save_reporting();
        self.settings.borrow().save_reporting();
    }
}

/// Viết hoa chữ đầu câu cho thanh trạng thái.
///
/// Câu trong nhật ký bắt đầu bằng tên thao tác nên đã đúng dạng, nhưng câu
/// ghép từ lõi thì không — xử lý theo ký tự UTF-8, không theo byte.
fn capitalize(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    }
}

fn row(key: &str, value: &str) -> InfoRow {
    InfoRow {
        key: key.into(),
        value: value.into(),
    }
}

fn page_header(index: i32) -> (&'static str, &'static str) {
    match index {
        0 => ("Tổng quan", ""),
        1 => ("Tối ưu", "Tinh chỉnh Windows cho VPS cấu hình thấp"),
        2 => ("Bảo mật & RDP", "Cổng kết nối, tài khoản và chống dò mật khẩu"),
        3 => ("Tiện ích", "Cài đặt nhanh các phần mềm thường dùng"),
        4 => ("NRO Teamobi", "Tải công cụ hỗ trợ"),
        5 => ("NRO Băng", "Tải công cụ hỗ trợ"),
        _ => ("Tổng quan", ""),
    }
}

/// Chuyển `#RRGGBB` sang brush của Slint.
fn parse_color(hex: &str) -> slint::Brush {
    let h = hex.trim_start_matches('#');
    let v = u32::from_str_radix(h, 16).unwrap_or(0x64748B);
    slint::Brush::SolidColor(slint::Color::from_rgb_u8(
        ((v >> 16) & 0xFF) as u8,
        ((v >> 8) & 0xFF) as u8,
        (v & 0xFF) as u8,
    ))
}
