//! Lớp kết nối giữa `vpsm-core` và giao diện Slint.
//!
//! Giao diện không bao giờ gọi thẳng Win32: mọi dữ liệu đi qua đây, và mọi
//! thao tác người dùng đều được ghi vào nhật ký kiểm toán.
//!
//! Tệp này giữ khung cửa sổ và tab Tổng quan; mỗi tab còn lại có một tệp
//! riêng cài đặt global của nó (`tuning.rs`, `login.rs`, `security.rs`,
//! `tools.rs`).

use crate::actions::{self, Action};
use crate::format;
use crate::job::{self, Msg, Refresh};
use crate::{ActivityItem, AppWindow, InfoRow, Metrics, Shell, ToolRow};
use crossbeam_channel::{Receiver, Sender};
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Duration;
use vpsm_core::audit::{AuditLog, Category};
use vpsm_core::blocklist::BlockList;
use vpsm_core::catalog::Catalog;
use vpsm_core::metrics::{self, cpu::CpuSampler};
use vpsm_core::ops::Outcome;
use vpsm_core::server::{self, ServerInfo};
use vpsm_core::settings::Settings;

/// Ngưỡng cảnh báo RAM — trên mức này thẻ chuyển đỏ và hiện nhãn "Cao".
const RAM_WARN_PERCENT: u32 = 85;

/// Vị trí các dòng thay đổi theo thời gian trong bảng Server.
const ROW_UPTIME: usize = 4;
const ROW_SYSTIME: usize = 6;

/// Các chu kỳ tự dọn RAM chọn được.
///
/// Không có mốc dưới 15 phút, và đó là chủ ý. `EmptyWorkingSet` đẩy trang
/// nhớ của tiến trình ra pagefile; trang nào còn cần thì ngay sau đó bị đọc
/// ngược lại từ ổ đĩa. Chạy vài phút một lần biến thao tác "giải phóng RAM"
/// thành một vòng ghi-đọc ổ đĩa liên tục — máy hiện RAM trống nhiều hơn
/// nhưng chạy chậm đi. Mốc thưa thì dọn được phần thật sự nguội.
pub const RAM_INTERVALS: &[(&str, u64)] = &[
    ("Tắt", 0),
    ("15 phút", 900),
    ("30 phút", 1800),
    ("1 giờ", 3600),
    ("3 giờ", 3 * 3600),
    ("6 giờ", 6 * 3600),
];

pub struct App {
    sampler: RefCell<CpuSampler>,
    pub audit: RefCell<AuditLog>,
    server: RefCell<ServerInfo>,
    pub settings: RefCell<Settings>,
    pub blocklist: RefCell<BlockList>,
    pub catalog: Catalog,

    server_rows: RefCell<Option<Rc<VecModel<InfoRow>>>>,
    activities: RefCell<Option<Rc<VecModel<ActivityItem>>>>,
    pub activities_dirty: Cell<bool>,
    /// Ba danh sách tải: tiện ích, NRO Teamobi, NRO Băng.
    pub tool_models: RefCell<Vec<Rc<VecModel<ToolRow>>>>,
    /// Trình cài đặt đã tải về, theo id mục. Nút "Cài đặt" chạy đúng tệp này.
    pub installers: RefCell<std::collections::HashMap<String, std::path::PathBuf>>,

    /// Luồng nền gửi kết quả về đây; luồng giao diện lấy ra khi được đánh
    /// thức, và một lần nữa ở mỗi nhịp đồng hồ cho chắc.
    pub tx: Sender<Msg>,
    rx: Receiver<Msg>,
    /// Giữ `Weak` để luồng nền đánh thức được luồng giao diện.
    pub weak: RefCell<Option<slint::Weak<AppWindow>>>,

    /// Việc đang chờ người dùng xác nhận.
    pending: RefCell<Option<Pending>>,
    /// Hẹn giờ tự dọn RAM. Giữ lại để dừng được khi đổi chu kỳ.
    auto_ram: RefCell<slint::Timer>,
    /// Hẹn giờ quét nhật ký và chặn IP dò mật khẩu.
    pub auto_block: RefCell<slint::Timer>,
    /// Hỏi lại trạng thái dịch vụ nền: nó là tiến trình khác, không có sự kiện
    /// nào báo cho giao diện biết nó vừa làm gì.
    pub gate_timer: RefCell<slint::Timer>,
}

/// Việc đang chờ hộp xác nhận.
enum Pending {
    /// Một nút trong danh mục [`actions`], biết trước lúc biên dịch.
    Action(&'static Action),
    /// Việc dựng tại chỗ từ dữ liệu người dùng vừa nhập — đổi tên tài khoản,
    /// đặt mật khẩu, áp whitelist IP. Những việc này không mô tả trước được
    /// vì câu hỏi xác nhận phải nhắc lại đúng giá trị người dùng vừa gõ.
    Job(PendingJob),
}

/// Một việc chờ xác nhận, kèm đủ thứ để chạy nó sau khi người dùng đồng ý.
pub struct PendingJob {
    /// Khóa giao diện dưới tên này trong lúc chạy.
    pub id: &'static str,
    /// Tên thao tác, dùng cho câu "Đã hủy: …".
    pub label: String,
    /// Câu hiện trên thanh trạng thái trong lúc chạy.
    pub running: String,
    pub refresh: Refresh,
    /// Chạy trên luồng nền, nên không chạm được vào Slint.
    pub job: Box<dyn FnOnce() -> Outcome + Send>,
}

impl App {
    pub fn new() -> Self {
        let _ = vpsm_core::paths::ensure_dirs();
        let (tx, rx) = crossbeam_channel::unbounded();
        Self {
            sampler: RefCell::new(CpuSampler::new()),
            audit: RefCell::new(AuditLog::load()),
            server: RefCell::new(server::collect().unwrap_or_default()),
            settings: RefCell::new(Settings::load()),
            blocklist: RefCell::new(BlockList::load()),
            catalog: Catalog::load(),
            server_rows: RefCell::new(None),
            activities: RefCell::new(None),
            activities_dirty: Cell::new(true),
            tool_models: RefCell::new(Vec::new()),
            installers: RefCell::new(std::collections::HashMap::new()),
            tx,
            rx,
            weak: RefCell::new(None),
            pending: RefCell::new(None),
            auto_ram: RefCell::new(slint::Timer::default()),
            auto_block: RefCell::new(slint::Timer::default()),
            gate_timer: RefCell::new(slint::Timer::default()),
        }
    }

    /// Gắn dữ liệu tĩnh và các callback vào cửa sổ.
    pub fn install(self: &Rc<Self>, ui: &AppWindow) {
        *self.weak.borrow_mut() = Some(ui.as_weak());

        let info = self.server.borrow().clone();
        let metrics = ui.global::<Metrics>();
        let shell = ui.global::<Shell>();

        ui.set_page_title("Tổng quan".into());
        ui.set_page_subtitle(format!("{} · {}", info.hostname, info.os_name).into());
        ui.set_footer_user(format!("{} · RDP {}", info.username, info.rdp_port).into());
        metrics.set_disk_label(
            format!(
                "Ổ ĐĨA {}",
                vpsm_core::metrics::disk::system_drive().trim_end_matches('\\')
            )
            .into(),
        );

        let is_admin = vpsm_core::privilege::is_elevated();
        shell.set_is_admin(is_admin);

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
        metrics.set_server_rows(ModelRc::from(rows.clone()));
        *self.server_rows.borrow_mut() = Some(rows);

        // Danh sách chu kỳ tự dọn RAM, và khôi phục lựa chọn đã lưu.
        let intervals: Vec<SharedString> = RAM_INTERVALS
            .iter()
            .map(|(label, _)| SharedString::from(*label))
            .collect();
        metrics.set_ram_intervals(ModelRc::from(Rc::new(VecModel::from(intervals))));

        let saved_secs = self.settings.borrow().ram_auto_clean_secs;
        // Giá trị đã lưu không còn trong danh sách — ví dụ 30 giây, một mốc
        // từng có và đã bỏ — thì quay về "Tắt" chứ không giữ lại. Một chu kỳ
        // không chọn lại được ở giao diện mà vẫn chạy ngầm là thứ người dùng
        // không có cách nào tắt.
        let saved_index = RAM_INTERVALS
            .iter()
            .position(|(_, secs)| *secs == saved_secs)
            .unwrap_or(0);
        metrics.set_ram_interval_index(saved_index as i32);
        self.apply_ram_interval(ui, saved_index, false);

        let activities = Rc::new(VecModel::from(Vec::<ActivityItem>::new()));
        metrics.set_activities(ModelRc::from(activities.clone()));
        *self.activities.borrow_mut() = Some(activities);

        self.audit
            .borrow_mut()
            .success(Category::System, "Khởi động VPS Manager");
        self.activities_dirty.set(true);

        // Nói rõ ngay từ đầu nếu thiếu quyền, thay vì để người dùng phát hiện
        // khi bấm nút và nhận lỗi.
        if !is_admin {
            shell.set_status_text(
                "Đang chạy không có quyền Administrator — một số thao tác sẽ bị từ chối.".into(),
            );
        }

        // --- Callback khung cửa sổ ---
        {
            let app = self.clone();
            let ui_weak = ui.as_weak();
            shell.on_pump(move || {
                if let Some(ui) = ui_weak.upgrade() {
                    app.drain(&ui);
                }
            });
        }
        {
            let app = self.clone();
            let ui_weak = ui.as_weak();
            metrics.on_action(move |name| {
                if let Some(ui) = ui_weak.upgrade() {
                    app.handle_action(&ui, name.as_str());
                }
            });
        }
        {
            let app = self.clone();
            let ui_weak = ui.as_weak();
            metrics.on_ram_interval_changed(move |index| {
                if let Some(ui) = ui_weak.upgrade() {
                    app.handle_ram_interval(&ui, index);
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

        self.install_tuning(ui);
        self.install_login(ui);
        self.install_security(ui);
        self.install_gate(ui);
        self.install_tools(ui);

        self.refresh(ui);
    }

    /// Cập nhật số liệu theo nhịp đồng hồ.
    pub fn refresh(&self, ui: &AppWindow) {
        let m = ui.global::<Metrics>();

        if let Ok(snap) = metrics::collect(&mut self.sampler.borrow_mut()) {
            m.set_cpu_value(format::percent1(snap.cpu_percent).into());
            m.set_cpu_ratio(snap.cpu_percent / 100.0);

            let ram = snap.memory.load_percent;
            m.set_ram_value(format::percent0(ram as f32).into());
            m.set_ram_ratio(ram as f32 / 100.0);
            m.set_ram_caption(format::free_gb(snap.memory.avail_gb()).into());
            m.set_ram_high(ram >= RAM_WARN_PERCENT);

            m.set_disk_value(format::percent0(snap.disk.used_percent).into());
            m.set_disk_ratio(snap.disk.used_percent / 100.0);
            m.set_disk_caption(format::free_gb(snap.disk.free_gb()).into());
        }

        // Đồng hồ và uptime
        let now = vpsm_core::time::LocalTime::now();
        let uptime = server::uptime_secs();
        ui.global::<Shell>().set_clock(now.hms().into());

        if let Some(rows) = self.server_rows.borrow().as_ref() {
            let mut info = self.server.borrow_mut();
            info.uptime_secs = uptime;
            info.system_time = now;
            rows.set_row_data(ROW_UPTIME, row("Uptime", &info.uptime_text()));
            rows.set_row_data(ROW_SYSTIME, row("System time", &now.hms()));
        }

        self.drain(ui);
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

    // --- Thao tác nhanh ở tab Tổng quan ---

    fn handle_action(&self, ui: &AppWindow, name: &str) {
        let Some(action) = actions::find(name) else {
            ui.global::<Shell>()
                .set_status_text(format!("Thao tác không xác định: {name}").into());
            return;
        };

        // Một thao tác tại một thời điểm. Nút bấm đã bị khóa khi đang bận,
        // nhưng chu kỳ tự dọn RAM cũng gọi vào đây nên vẫn phải chặn ở đây.
        if self.busy(ui) {
            return;
        }

        match &action.confirm {
            Some(confirm) => {
                *self.pending.borrow_mut() = Some(Pending::Action(action));
                self.open_confirm(ui, confirm.title, confirm.message, confirm.button);
            }
            None => self.start(ui, action),
        }
    }

    /// Hỏi lại trước khi chạy một việc dựng từ dữ liệu người dùng vừa nhập.
    ///
    /// Dùng cho những thao tác có thể cắt đường vào máy chủ của chính người
    /// dùng — đổi tên tài khoản, đổi mật khẩu, giới hạn IP. Câu hỏi nhắc lại
    /// đúng giá trị vừa gõ, vì sai một ký tự ở đây là mất quyền truy cập.
    pub fn ask(&self, ui: &AppWindow, title: &str, message: &str, button: &str, job: PendingJob) {
        if self.busy(ui) {
            return;
        }
        *self.pending.borrow_mut() = Some(Pending::Job(job));
        self.open_confirm(ui, title, message, button);
    }

    fn open_confirm(&self, ui: &AppWindow, title: &str, message: &str, button: &str) {
        ui.set_confirm_title(title.into());
        ui.set_confirm_message(message.into());
        ui.set_confirm_label(button.into());
        ui.set_confirm_open(true);
    }

    fn handle_confirm(&self, ui: &AppWindow, accepted: bool) {
        ui.set_confirm_open(false);
        let Some(pending) = self.pending.borrow_mut().take() else {
            return;
        };

        match (pending, accepted) {
            (Pending::Action(action), true) => self.start(ui, action),
            (Pending::Action(action), false) => self.cancelled(ui, action.label),
            (Pending::Job(job), true) => {
                self.begin(ui, job.id, &job.running);
                let run = job.job;
                self.spawn(job.refresh, run);
            }
            (Pending::Job(job), false) => self.cancelled(ui, &job.label),
        }
    }

    fn cancelled(&self, ui: &AppWindow, label: &str) {
        ui.global::<Shell>()
            .set_status_text(format!("Đã hủy: {label}.").into());
    }

    fn start(&self, ui: &AppWindow, action: &'static Action) {
        self.begin(ui, action.id, action.running);
        if action.background {
            self.spawn(Refresh::None, move || actions::run(action));
        } else {
            self.finish(ui, actions::run(action), Refresh::None);
        }
    }

    // --- Hạ tầng dùng chung cho mọi tab ---

    pub fn busy(&self, ui: &AppWindow) -> bool {
        !ui.global::<Shell>().get_busy_action().is_empty()
    }

    /// Khóa giao diện và báo đang làm gì.
    pub fn begin(&self, ui: &AppWindow, id: &str, running: &str) {
        let shell = ui.global::<Shell>();
        shell.set_busy_action(id.into());
        shell.set_status_text(running.into());
    }

    /// Chạy một việc trên luồng nền.
    ///
    /// `f` chỉ được gọi vào `vpsm-core`; nó chạy ngoài luồng giao diện nên
    /// không có cách nào chạm tới Slint.
    pub fn spawn<F>(&self, refresh: Refresh, f: F)
    where
        F: FnOnce() -> Outcome + Send + 'static,
    {
        let tx = self.tx.clone();
        let Some(weak) = self.weak.borrow().clone() else {
            return;
        };
        std::thread::spawn(move || {
            let outcome = f();
            job::send(&tx, &weak, Msg::Done { outcome, refresh });
        });
    }

    /// Ghi nhận kết quả một thao tác và mở khóa giao diện.
    pub fn finish(&self, ui: &AppWindow, outcome: Outcome, refresh: Refresh) {
        let shell = ui.global::<Shell>();
        shell.set_busy_action("".into());
        shell.set_status_text(capitalize(&outcome.message).into());

        self.audit
            .borrow_mut()
            .push(outcome.category, outcome.message, outcome.ok);
        self.activities_dirty.set(true);
        // Nhật ký kiểm toán chỉ có giá trị nếu nó còn lại sau khi máy tắt đột
        // ngột — mà "Khởi động lại" thì làm đúng việc đó.
        self.audit.borrow().save_reporting();

        match refresh {
            Refresh::None => {}
            Refresh::Tuning => self.refresh_tuning(ui),
            Refresh::Login => self.refresh_login(ui),
            Refresh::Security => self.refresh_security(ui),
            Refresh::Gate => self.refresh_gate(ui),
            Refresh::Tool(_) => {}
        }
    }

    /// Lấy mọi tin nhắn luồng nền đã gửi.
    fn drain(&self, ui: &AppWindow) {
        while let Ok(msg) = self.rx.try_recv() {
            match msg {
                Msg::Done { outcome, refresh } => {
                    if let Refresh::Tool(id) = &refresh {
                        self.set_tool_status(ui, id, &outcome.message_tail(), false, 0.0);
                    }
                    self.finish(ui, outcome, refresh);
                }
                Msg::Progress {
                    tool_id,
                    label,
                    ratio,
                } => self.set_tool_status(ui, &tool_id, &label, true, ratio),
                Msg::Installable { tool_id, path } => self.set_tool_installer(ui, &tool_id, path),
            }
        }

        if self.activities_dirty.replace(false) {
            self.rebuild_activities();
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
        ui.global::<Shell>()
            .set_status_text(format!("{message}.").into());
        self.audit.borrow_mut().success(Category::System, message);
        self.activities_dirty.set(true);
    }

    pub fn shutdown(&self) {
        self.audit.borrow().save_reporting();
        self.settings.borrow().save_reporting();
        self.blocklist.borrow().save_reporting();
    }
}

/// Viết hoa chữ đầu câu cho thanh trạng thái.
///
/// Câu trong nhật ký bắt đầu bằng tên thao tác nên đã đúng dạng, nhưng câu
/// ghép từ lõi thì không — xử lý theo ký tự UTF-8, không theo byte.
pub fn capitalize(s: &str) -> String {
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
        2 => ("Đăng nhập & RDP", "Tài khoản Windows và cổng kết nối từ xa"),
        3 => ("Bảo mật", "Giới hạn IP, chặn IP và chống dò mật khẩu"),
        4 => ("Cổng gác", "Đóng cổng RDP, duyệt từng lần qua Telegram"),
        5 => ("Tiện ích", "Cài đặt nhanh các phần mềm thường dùng"),
        6 => ("NRO Teamobi", "Tải công cụ hỗ trợ"),
        7 => ("NRO Băng", "Tải công cụ hỗ trợ"),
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
