// Bản debug giữ console để xem log; bản release chạy không cửa sổ console.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod actions;
mod format;
mod gate;
mod job;
mod login;
mod security;
mod state;
mod tools;
mod tuning;

use anyhow::Result;
use slint::ComponentHandle;
use std::rc::Rc;
use std::time::Duration;

slint::include_modules!();

fn main() -> Result<()> {
    let ui = AppWindow::new()?;
    let app = Rc::new(state::App::new());

    app.install(&ui);

    // Nhịp cập nhật số liệu. Các lệnh gọi Win32 ở đây tốn vài micro giây nên
    // chạy thẳng trên luồng giao diện là an toàn; luồng riêng chỉ dành cho
    // tác vụ chậm (tải tệp, theo dõi Event Log).
    let tick = slint::Timer::default();
    {
        let ui_weak = ui.as_weak();
        let app = app.clone();
        tick.start(
            slint::TimerMode::Repeated,
            Duration::from_secs(1),
            move || {
                if let Some(ui) = ui_weak.upgrade() {
                    app.refresh(&ui);
                }
            },
        );
    }

    ui.run()?;
    app.shutdown();
    Ok(())
}
