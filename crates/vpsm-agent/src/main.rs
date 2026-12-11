//! Dịch vụ nền của VPS Manager.
//!
//! Chạy dưới SYSTEM, không phụ thuộc phiên đăng nhập nào. Đây là chỗ duy
//! nhất ghi quy tắc tường lửa khi duyệt đăng nhập bật, và là chỗ duy nhất nói
//! chuyện với Telegram.
//!
//! Hai cách chạy:
//!
//! - `vpsm-agent.exe --service` — Windows gọi như một dịch vụ. Đây là cách
//!   dùng thật.
//! - `vpsm-agent.exe` — chạy thẳng ở cửa sổ dòng lệnh, Ctrl+C để dừng. Chỉ
//!   để dò lỗi lúc phát triển, vì nó dừng ngay khi người dùng đăng xuất.

mod link;
mod service;
mod worker;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

fn main() {
    let as_service = std::env::args().any(|a| a.eq_ignore_ascii_case("--service"));

    if as_service {
        service::run();
        return;
    }

    println!("VPS Manager Agent — chạy thẳng, Ctrl+C để dừng.");
    let stop = Arc::new(AtomicBool::new(false));
    let on_break = stop.clone();
    let _ = ctrl_c(move || on_break.store(true, Ordering::Relaxed));
    worker::run(stop);
}

/// Bắt Ctrl+C khi chạy thẳng ở dòng lệnh.
fn ctrl_c(mut on: impl FnMut() + Send + 'static) -> std::io::Result<()> {
    // Không kéo thêm thư viện cho đúng một việc: một luồng đọc stdin là đủ
    // cho chế độ dò lỗi, và nó không tồn tại trong bản chạy thật.
    std::thread::spawn(move || {
        let mut line = String::new();
        let _ = std::io::stdin().read_line(&mut line);
        on();
    });
    Ok(())
}
