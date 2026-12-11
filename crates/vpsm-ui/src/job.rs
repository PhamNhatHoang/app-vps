//! Chạy thao tác hệ thống trên luồng nền.
//!
//! Luồng nền tuyệt đối không chạm vào đối tượng Slint nào: nó chỉ gọi hàm
//! trong `vpsm-core` rồi gửi kết quả qua kênh. Luồng giao diện lấy kết quả
//! ra, ghi nhật ký và cập nhật màn hình.
//!
//! Sau khi gửi, luồng nền đánh thức luồng giao diện qua
//! `invoke_from_event_loop`. Closure gửi đi chỉ giữ một `Weak<AppWindow>` —
//! thứ duy nhất ở đây vượt được ranh giới luồng.

use crate::AppWindow;
use slint::ComponentHandle;
use vpsm_core::ops::Outcome;

/// Phần giao diện cần đọc lại sau khi thao tác xong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refresh {
    /// Không cần đọc lại gì.
    None,
    Tuning,
    Login,
    Security,
    Gate,
    /// Một mục trong danh sách tải.
    Tool(String),
}

/// Tin nhắn từ luồng nền về luồng giao diện.
pub enum Msg {
    Done {
        outcome: Outcome,
        refresh: Refresh,
    },
    /// Tiến trình tải của một mục.
    Progress {
        tool_id: String,
        label: String,
        ratio: f32,
    },
    /// Một mục vừa tải xong và tệp của nó là trình cài đặt chạy được.
    ///
    /// Gửi riêng khỏi `Done` vì `Outcome` chỉ mang câu chữ; đường dẫn phải đi
    /// tới luồng giao diện nguyên vẹn để nút "Cài đặt" biết chạy cái gì.
    Installable {
        tool_id: String,
        path: std::path::PathBuf,
    },
}

/// Gửi tin và đánh thức luồng giao diện.
pub fn send(tx: &crossbeam_channel::Sender<Msg>, weak: &slint::Weak<AppWindow>, msg: Msg) {
    if tx.send(msg).is_err() {
        return;
    }
    let weak = weak.clone();
    let _ = slint::invoke_from_event_loop(move || {
        if let Some(ui) = weak.upgrade() {
            ui.global::<crate::Shell>().invoke_pump();
        }
    });
}
