//! Danh mục thao tác và cách chạy chúng.
//!
//! Tách khỏi `state.rs` để mỗi thao tác được mô tả ở đúng một chỗ: tên gọi
//! trong giao diện, câu hỏi xác nhận, và hàm lõi sẽ chạy. Thêm nút mới chỉ
//! cần thêm một nhánh ở đây.

use vpsm_core::audit::Category;
use vpsm_core::ops::{self, Outcome};

/// Mô tả tĩnh của một thao tác.
pub struct Action {
    pub id: &'static str,
    pub label: &'static str,
    /// Câu hiện trên thanh trạng thái trong lúc chạy.
    pub running: &'static str,
    pub category: Category,
    /// Chạy trên luồng nền hay trên luồng giao diện.
    ///
    /// Thao tác nền phải không chạm tới bất cứ thứ gì của Slint.
    pub background: bool,
    /// Hỏi lại trước khi làm. `None` nghĩa là làm ngay.
    pub confirm: Option<Confirm>,
}

pub struct Confirm {
    pub title: &'static str,
    pub message: &'static str,
    pub button: &'static str,
}

pub const ACTIONS: &[Action] = &[
    Action {
        id: "optimize-ram",
        label: "Tối ưu RAM",
        running: "Đang thu gọn bộ nhớ các tiến trình…",
        category: Category::System,
        background: true,
        confirm: None,
    },
    Action {
        id: "optimize-cpu",
        label: "Tối ưu CPU",
        running: "Đang đổi sơ đồ nguồn…",
        category: Category::System,
        background: false,
        confirm: None,
    },
    Action {
        id: "clean-temp",
        label: "Dọn temp",
        running: "Đang dọn thư mục tạm…",
        category: Category::System,
        background: true,
        confirm: Some(Confirm {
            title: "Dọn thư mục tạm?",
            message: "Các tệp trong thư mục tạm của người dùng và của Windows sẽ bị xóa. \
                      Tệp vừa thay đổi trong một giờ qua được giữ lại vì có thể đang được dùng.",
            button: "Dọn ngay",
        }),
    },
    Action {
        id: "task-manager",
        label: "Mở Task Manager",
        running: "Đang mở Task Manager…",
        category: Category::System,
        background: false,
        confirm: None,
    },
    Action {
        id: "sync-time",
        label: "Đồng bộ giờ",
        running: "Đang đồng bộ đồng hồ với máy chủ thời gian…",
        category: Category::System,
        background: true,
        confirm: None,
    },
    Action {
        id: "restart",
        label: "Khởi động lại máy chủ",
        running: "Đang hẹn lệnh khởi động lại…",
        category: Category::System,
        background: false,
        confirm: Some(Confirm {
            title: "Khởi động lại máy chủ?",
            message: "Máy sẽ khởi động lại sau 15 giây và phiên RDP hiện tại sẽ đứt. \
                      Mọi công việc chưa lưu trên máy chủ cần được lưu trước.",
            button: "Khởi động lại",
        }),
    },
];

pub fn find(id: &str) -> Option<&'static Action> {
    ACTIONS.iter().find(|a| a.id == id)
}

/// Thực hiện thao tác. Hàm này không chạm tới giao diện nên gọi được từ
/// luồng nền.
pub fn run(action: &Action) -> Outcome {
    let cat = action.category;
    match action.id {
        "optimize-ram" => match ops::ram::trim_all() {
            Ok(report) => Outcome::ok(cat, format!("{}: {}", action.label, report.summary())),
            Err(e) => Outcome::fail(cat, format!("{} thất bại — {e}", action.label)),
        },
        "clean-temp" => match ops::temp::clean() {
            Ok(report) => Outcome::ok(cat, format!("{}: {}", action.label, report.summary())),
            Err(e) => Outcome::fail(cat, format!("{} thất bại — {e}", action.label)),
        },
        "optimize-cpu" => {
            Outcome::from_result(cat, action.label, ops::power::use_high_performance())
        }
        "sync-time" => Outcome::from_result(cat, action.label, ops::timesync::resync()),
        "restart" => Outcome::from_result(cat, action.label, ops::restart::reboot()),
        "task-manager" => Outcome::from_result(
            cat,
            action.label,
            vpsm_core::proc::spawn_system32("taskmgr.exe", &[]).map(|()| String::new()),
        ),
        other => Outcome::fail(cat, format!("Thao tác không xác định: {other}")),
    }
}
