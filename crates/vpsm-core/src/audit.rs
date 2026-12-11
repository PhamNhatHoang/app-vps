//! Nhật ký hoạt động — nguồn dữ liệu cho panel "Hoạt động gần đây".
//!
//! Mọi thao tác có tác động lên hệ thống đều phải đi qua đây. Nhờ vậy danh
//! sách hiển thị trên giao diện chính là nhật ký kiểm toán, không phải một
//! danh sách được dựng riêng và có thể lệch với thực tế.

use crate::error::Result;
use crate::time::LocalTime;
use crate::{fsx, log, paths};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

/// Số mục tối đa giữ lại. Chặn trên để tệp không phình vô hạn.
const MAX_ENTRIES: usize = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Category {
    Security,
    System,
    Network,
}

impl Category {
    /// Nhãn hiển thị bên phải mỗi dòng.
    pub fn label(&self) -> &'static str {
        match self {
            Category::Security => "Bảo mật",
            Category::System => "Hệ thống",
            Category::Network => "Mạng",
        }
    }

    /// Màu chấm tròn đầu dòng.
    pub fn color(&self) -> &'static str {
        match self {
            Category::Security => "#22C55E",
            Category::System => "#3B82F6",
            Category::Network => "#A855F7",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entry {
    pub at: LocalTime,
    pub message: String,
    pub category: Category,
    /// `false` khi thao tác thất bại — giao diện hiển thị khác đi.
    #[serde(default = "default_true")]
    pub ok: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Default)]
pub struct AuditLog {
    entries: VecDeque<Entry>,
}

impl AuditLog {
    pub fn new() -> Self {
        Self {
            entries: VecDeque::new(),
        }
    }

    /// Nạp nhật ký đã lưu. Tệp hỏng không được làm sập ứng dụng — chỉ bắt đầu lại từ rỗng.
    pub fn load() -> Self {
        let path = paths::activity_file();
        let Ok(raw) = std::fs::read_to_string(&path) else {
            return Self::new();
        };
        match serde_json::from_str::<Vec<Entry>>(&raw) {
            Ok(list) => Self {
                entries: list.into_iter().collect(),
            },
            Err(_) => Self::new(),
        }
    }

    pub fn push(&mut self, category: Category, message: impl Into<String>, ok: bool) {
        self.entries.push_front(Entry {
            at: LocalTime::now(),
            message: message.into(),
            category,
            ok,
        });
        while self.entries.len() > MAX_ENTRIES {
            self.entries.pop_back();
        }
    }

    pub fn success(&mut self, category: Category, message: impl Into<String>) {
        self.push(category, message, true);
    }

    pub fn failure(&mut self, category: Category, message: impl Into<String>) {
        self.push(category, message, false);
    }

    /// Các mục mới nhất trước.
    pub fn recent(&self, limit: usize) -> Vec<Entry> {
        self.entries.iter().take(limit).cloned().collect()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn save(&self) -> Result<()> {
        paths::ensure_dirs()?;
        let list: Vec<&Entry> = self.entries.iter().collect();
        let json = serde_json::to_string_pretty(&list)?;
        fsx::write_atomic(&paths::activity_file(), &json)
    }

    /// Lưu và ghi lại sự cố nếu thất bại.
    ///
    /// Không dùng `let _ = save()`: nuốt im lặng lỗi ghi là cách bản cũ làm
    /// mất cấu hình của người dùng mà không ai biết.
    pub fn save_reporting(&self) {
        if let Err(e) = self.save() {
            log::error(&format!(
                "Không lưu được nhật ký hoạt động vào {}: {e}",
                paths::activity_file().display()
            ));
        }
    }
}
