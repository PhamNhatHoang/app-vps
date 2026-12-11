//! Lõi hệ thống của VPS Manager.
//!
//! Crate này cố ý KHÔNG phụ thuộc vào bất kỳ thư viện giao diện nào. Mọi thao
//! tác chạm vào hệ thống đều nằm ở đây để có thể kiểm thử độc lập, và để việc
//! thay đổi toolkit giao diện không ảnh hưởng tới phần nguy hiểm nhất của
//! chương trình.

pub mod audit;
pub mod blocklist;
pub mod catalog;
pub mod dpapi;
pub mod error;
pub mod fsx;
pub mod gate;
pub mod log;
pub mod metrics;
pub mod ops;
pub mod paths;
pub mod privilege;
pub mod proc;
pub mod registry;
pub mod server;
pub mod session;
pub mod settings;
pub mod telegram;
pub mod time;
pub mod winstr;

pub use error::{CoreError, Result};
