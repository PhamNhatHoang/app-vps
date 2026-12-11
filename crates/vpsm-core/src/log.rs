//! Nhật ký kỹ thuật ghi ra tệp.
//!
//! Khác với `audit` (nhật ký thao tác hiển thị cho người dùng), tệp này dành
//! cho việc chẩn đoán sự cố. Thất bại ở đây được bỏ qua — ghi log không bao
//! giờ được phép làm sập ứng dụng — nhưng thất bại ở nơi khác thì KHÔNG được
//! nuốt im lặng mà phải chảy về đây.

use crate::paths;
use crate::time::LocalTime;
use std::io::Write;
use std::sync::Mutex;

const MAX_BYTES: u64 = 2 * 1024 * 1024;
static LOCK: Mutex<()> = Mutex::new(());

pub fn info(msg: &str) {
    write_line("INFO", msg);
}

pub fn warn(msg: &str) {
    write_line("WARN", msg);
}

pub fn error(msg: &str) {
    write_line("ERROR", msg);
}

fn write_line(level: &str, msg: &str) {
    let _guard = LOCK.lock();
    let path = paths::log_file();

    if let Ok(meta) = std::fs::metadata(&path) {
        if meta.len() > MAX_BYTES {
            let _ = std::fs::remove_file(path.with_extension("log.1"));
            let _ = std::fs::rename(&path, path.with_extension("log.1"));
        }
    }

    let t = LocalTime::now();
    let line = format!(
        "[{:04}-{:02}-{:02} {}] [{}] {}\n",
        t.year,
        t.month,
        t.day,
        t.hms(),
        level,
        msg
    );

    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
    {
        let _ = f.write_all(line.as_bytes());
    }

    #[cfg(debug_assertions)]
    eprint!("{line}");
}
