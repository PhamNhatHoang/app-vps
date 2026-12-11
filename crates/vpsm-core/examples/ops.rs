//! Kiểm chứng các thao tác hệ thống.
//!
//! `cargo run -p vpsm-core --example ops`
//!
//! Mặc định chỉ chạy những thao tác không mất dữ liệu. Các thao tác có hậu
//! quả phải được gọi tên rõ ràng:
//!
//! ```text
//! cargo run -p vpsm-core --example ops -- --clean-temp
//! cargo run -p vpsm-core --example ops -- --sync-time
//! ```
//!
//! Không có cờ nào cho khởi động lại: thao tác đó chỉ được phép đi qua giao
//! diện, nơi người dùng đã xác nhận.

use vpsm_core::ops;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let has = |flag: &str| args.iter().any(|a| a == flag);

    println!("== QUYỀN ==");
    println!(
        "  Administrator : {}",
        if vpsm_core::privilege::is_elevated() {
            "có"
        } else {
            "KHÔNG (các thao tác đòi quyền sẽ bị từ chối)"
        }
    );

    println!("\n== SƠ ĐỒ NGUỒN ==");
    match ops::power::active_scheme() {
        Ok(guid) => println!("  Đang dùng     : {}", ops::power::scheme_name(&guid)),
        Err(e) => println!("  Lỗi đọc       : {e}"),
    }

    println!("\n== THƯ MỤC TẠM SẼ DỌN ==");
    let roots = ops::temp::roots();
    if roots.is_empty() {
        println!("  (không tìm thấy thư mục tạm hợp lệ)");
    }
    for root in &roots {
        println!("  {}", root.display());
    }

    println!("\n== NƠI TẢI VỀ ==");
    println!(
        "  Tiện ích      : {}",
        ops::download::dest_dir(vpsm_core::catalog::Section::Utility).display()
    );
    println!(
        "  Công cụ NRO   : {}",
        ops::download::dest_dir(vpsm_core::catalog::Section::Teamobi).display()
    );

    println!("\n== TỐI ƯU RAM ==");
    match ops::ram::trim_all() {
        Ok(report) => println!("  {}", report.summary()),
        Err(e) => println!("  Lỗi: {e}"),
    }

    if has("--clean-temp") {
        println!("\n== DỌN TEMP ==");
        match ops::temp::clean() {
            Ok(report) => println!("  {}", report.summary()),
            Err(e) => println!("  Lỗi: {e}"),
        }
    } else {
        println!("\n(bỏ qua dọn temp — thêm --clean-temp để chạy thật)");
    }

    println!("\n== TỐI ƯU (trạng thái hiện tại) ==");
    for st in ops::tune::status_all() {
        println!(
            "  [{}] {:<32} {}",
            if st.applied { "x" } else { " " },
            st.tune.title(),
            if st.available {
                st.detail
            } else {
                format!("({})", st.detail)
            }
        );
    }

    println!("\n== RDP ==");
    let rdp = ops::rdp::status();
    println!("  Cổng          : {}", rdp.port);
    println!("  Giới hạn IP   : {}", ops::ipscope::summary());
    println!(
        "  Remote Desktop: {}",
        if rdp.enabled {
            "đang bật"
        } else {
            "đang tắt"
        }
    );

    println!("\n== TÀI KHOẢN ==");
    match ops::account::list() {
        Ok(users) => {
            for u in users {
                println!(
                    "  {:<20} {:<10} {}{}",
                    u.name,
                    u.role_label(),
                    if u.disabled {
                        "đã tắt"
                    } else {
                        "đang bật"
                    },
                    if u.current { " · đang dùng" } else { "" }
                );
            }
        }
        Err(e) => println!("  Lỗi: {e}"),
    }

    println!("\n== KHÓA TÀI KHOẢN ==");
    match ops::lockout::get() {
        Ok(l) => println!("  {}", l.summary()),
        Err(e) => println!("  Lỗi: {e}"),
    }

    println!("\n== DANH SÁCH IP ĐÃ CHẶN ==");
    let list = vpsm_core::blocklist::BlockList::load();
    if list.is_empty() {
        println!("  (trống)");
    }
    for e in list.all().iter().take(10) {
        println!("  {} · {} · {}", e.ip, e.at.dm_hm(), e.reason);
    }

    println!("\n== ĐĂNG NHẬP GẦN ĐÂY ==");
    let (logins, warning) = ops::eventlog::recent_logins(10);
    if let Some(w) = warning {
        println!("  ! {w}");
    }
    if logins.is_empty() {
        println!("  (không có bản ghi nào)");
    }
    for e in &logins {
        println!(
            "  {} {:<7} {:<16} {}",
            e.at.dm_hm(),
            if e.success { "OK" } else { "SAI" },
            e.ip_label(),
            e.username
        );
    }

    if has("--download") {
        println!("\n== THỬ TẢI ==");
        // Một tệp nhỏ trên HTTPS, chỉ để kiểm chứng đường tải: TLS, tiến
        // trình, tên tệp an toàn và bước đổi tên nguyên khối.
        let item = vpsm_core::catalog::Item {
            id: "thu-tai".to_string(),
            name: "Tệp thử".to_string(),
            description: String::new(),
            url: "https://www.rust-lang.org/static/images/favicon-32x32.png".to_string(),
            section: vpsm_core::catalog::Section::Utility,
            folder: None,
        };
        let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        match ops::download::fetch(&item, cancel, |p| println!("  {}", p.label())) {
            Ok(done) => {
                println!("  {}", done.summary());
                println!("  lưu tại: {}", done.path.display());
            }
            Err(e) => println!("  Lỗi: {e}"),
        }
    }

    if has("--sync-time") {
        println!("\n== ĐỒNG BỘ GIỜ ==");
        match ops::timesync::resync() {
            Ok(detail) => println!("  {detail}"),
            Err(e) => println!("  Lỗi: {e}"),
        }
    } else {
        println!("(bỏ qua đồng bộ giờ — thêm --sync-time để chạy thật)");
    }
}
