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
