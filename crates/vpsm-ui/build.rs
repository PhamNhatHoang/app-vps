fn main() {
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();

    if target_os == "windows" {
        use embed_manifest::manifest::{DpiAwareness, ExecutionLevel};
        use embed_manifest::{embed_manifest, new_manifest};

        // Bản release yêu cầu quyền Administrator; bản dev chạy as-invoker để
        // `cargo run` không bật hộp thoại UAC ở mỗi lần build thử.
        let level = if std::env::var("PROFILE").as_deref() == Ok("release") {
            ExecutionLevel::RequireAdministrator
        } else {
            ExecutionLevel::AsInvoker
        };

        embed_manifest(
            new_manifest("CloudSun.VPSManager")
                .requested_execution_level(level)
                .dpi_awareness(DpiAwareness::PerMonitorV2),
        )
        .expect("không nhúng được application manifest");
    }

    slint_build::compile("../../ui/app.slint").expect("biên dịch giao diện Slint thất bại");
    println!("cargo:rerun-if-changed=../../ui");
}
