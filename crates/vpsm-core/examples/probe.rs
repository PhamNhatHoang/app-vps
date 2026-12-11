//! Kiểm chứng nhanh các lệnh gọi Win32: `cargo run -p vpsm-core --example probe`

use std::thread::sleep;
use std::time::Duration;
use vpsm_core::{metrics, server};

fn main() -> vpsm_core::Result<()> {
    let info = server::collect()?;
    println!("== SERVER ==");
    println!("  Hostname    : {}", info.hostname);
    println!("  OS          : {}", info.os_name);
    println!("  User        : {}", info.username);
    println!("  RDP port    : {}", info.rdp_port);
    println!("  Uptime      : {}", info.uptime_text());
    println!("  Time zone   : {}", info.timezone);
    println!("  System time : {}", info.system_time.hms());

    println!("\n== METRICS (5 mẫu, cách nhau 1s) ==");
    let mut sampler = metrics::cpu::CpuSampler::new();
    for i in 1..=5 {
        sleep(Duration::from_secs(1));
        let s = metrics::collect(&mut sampler)?;
        println!(
            "  [{i}] CPU {:>5.1}%  |  RAM {:>3}% ({:.1}/{:.1} GB, trống {:.1} GB)  |  {} {:>5.1}% (trống {:.0} GB)",
            s.cpu_percent,
            s.memory.load_percent,
            s.memory.used_gb(),
            s.memory.total_gb(),
            s.memory.avail_gb(),
            s.disk.label,
            s.disk.used_percent,
            s.disk.free_gb(),
        );
    }
    Ok(())
}
