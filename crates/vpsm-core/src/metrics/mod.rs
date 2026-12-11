pub mod cpu;
pub mod disk;
pub mod memory;

use crate::error::Result;

/// Một lần chụp toàn bộ số liệu hiển thị trên tab Tổng quan.
#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    pub cpu_percent: f32,
    pub memory: memory::MemoryInfo,
    pub disk: disk::DiskInfo,
}

/// Thu thập số liệu. `sampler` phải được giữ lại giữa các lần gọi để tính
/// được delta CPU.
pub fn collect(sampler: &mut cpu::CpuSampler) -> Result<Snapshot> {
    Ok(Snapshot {
        cpu_percent: sampler.sample(),
        memory: memory::read()?,
        disk: disk::read(&disk::system_drive())?,
    })
}
