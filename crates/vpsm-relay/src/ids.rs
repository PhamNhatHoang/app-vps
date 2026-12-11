//! Sinh mã ngẫu nhiên và băm bí mật.

use ring::digest;
use ring::rand::{SecureRandom, SystemRandom};

/// Bảng chữ của mã liên kết: bỏ hẳn I, O, 0, 1 vì người dùng sẽ phải đọc mã
/// trên màn hình VPS rồi gõ lại trên điện thoại.
const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

fn fill(buf: &mut [u8]) {
    // Không có nguồn ngẫu nhiên thì mọi bí mật sinh ra đều vô nghĩa; chạy
    // tiếp với số đoán được còn tệ hơn là dừng.
    SystemRandom::new()
        .fill(buf)
        .expect("hệ điều hành không cấp được số ngẫu nhiên");
}

/// Chuỗi hex ngẫu nhiên từ `n` byte entropy.
pub fn random_hex(n: usize) -> String {
    let mut buf = vec![0u8; n];
    fill(&mut buf);
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

/// Mã liên kết 8 ký tự: 32^8 ≈ 1,1 nghìn tỉ tổ hợp, sống 10 phút.
///
/// Lấy từng byte ngẫu nhiên rồi chia dư cho 32 — vì 256 chia hết cho 32 nên
/// phép chia dư này không làm lệch phân bố.
pub fn link_code() -> String {
    let mut buf = [0u8; 8];
    fill(&mut buf);
    buf.iter()
        .map(|b| ALPHABET[(*b as usize) % ALPHABET.len()] as char)
        .collect()
}

/// Băm bí mật của máy trước khi lưu xuống đĩa.
///
/// Không dùng thuật toán băm mật khẩu chậm (argon2...) vì đây không phải mật
/// khẩu người đặt: bí mật là 32 byte ngẫu nhiên, dò hết là chuyện bất khả,
/// nên một lượt SHA-256 đã đủ để kho dữ liệu bị lộ cũng không giả mạo được máy.
pub fn hash(secret: &str) -> String {
    digest::digest(&digest::SHA256, secret.as_bytes())
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// So sánh hai chuỗi băm trong thời gian không phụ thuộc nội dung.
pub fn same(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.bytes().zip(b.bytes()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ma_lien_ket_khong_co_ky_tu_de_nhin_nham() {
        for _ in 0..200 {
            let c = link_code();
            assert_eq!(c.chars().count(), 8);
            for ch in c.chars() {
                assert!(
                    !"IO01".contains(ch),
                    "mã {c} chứa ký tự dễ đọc nhầm: {ch}"
                );
                assert!(ALPHABET.contains(&(ch as u8)));
            }
        }
    }

    #[test]
    fn hai_lan_sinh_khong_ra_cung_mot_ma() {
        assert_ne!(link_code(), link_code());
        assert_ne!(random_hex(16), random_hex(16));
    }

    #[test]
    fn bam_on_dinh_va_so_sanh_dung() {
        let a = hash("bi-mat");
        assert_eq!(a, hash("bi-mat"));
        assert_eq!(a.len(), 64);
        assert!(same(&a, &hash("bi-mat")));
        assert!(!same(&a, &hash("bi-mat-khac")));
        assert!(!same(&a, "ngan"));
    }
}
