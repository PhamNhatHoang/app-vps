//! Nói chuyện với máy chủ trung chuyển của VPS Manager.
//!
//! Vì sao không nối thẳng vào Telegram: `getUpdates` là hàng đợi MỘT người
//! đọc. Nhiều VPS cùng hỏi một bot thì mỗi tin chỉ rơi vào đúng một máy, ngẫu
//! nhiên — các máy cướp lệnh của nhau. Dùng chung một bot thì buộc phải có
//! một tiến trình duy nhất đọc hàng đợi rồi chia lại; đó là máy chủ này.
//!
//! Agent LUÔN là bên gọi ra. Máy chủ không bao giờ gọi ngược vào VPS, nên
//! không phải mở thêm cổng nào — đúng mục tiêu của cả tính năng.
//!
//! Chỉ có đúng một bot và đúng một máy chủ cho tất cả các máy. Địa chỉ máy
//! chủ nằm ở [`DEFAULT_URL`], đổi được bằng `relay_url` trong `agent.json`
//! cho lúc chạy thử.

use crate::error::{CoreError, Result};
use crate::time::LocalTime;
use crate::{fsx, log, paths};
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Máy chủ dùng khi người dùng không tự đặt gì.
pub const DEFAULT_URL: &str = "https://gate.cloudsun.vn";

/// Chờ tối đa bấy nhiêu cho một lượt gọi.
const TIMEOUT: Duration = Duration::from_secs(20);

/// Danh tính của máy này với máy chủ trung chuyển.
///
/// Tệp riêng, và **chỉ dịch vụ nền ghi**. Giao diện chỉ ghi `agent.json`.
/// Hai tiến trình cùng ghi đè một tệp JSON thì sớm muộn cũng có lần ghi đè
/// mất phần của bên kia; tách ra là cách rẻ nhất để chuyện đó không xảy ra.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Identity {
    pub machine_id: String,
    /// Bí mật, đã mã hoá DPAPI phạm vi máy.
    pub secret: String,
    /// Máy chủ đã đăng ký. Người dùng đổi địa chỉ thì phải đăng ký lại,
    /// vì danh tính cũ chẳng có nghĩa gì với máy chủ mới.
    pub base_url: String,
    /// Lần gõ mã nhận máy gần nhất đã xử lý. So với giá trị giao diện ghi
    /// trong `agent.json` để biết có yêu cầu mới hay không — nhờ vậy dịch vụ
    /// nền không phải ghi ngược vào tệp của giao diện.
    pub last_claim_request: Option<LocalTime>,
    pub last_unlink_request: Option<LocalTime>,
}

impl Identity {
    pub fn load() -> Self {
        match std::fs::read_to_string(paths::relay_identity_file()) {
            Ok(raw) => serde_json::from_str(&raw).unwrap_or_default(),
            Err(_) => Self::default(),
        }
    }

    pub fn save(&self) -> Result<()> {
        paths::ensure_dirs()?;
        let json = serde_json::to_string_pretty(self)?;
        fsx::write_atomic(&paths::relay_identity_file(), &json)
    }

    pub fn save_reporting(&self) {
        if let Err(e) = self.save() {
            log::error(&format!("Không lưu được danh tính máy: {e}"));
        }
    }

    /// Đã đăng ký với đúng máy chủ đang dùng chưa.
    pub fn registered_with(&self, base: &str) -> bool {
        !self.machine_id.is_empty()
            && !self.secret.is_empty()
            && same_host(&self.base_url, base)
    }
}

/// Một việc agent muốn kể cho người dùng biết.
#[derive(Debug, Clone, Serialize)]
pub struct Event {
    /// `knock` | `login` | `blocked`
    pub kind: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub ip: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub user: String,
    #[serde(skip_serializing_if = "is_zero")]
    pub tries: u32,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

impl Event {
    pub fn knock(ip: &str) -> Self {
        Self {
            kind: "knock".into(),
            ip: ip.to_string(),
            user: String::new(),
            tries: 0,
        }
    }

    pub fn login(user: &str, ip: &str) -> Self {
        Self {
            kind: "login".into(),
            ip: ip.to_string(),
            user: user.to_string(),
            tries: 0,
        }
    }

    pub fn blocked(ip: &str, tries: u32) -> Self {
        Self {
            kind: "blocked".into(),
            ip: ip.to_string(),
            user: String::new(),
            tries,
        }
    }
}

#[derive(Debug, Default, Serialize)]
pub struct SyncReq {
    /// Mã những lệnh đã làm xong, để máy chủ bỏ khỏi hàng chờ.
    pub ack: Vec<String>,
    /// Một dòng máy tự mô tả mình, hiện lại khi người dùng hỏi trạng thái.
    pub status: String,
    /// Một lần duyệt cho vào bao nhiêu phút, theo cấu hình của máy này.
    ///
    /// Máy chủ cần biết để ghi đúng con số lên nút "Duyệt" — người bấm phải
    /// thấy mình đang đồng ý cái gì.
    pub lease_minutes: u32,
    pub events: Vec<Event>,
}

/// Một việc người dùng đã duyệt trên Telegram.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Cmd {
    pub id: String,
    /// `open` | `close` | `unlink`
    pub kind: String,
    pub ip: String,
    pub minutes: u32,
    /// Ai đã duyệt, để ghi vào nhật ký.
    pub by: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct SyncRes {
    pub linked: bool,
    pub chat_name: String,
    /// Tên bot, không có `@`. Máy không tự biết, máy chủ nói cho.
    pub bot: String,
    pub commands: Vec<Cmd>,
    /// Số giây máy chủ muốn agent chờ trước lượt hỏi sau.
    pub next_poll: u32,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ClaimRes {
    /// Tài khoản Telegram vừa nhận máy này.
    pub chat_name: String,
    pub machine: String,
}

#[derive(Deserialize)]
struct RegisterRes {
    #[serde(default)]
    machine_id: String,
    #[serde(default)]
    secret: String,
}

#[derive(Deserialize)]
struct ErrRes {
    #[serde(default)]
    error: String,
}

pub struct Client {
    base: String,
    auth: String,
    agent: ureq::Agent,
}

impl Client {
    /// Đăng ký máy này và nhận về `(mã máy, bí mật)`.
    ///
    /// Bí mật chỉ được trả về đúng lần này; máy chủ chỉ giữ bản băm.
    pub fn register(base: &str, name: &str, os: &str) -> Result<(String, String)> {
        let base = check_url(base)?;
        let agent = build_agent();
        let body = serde_json::json!({ "name": name, "os": os });
        let text = send(&agent, "POST", &format!("{base}/v1/machines"), None, &body)?;
        let r: RegisterRes = serde_json::from_str(&text)
            .map_err(|e| CoreError::other(format!("máy chủ trả lời lạ: {e}")))?;
        if r.machine_id.is_empty() || r.secret.is_empty() {
            return Err(CoreError::other("máy chủ không cấp được danh tính"));
        }
        Ok((r.machine_id, r.secret))
    }

    pub fn new(base: &str, id: &str, secret: &str) -> Result<Self> {
        Ok(Self {
            base: check_url(base)?,
            auth: format!("Bearer {id}.{secret}"),
            agent: build_agent(),
        })
    }

    pub fn sync(&self, req: &SyncReq) -> Result<SyncRes> {
        let body = serde_json::to_value(req)?;
        let text = send(
            &self.agent,
            "POST",
            &format!("{}/v1/sync", self.base),
            Some(&self.auth),
            &body,
        )?;
        serde_json::from_str(&text)
            .map_err(|e| CoreError::other(format!("máy chủ trả lời lạ: {e}")))
    }

    /// Gõ mã người dùng xin được từ bot, để nối máy này với họ.
    ///
    /// Mã sai thì máy chủ trả 400 kèm câu giải thích; trả nguyên văn câu ấy
    /// lên cho người dùng, vì "sai mã" và "mã hết hạn" cần hai cách xử lý
    /// khác nhau.
    pub fn claim(&self, code: &str) -> Result<ClaimRes> {
        let text = send(
            &self.agent,
            "POST",
            &format!("{}/v1/claim", self.base),
            Some(&self.auth),
            &serde_json::json!({ "code": code }),
        )?;
        serde_json::from_str(&text)
            .map_err(|e| CoreError::other(format!("máy chủ trả lời lạ: {e}")))
    }

    pub fn unlink(&self) -> Result<()> {
        send(
            &self.agent,
            "DELETE",
            &format!("{}/v1/link", self.base),
            Some(&self.auth),
            &serde_json::json!({}),
        )
        .map(|_| ())
    }
}

fn build_agent() -> ureq::Agent {
    crate::ops::download::install_crypto_provider();
    ureq::Agent::config_builder()
        .timeout_connect(Some(Duration::from_secs(10)))
        .timeout_global(Some(TIMEOUT))
        // Mặc định ureq coi 4xx/5xx là lỗi và vứt luôn thân trả lời. Nhưng
        // thân mới là chỗ máy chủ nói "mã đã quá hạn" hay "mã không đúng" —
        // đúng câu người dùng cần đọc. Tự xem mã trạng thái để giữ được nó.
        .http_status_as_error(false)
        .build()
        .new_agent()
}

/// Kiểm tra địa chỉ máy chủ, bỏ dấu `/` thừa ở cuối.
///
/// Bắt buộc HTTPS: lưu lượng này mang bí mật của máy và quyết định ai mở
/// được cổng RDP. Chỉ chừa `localhost` cho lúc chạy thử trên chính máy mình,
/// nơi gói tin không ra khỏi máy.
fn check_url(base: &str) -> Result<String> {
    let b = base.trim().trim_end_matches('/');
    if b.is_empty() {
        return Err(CoreError::other("chưa đặt địa chỉ máy chủ"));
    }
    let local = b.starts_with("http://127.0.0.1")
        || b.starts_with("http://localhost")
        || b.starts_with("http://[::1]");
    if !b.starts_with("https://") && !local {
        return Err(CoreError::other(
            "địa chỉ máy chủ phải dùng https:// (chỉ localhost mới được http)",
        ));
    }
    Ok(b.to_string())
}

/// Hai địa chỉ có trỏ về cùng một máy chủ không, bỏ qua dấu `/` cuối.
fn same_host(a: &str, b: &str) -> bool {
    a.trim().trim_end_matches('/') == b.trim().trim_end_matches('/')
}

/// Gửi một yêu cầu và trả về thân trả lời.
///
/// ureq coi 4xx/5xx là lỗi và vứt luôn thân, nhưng thân mới là chỗ máy chủ
/// nói vì sao từ chối — phải đọc chứ không được bỏ.
fn send(
    agent: &ureq::Agent,
    method: &str,
    url: &str,
    auth: Option<&str>,
    body: &serde_json::Value,
) -> Result<String> {
    let payload = serde_json::to_string(body)?;
    // ureq tách hai kiểu yêu cầu ở mức kiểu dữ liệu: DELETE không mang thân,
    // POST thì có. Không gộp được thành một biểu thức.
    let sent = if method == "DELETE" {
        let mut rq = agent.delete(url);
        if let Some(a) = auth {
            rq = rq.header("authorization", a);
        }
        rq.call()
    } else {
        let mut rq = agent.post(url).header("content-type", "application/json");
        if let Some(a) = auth {
            rq = rq.header("authorization", a);
        }
        rq.send(payload.as_bytes())
    };

    let response = match sent {
        Ok(r) => r,
        Err(e) => return Err(CoreError::other(format!("không gọi được máy chủ: {e}"))),
    };

    let status = response.status().as_u16();
    let text = response
        .into_body()
        .read_to_string()
        .map_err(|e| CoreError::other(format!("không đọc được trả lời: {e}")))?;

    if status == 200 {
        return Ok(text);
    }
    if status == 401 {
        return Err(CoreError::other(format!(
            "máy chủ trả {UNAUTHORIZED} — máy này chưa đăng ký, hoặc bí mật đã cũ"
        )));
    }

    // Máy chủ giải thích được thì nói đúng lời của nó; không thì đành nói
    // mã trạng thái, vẫn hơn là im lặng.
    Err(CoreError::other(match explain(&text) {
        why if !why.is_empty() => why,
        _ => format!("máy chủ trả mã {status}"),
    }))
}

/// Dấu hiệu máy chủ không nhận danh tính này nữa, nhúng trong câu lỗi.
///
/// Gắn vào chuỗi thay vì làm một biến thể lỗi riêng vì [`CoreError`] là lỗi
/// chung của cả lõi; thêm một biến thể cho mỗi mã HTTP thì chỗ nào bắt lỗi
/// cũng phải kể tên nó. Đổi chuỗi này thì phải đổi cả [`is_unauthorized`] —
/// nên hai thứ nằm cạnh nhau.
const UNAUTHORIZED: &str = "mã 401";

/// Lỗi này có phải "máy chủ không biết máy này" không.
///
/// Gặp nó thì đăng ký lại mới có đường ra; thử lại với danh tính cũ bao
/// nhiêu lần cũng vậy.
pub fn is_unauthorized(e: &CoreError) -> bool {
    e.to_string().contains(UNAUTHORIZED)
}

/// Bóc câu giải thích máy chủ gửi kèm, nếu có.
pub fn explain(text: &str) -> String {
    serde_json::from_str::<ErrRes>(text)
        .map(|e| e.error)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bat_buoc_https_tru_localhost() {
        assert!(check_url("https://gate.cloudsun.vn").is_ok());
        assert_eq!(
            check_url("https://gate.cloudsun.vn/").expect("hợp lệ"),
            "https://gate.cloudsun.vn",
            "dấu gạch cuối bị bỏ để ghép đường dẫn không ra hai gạch"
        );
        assert!(check_url("http://127.0.0.1:8787").is_ok(), "chạy thử tại chỗ");
        assert!(check_url("http://localhost:8787").is_ok());
        assert!(
            check_url("http://gate.cloudsun.vn").is_err(),
            "http ra Internet thì bí mật của máy đi trần"
        );
        assert!(check_url("   ").is_err());
    }

    #[test]
    fn so_sanh_dia_chi_bo_qua_gach_cuoi() {
        assert!(same_host("https://a.vn", "https://a.vn/"));
        assert!(!same_host("https://a.vn", "https://b.vn"));
    }

    #[test]
    fn danh_tinh_phai_du_ba_phan() {
        let mut id = Identity {
            machine_id: "abc".into(),
            secret: "def".into(),
            base_url: "https://a.vn".into(),
            ..Default::default()
        };
        assert!(id.registered_with("https://a.vn/"));
        assert!(
            !id.registered_with("https://b.vn"),
            "đổi máy chủ thì danh tính cũ vô nghĩa"
        );
        id.secret.clear();
        assert!(!id.registered_with("https://a.vn"));
    }

    #[test]
    fn su_kien_khong_gui_truong_rong() {
        let json = serde_json::to_string(&Event::knock("1.2.3.4")).expect("dựng được");
        assert_eq!(json, r#"{"kind":"knock","ip":"1.2.3.4"}"#);

        let json = serde_json::to_string(&Event::blocked("1.2.3.4", 5)).expect("dựng được");
        assert_eq!(json, r#"{"kind":"blocked","ip":"1.2.3.4","tries":5}"#);
    }
}
