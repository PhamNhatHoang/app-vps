//! Nói chuyện với Bot API của Telegram.
//!
//! Tách khỏi `vpsm-core` vì hai người dùng nó chạy trên hai hệ điều hành:
//! agent chạy trên Windows, còn máy chủ trung chuyển chạy trên Linux. Crate
//! này không được phụ thuộc vào `windows` hay bất cứ thứ gì riêng của một
//! nền tảng.
//!
//! Dùng long polling (`getUpdates`) chứ không dùng webhook: webhook cần một
//! tên miền và một cổng mở ra Internet. Với máy chủ trung chuyển thì webhook
//! vẫn dùng được, nhưng long polling cho cùng kết quả mà không phải lo đường
//! vào, nên không có lý do để đổi.

use serde_json::{json, Value};
use std::time::Duration;
use thiserror::Error;

const API: &str = "https://api.telegram.org";

/// Giây chờ tối đa của một lượt `getUpdates`.
///
/// Dài thì ít lượt gọi và phản hồi nhanh hơn; nhưng đủ ngắn để tiến trình
/// dừng không phải đợi quá lâu mới thoát được vòng lặp.
pub const POLL_SECS: u32 = 25;

#[derive(Debug, Error)]
pub enum TgError {
    #[error("{0}")]
    Config(String),

    #[error("không gọi được Telegram ({method}): {why}")]
    Http { method: String, why: String },

    #[error("trả lời Telegram không đọc được: {0}")]
    Decode(String),

    /// Telegram trả HTTP 200 kèm `ok: false`. `code` là `error_code`.
    #[error("Telegram từ chối: {why}")]
    Api { code: i64, why: String },
}

impl TgError {
    /// Lỗi này có phải "chat đã chặn bot / không còn tồn tại" không.
    ///
    /// Gặp lỗi đó thì gửi lại bao nhiêu lần cũng vậy, phải bỏ liên kết chứ
    /// không phải thử lại.
    pub fn chat_gone(&self) -> bool {
        matches!(self, TgError::Api { code, .. } if *code == 403 || *code == 400)
    }
}

pub type Result<T> = std::result::Result<T, TgError>;

/// Một nút bấm trong tin nhắn.
#[derive(Debug, Clone)]
pub struct Button {
    pub text: String,
    /// Dữ liệu gửi lại khi bấm. Telegram giới hạn 64 byte.
    pub data: String,
}

impl Button {
    pub fn new(text: impl Into<String>, data: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            data: data.into(),
        }
    }
}

/// Thứ người dùng vừa làm.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// Một dòng chữ, đã bỏ khoảng trắng thừa.
    Text(String),
    /// Một nút được bấm: mã của lần bấm, và dữ liệu của nút.
    Pressed { callback_id: String, data: String },
}

/// Một cập nhật đã bóc gọn: chỉ giữ những trường cần dùng.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Update {
    pub id: i64,
    /// Chat gửi tới — cũng là nơi trả lời.
    pub chat: i64,
    /// Người gửi. Khác `chat` khi lệnh đến từ một nhóm.
    pub from: i64,
    /// Tên hiển thị của người gửi, để nhắc lại trong tin nhắn cho dễ hiểu.
    pub from_name: String,
    /// Tin nhắn mang nút vừa bấm, để sửa lại nó sau khi xử lý xong. 0 nghĩa
    /// là không biết.
    pub message: i64,
    pub event: Event,
}

pub struct Bot {
    token: String,
    agent: ureq::Agent,
}

impl Bot {
    /// Tạo client. Token rỗng bị từ chối ngay để lỗi lộ ra ở chỗ dễ hiểu,
    /// thay vì thành một lỗi HTTP 404 khó đoán sau này.
    pub fn new(token: &str) -> Result<Self> {
        let token = token.trim();
        if token.is_empty() {
            return Err(TgError::Config("chưa có token bot Telegram".into()));
        }
        install_crypto_provider();

        let agent = ureq::Agent::config_builder()
            .timeout_connect(Some(Duration::from_secs(10)))
            // Dài hơn hẳn một lượt long polling, nếu không thì mỗi lượt chờ
            // bình thường cũng bị tính là quá hạn.
            .timeout_global(Some(Duration::from_secs(POLL_SECS as u64 + 20)))
            .build()
            .new_agent();

        Ok(Self {
            token: token.to_string(),
            agent,
        })
    }

    /// Tên của bot (không có `@`). Dùng để kiểm tra token có thật không, và
    /// để dựng đường dẫn `t.me/<tên>?start=...`.
    pub fn me(&self) -> Result<String> {
        let v = self.call("getMe", json!({}))?;
        Ok(v.get("username")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string())
    }

    /// Gửi một tin nhắn, kèm hàng nút bấm nếu có. Trả về `message_id`.
    pub fn send(&self, chat: i64, text: &str, buttons: &[Button]) -> Result<i64> {
        let mut body = json!({
            "chat_id": chat,
            "text": text,
            "disable_web_page_preview": true,
        });
        if !buttons.is_empty() {
            body["reply_markup"] = json!({ "inline_keyboard": rows(buttons) });
        }
        let v = self.call("sendMessage", body)?;
        Ok(v.get("message_id").and_then(Value::as_i64).unwrap_or(0))
    }

    /// Viết đè nội dung một tin nhắn đã gửi, và bỏ hết nút của nó.
    ///
    /// Dùng ngay sau khi một nút được bấm: nút biến mất nên không ai bấm lại
    /// được lần hai, và dòng chữ nói rõ ai đã bấm.
    pub fn edit(&self, chat: i64, message: i64, text: &str) -> Result<()> {
        if message == 0 {
            return Ok(());
        }
        self.call(
            "editMessageText",
            json!({
                "chat_id": chat,
                "message_id": message,
                "text": text,
                "disable_web_page_preview": true,
            }),
        )
        .map(|_| ())
    }

    /// Xoá hẳn một tin nhắn.
    ///
    /// Telegram chỉ cho xoá tin của chính bot, và chỉ trong 48 giờ. Xoá hụt
    /// không phải chuyện đáng dừng việc gì: tin cũ còn đó thì cùng lắm là
    /// khung chat dài thêm một dòng.
    pub fn delete(&self, chat: i64, message: i64) {
        if message == 0 {
            return;
        }
        let _ = self.call(
            "deleteMessage",
            json!({ "chat_id": chat, "message_id": message }),
        );
    }

    /// Trả lời một lần bấm nút, để Telegram thôi hiện vòng xoay trên máy
    /// người bấm.
    pub fn answer(&self, callback_id: &str, text: &str) -> Result<()> {
        self.call(
            "answerCallbackQuery",
            json!({ "callback_query_id": callback_id, "text": text }),
        )
        .map(|_| ())
    }

    /// Khai báo danh sách lệnh để Telegram gợi ý khi người dùng gõ `/`.
    pub fn set_commands(&self, cmds: &[(&str, &str)]) -> Result<()> {
        let list: Vec<Value> = cmds
            .iter()
            .map(|(c, d)| json!({ "command": c, "description": d }))
            .collect();
        self.call("setMyCommands", json!({ "commands": list }))
            .map(|_| ())
    }

    /// Chờ cập nhật mới. Trả về danh sách rỗng khi hết giờ chờ mà không có gì.
    ///
    /// `offset` là `id` của cập nhật cuối đã xử lý **cộng một**: gửi lại mốc
    /// này cũng là cách báo cho Telegram xoá những cập nhật cũ hơn.
    pub fn updates(&self, offset: i64) -> Result<Vec<Update>> {
        let v = self.call(
            "getUpdates",
            json!({
                "offset": offset,
                "timeout": POLL_SECS,
                "allowed_updates": ["message", "callback_query"],
            }),
        )?;

        let Some(items) = v.as_array() else {
            return Ok(Vec::new());
        };
        Ok(items.iter().filter_map(parse_update).collect())
    }

    /// Gọi một phương thức và bóc phần `result`.
    ///
    /// Telegram trả HTTP 200 kèm `ok: false` cho lỗi nghiệp vụ, nên không
    /// thể chỉ nhìn mã HTTP.
    fn call(&self, method: &str, body: Value) -> Result<Value> {
        let url = format!("{API}/bot{}/{method}", self.token);
        // Gửi JSON thô thay vì dùng `send_json`: tiện ích đó nằm sau tính năng
        // `json` của ureq, mà bật nó lên thì kéo theo cả `cookie_store` và
        // `time` — một món hời cho đúng một dòng tiện tay.
        let payload = serde_json::to_string(&body)
            .map_err(|e| TgError::Decode(format!("không dựng được JSON: {e}")))?;
        let response = self
            .agent
            .post(&url)
            .header("content-type", "application/json")
            .send(payload.as_bytes());

        // ureq coi 4xx/5xx là lỗi, nhưng thân của chúng mới là chỗ Telegram
        // nói vì sao từ chối — phải đọc chứ không được bỏ.
        let response = match response {
            Ok(r) => r,
            Err(ureq::Error::StatusCode(_)) => {
                return Err(TgError::Http {
                    method: method.to_string(),
                    why: "máy chủ trả mã lỗi".to_string(),
                })
            }
            Err(e) => {
                return Err(TgError::Http {
                    method: method.to_string(),
                    why: e.to_string(),
                })
            }
        };

        let text = response
            .into_body()
            .read_to_string()
            .map_err(|e| TgError::Decode(e.to_string()))?;

        let v: Value = serde_json::from_str(&text)
            .map_err(|e| TgError::Decode(format!("không phải JSON: {e}")))?;

        if v.get("ok").and_then(Value::as_bool) != Some(true) {
            return Err(TgError::Api {
                code: v.get("error_code").and_then(Value::as_i64).unwrap_or(0),
                why: v
                    .get("description")
                    .and_then(Value::as_str)
                    .unwrap_or("không rõ lý do")
                    .to_string(),
            });
        }

        Ok(v.get("result").cloned().unwrap_or(Value::Null))
    }
}

/// Mỗi nút một hàng: tên nút tiếng Việt dài, xếp ngang sẽ bị cắt trên màn
/// hình điện thoại.
fn rows(buttons: &[Button]) -> Vec<Value> {
    buttons
        .iter()
        .map(|b| json!([{ "text": b.text, "callback_data": b.data }]))
        .collect()
}

/// Đăng ký nhà cung cấp mật mã cho rustls, đúng một lần cho cả tiến trình.
///
/// rustls không chọn hộ: không đăng ký thì lần bắt tay TLS đầu tiên sẽ panic.
/// Gọi lại nhiều lần vô hại — lần sau chỉ thấy "đã có người đăng ký rồi".
pub fn install_crypto_provider() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let _ = provider.install_default();
    });
}

/// Ghép tên người dùng Telegram thành một chuỗi để hiện lại cho dễ hiểu.
fn display_name(from: Option<&Value>) -> String {
    let Some(f) = from else {
        return String::new();
    };
    if let Some(u) = f.get("username").and_then(Value::as_str) {
        return format!("@{u}");
    }
    let first = f.get("first_name").and_then(Value::as_str).unwrap_or("");
    let last = f.get("last_name").and_then(Value::as_str).unwrap_or("");
    format!("{first} {last}").trim().to_string()
}

/// Bóc một cập nhật thô của Telegram.
///
/// Tách khỏi [`Bot`] để kiểm thử được bằng JSON mẫu, không cần mạng.
fn parse_update(raw: &Value) -> Option<Update> {
    let id = raw.get("update_id").and_then(Value::as_i64)?;

    if let Some(cb) = raw.get("callback_query") {
        let callback_id = cb.get("id").and_then(Value::as_str)?.to_string();
        let data = cb.get("data").and_then(Value::as_str)?.to_string();
        let from = cb.get("from")?.get("id").and_then(Value::as_i64)?;
        let msg = cb.get("message");
        let chat = msg
            .and_then(|m| m.get("chat"))
            .and_then(|c| c.get("id"))
            .and_then(Value::as_i64)
            .unwrap_or(from);
        let message = msg
            .and_then(|m| m.get("message_id"))
            .and_then(Value::as_i64)
            .unwrap_or(0);
        return Some(Update {
            id,
            chat,
            from,
            from_name: display_name(cb.get("from")),
            message,
            event: Event::Pressed { callback_id, data },
        });
    }

    let msg = raw.get("message")?;
    let text = msg.get("text").and_then(Value::as_str)?.trim().to_string();
    if text.is_empty() {
        return None;
    }
    let chat = msg.get("chat")?.get("id").and_then(Value::as_i64)?;
    let from = msg
        .get("from")
        .and_then(|f| f.get("id"))
        .and_then(Value::as_i64)
        .unwrap_or(chat);

    Some(Update {
        id,
        chat,
        from,
        from_name: display_name(msg.get("from")),
        message: msg.get("message_id").and_then(Value::as_i64).unwrap_or(0),
        event: Event::Text(text),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boc_duoc_tin_nhan_chu() {
        let raw = json!({
            "update_id": 7,
            "message": {
                "message_id": 3,
                "text": "  /status  ",
                "chat": { "id": -100 },
                "from": { "id": 42, "username": "ai_do" }
            }
        });
        let u = parse_update(&raw).expect("phải bóc được");
        assert_eq!(u.id, 7);
        assert_eq!(u.chat, -100);
        assert_eq!(u.from, 42, "trong nhóm, người gửi khác chat");
        assert_eq!(u.from_name, "@ai_do");
        assert_eq!(u.message, 3);
        assert_eq!(u.event, Event::Text("/status".to_string()));
    }

    #[test]
    fn boc_duoc_lan_bam_nut() {
        let raw = json!({
            "update_id": 8,
            "callback_query": {
                "id": "cb1",
                "data": "ok:abc",
                "from": { "id": 42, "first_name": "Hoàng", "last_name": "Phạm" },
                "message": { "message_id": 11, "chat": { "id": 42 } }
            }
        });
        let u = parse_update(&raw).expect("phải bóc được");
        assert_eq!(u.message, 11);
        assert_eq!(u.from_name, "Hoàng Phạm", "không có username thì ghép tên");
        assert_eq!(
            u.event,
            Event::Pressed {
                callback_id: "cb1".to_string(),
                data: "ok:abc".to_string()
            }
        );
    }

    #[test]
    fn bo_qua_cap_nhat_khong_dung_duoc() {
        assert!(parse_update(&json!({ "update_id": 9 })).is_none());
        assert!(
            parse_update(&json!({
                "update_id": 9,
                "message": { "chat": { "id": 1 }, "photo": [] }
            }))
            .is_none(),
            "tin nhắn không có chữ thì không phải lệnh"
        );
        assert!(
            parse_update(&json!({
                "update_id": 9,
                "message": { "text": "   ", "chat": { "id": 1 } }
            }))
            .is_none(),
            "toàn khoảng trắng cũng vậy"
        );
    }

    #[test]
    fn tu_choi_token_rong() {
        assert!(Bot::new("   ").is_err());
    }

    #[test]
    fn nhan_ra_loi_chat_khong_con() {
        let gone = TgError::Api {
            code: 403,
            why: "bot was blocked by the user".into(),
        };
        assert!(gone.chat_gone());
        let tam = TgError::Http {
            method: "sendMessage".into(),
            why: "mạng chập chờn".into(),
        };
        assert!(!tam.chat_gone(), "lỗi mạng thì phải thử lại, không bỏ liên kết");
    }
}
