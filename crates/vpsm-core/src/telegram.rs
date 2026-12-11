//! Nói chuyện với Bot API của Telegram.
//!
//! Dùng long polling (`getUpdates`) chứ không dùng webhook: webhook cần một
//! tên miền và một cổng mở ra Internet, đi ngược hẳn mục tiêu của cổng gác —
//! bớt bề mặt tấn công chứ không thêm. Long polling chỉ là kết nối đi ra,
//! không cần mở gì cả.
//!
//! Chỉ dùng `ureq` + `rustls` vốn đã có sẵn cho phần tải tệp, không kéo thêm
//! thư viện nào.

use crate::error::{CoreError, Result};
use crate::ops::download::install_crypto_provider;
use serde_json::{json, Value};
use std::time::Duration;

const API: &str = "https://api.telegram.org";

/// Giây chờ tối đa của một lượt `getUpdates`.
///
/// Dài thì ít lượt gọi và phản hồi nhanh hơn; nhưng đủ ngắn để dịch vụ dừng
/// không phải đợi quá lâu mới thoát được vòng lặp.
pub const POLL_SECS: u32 = 25;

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

/// Một cập nhật đã bóc gọn: chỉ giữ những trường cổng gác cần.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Update {
    pub id: i64,
    /// Chat gửi tới — cũng là nơi trả lời.
    pub chat: i64,
    /// Người gửi. Khác `chat` khi lệnh đến từ một nhóm.
    pub from: i64,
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
            return Err(CoreError::other("chưa có token bot Telegram"));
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

    /// Tên của bot. Dùng để kiểm tra token có thật không.
    pub fn me(&self) -> Result<String> {
        let v = self.call("getMe", json!({}))?;
        let name = v
            .get("username")
            .and_then(Value::as_str)
            .unwrap_or("không rõ tên");
        Ok(format!("@{name}"))
    }

    /// Gửi một tin nhắn, kèm hàng nút bấm nếu có.
    pub fn send(&self, chat: i64, text: &str, buttons: &[Button]) -> Result<()> {
        let mut body = json!({
            "chat_id": chat,
            "text": text,
            "disable_web_page_preview": true,
        });

        if !buttons.is_empty() {
            // Mỗi nút một hàng: tên nút tiếng Việt dài, xếp ngang sẽ bị cắt
            // trên màn hình điện thoại.
            let rows: Vec<Value> = buttons
                .iter()
                .map(|b| json!([{ "text": b.text, "callback_data": b.data }]))
                .collect();
            body["reply_markup"] = json!({ "inline_keyboard": rows });
        }

        self.call("sendMessage", body).map(|_| ())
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
        let payload = serde_json::to_string(&body)?;
        let response = self
            .agent
            .post(&url)
            .header("content-type", "application/json")
            .send(payload.as_bytes())
            .map_err(|e| CoreError::other(format!("không gọi được Telegram ({method}): {e}")))?;

        let text = response
            .into_body()
            .read_to_string()
            .map_err(|e| CoreError::other(format!("không đọc được trả lời Telegram: {e}")))?;

        let v: Value = serde_json::from_str(&text)
            .map_err(|e| CoreError::other(format!("trả lời Telegram không phải JSON: {e}")))?;

        if v.get("ok").and_then(Value::as_bool) != Some(true) {
            let why = v
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("không rõ lý do");
            return Err(CoreError::other(format!("Telegram từ chối: {why}")));
        }

        Ok(v.get("result").cloned().unwrap_or(Value::Null))
    }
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
        let chat = cb
            .get("message")
            .and_then(|m| m.get("chat"))
            .and_then(|c| c.get("id"))
            .and_then(Value::as_i64)
            .unwrap_or(from);
        return Some(Update {
            id,
            chat,
            from,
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
                "text": "  /status  ",
                "chat": { "id": -100 },
                "from": { "id": 42 }
            }
        });
        let u = parse_update(&raw).expect("phải bóc được");
        assert_eq!(u.id, 7);
        assert_eq!(u.chat, -100);
        assert_eq!(u.from, 42, "trong nhóm, người gửi khác chat");
        assert_eq!(u.event, Event::Text("/status".to_string()));
    }

    #[test]
    fn boc_duoc_lan_bam_nut() {
        let raw = json!({
            "update_id": 8,
            "callback_query": {
                "id": "cb1",
                "data": "ok:abc",
                "from": { "id": 42 },
                "message": { "chat": { "id": 42 } }
            }
        });
        let u = parse_update(&raw).expect("phải bóc được");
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
}
