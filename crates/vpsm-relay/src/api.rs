//! Đường HTTP cho agent trên từng VPS.
//!
//! Agent luôn là bên gọi ra: máy chủ không bao giờ gọi ngược vào VPS. Nhờ
//! vậy VPS không phải mở thêm cổng nào — đúng mục tiêu của cả tính năng.
//!
//! Máy chủ này chạy HTTP thuần và nằm sau một reverse proxy lo TLS (Caddy,
//! nginx). Tự ôm chứng chỉ trong tiến trình thì phải tự lo gia hạn, tự lo
//! nạp lại, mà proxy đã làm sẵn.

use crate::store::{clip, now, Store};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::Read;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use tiny_http::{Header, Request, Response};

/// Thân yêu cầu dài hơn mức này thì cắt — không có yêu cầu hợp lệ nào to thế.
const MAX_BODY: usize = 64 * 1024;

/// Số giây agent nên chờ trước lượt hỏi tiếp theo, khi không có gì xảy ra.
const POLL_IDLE: u32 = 5;

/// Lúc vừa có người xin đăng nhập thì hỏi dày hơn: người dùng đang cầm điện thoại
/// chờ cửa mở, vài giây lúc này đáng giá hơn vài giây lúc nửa đêm.
const POLL_BUSY: u32 = 2;

/// Mỗi địa chỉ IP được đăng ký bấy nhiêu máy mới trong một giờ.
const REGISTER_PER_HOUR: usize = 10;

/// Việc cần nhắn cho người dùng, xếp hàng để luồng khác gửi.
///
/// Gửi Telegram ngay trong luồng HTTP thì một lần Telegram chậm sẽ giữ luôn
/// lượt hỏi của agent.
pub enum Notice {
    Knock { mid: String, ip: String },
    Login { mid: String, user: String, ip: String },
    Blocked { mid: String, ip: String, tries: u32 },
    Unlinked { mid: String },
    Claimed { mid: String },
}

#[derive(Deserialize)]
struct RegisterIn {
    #[serde(default)]
    name: String,
    #[serde(default)]
    os: String,
}

#[derive(Serialize)]
struct RegisterOut {
    machine_id: String,
    secret: String,
}

#[derive(Deserialize, Default)]
struct SyncIn {
    #[serde(default)]
    ack: Vec<String>,
    #[serde(default)]
    status: String,
    #[serde(default)]
    lease_minutes: u32,
    #[serde(default)]
    events: Vec<EventIn>,
}

#[derive(Deserialize)]
struct EventIn {
    kind: String,
    #[serde(default)]
    ip: String,
    #[serde(default)]
    user: String,
    #[serde(default)]
    tries: u32,
}

#[derive(Serialize)]
struct SyncOut {
    linked: bool,
    chat_name: String,
    commands: Vec<crate::store::Cmd>,
    next_poll: u32,
    /// Tên bot, không có `@`. Giao diện cần nó để bảo người dùng tìm ai
    /// trên Telegram — tên này do máy chủ quyết, máy không tự biết.
    bot: String,
}

#[derive(Deserialize, Default)]
struct ClaimIn {
    #[serde(default)]
    code: String,
}

#[derive(Serialize)]
struct ClaimOut {
    chat_name: String,
    machine: String,
}

#[derive(Serialize)]
struct ErrOut {
    error: String,
}

pub struct Api {
    pub store: Arc<Store>,
    pub notices: Sender<Notice>,
    pub bot_username: String,
    /// Số lần đăng ký gần đây theo IP: (mốc giờ, số lần).
    limits: Mutex<HashMap<String, (u64, usize)>>,
}

impl Api {
    pub fn new(store: Arc<Store>, notices: Sender<Notice>, bot_username: String) -> Self {
        Self {
            store,
            notices,
            bot_username,
            limits: Mutex::new(HashMap::new()),
        }
    }

    pub fn serve(&self, mut rq: Request) {
        let method = rq.method().as_str().to_string();
        let url = rq.url().split('?').next().unwrap_or("").to_string();
        let ip = client_ip(&rq);
        let auth = header(&rq, "authorization");
        let body = read_body(&mut rq);

        let (code, text) = self.handle(&method, &url, auth.as_deref(), &ip, &body);

        let header = Header::from_bytes(&b"Content-Type"[..], &b"application/json; charset=utf-8"[..])
            .expect("tiêu đề cố định phải dựng được");
        let resp = Response::from_string(text)
            .with_status_code(code)
            .with_header(header);
        let _ = rq.respond(resp);
    }

    /// Phần quyết định của máy chủ, tách hẳn khỏi tiny_http.
    ///
    /// Không dựng được một `Request` của tiny_http trong bài kiểm thử, nên
    /// mọi logic phải nằm ở đây thì cả luồng đăng ký → liên kết → nhận lệnh
    /// mới kiểm thử được mà không cần mở cổng nào.
    pub fn handle(
        &self,
        method: &str,
        url: &str,
        auth: Option<&str>,
        ip: &str,
        body: &str,
    ) -> (u16, String) {
        match (method, url) {
            ("GET", "/healthz") => (200, "ok".to_string()),
            ("POST", "/v1/machines") => self.register(body, ip),
            ("POST", "/v1/sync") => self.sync(body, auth, ip),
            ("POST", "/v1/claim") => self.claim(body, auth),
            ("DELETE", "/v1/link") => self.unlink(auth),
            _ => (404, err("không có đường này")),
        }
    }

    // ------------------------------------------------------------ đăng ký

    fn register(&self, body: &str, ip: &str) -> (u16, String) {
        if !self.allow_register(ip) {
            return (429, err("đăng ký quá nhiều lần, thử lại sau một giờ"));
        }
        let input: RegisterIn = match serde_json::from_str(body) {
            Ok(v) => v,
            Err(e) => return (400, err(&format!("thân yêu cầu không đọc được: {e}"))),
        };
        let (id, secret) = self.store.register(&input.name, &input.os, ip);
        (
            200,
            json(&RegisterOut {
                machine_id: id,
                secret,
            }),
        )
    }

    /// Mỗi IP chỉ được đăng ký một số lần trong một giờ.
    ///
    /// Không có bước này thì ai cũng bơm được hàng triệu máy ma vào kho. Đếm
    /// theo khung giờ tròn chứ không theo cửa sổ trượt: đơn giản hơn nhiều mà
    /// vẫn chặn đúng thứ cần chặn.
    fn allow_register(&self, ip: &str) -> bool {
        let hour = now() / 3600;
        let mut map = self.limits.lock().expect("bộ đếm bị nhiễm độc");
        // Dọn luôn khi bảng phình ra, để một đợt quét từ nhiều IP không ăn
        // hết bộ nhớ.
        if map.len() > 10_000 {
            map.retain(|_, (h, _)| *h == hour);
        }
        let e = map.entry(ip.to_string()).or_insert((hour, 0));
        if e.0 != hour {
            *e = (hour, 0);
        }
        e.1 += 1;
        e.1 <= REGISTER_PER_HOUR
    }

    // ------------------------------------------------------------ đồng bộ

    fn sync(&self, body: &str, auth: Option<&str>, ip: &str) -> (u16, String) {
        let Some(m) = self.who(auth) else {
            return (401, err("chưa đăng ký hoặc bí mật sai"));
        };
        let input: SyncIn = serde_json::from_str(body).unwrap_or_default();

        let mut busy = false;
        for e in &input.events {
            busy |= self.on_event(&m.id, e);
        }

        self.store.with(&m.id, |x| {
            x.last_seen = now();
            x.last_ip = clip(ip, 45);
            if !input.status.is_empty() {
                x.status = clip(&input.status, 200);
            }
            if input.lease_minutes > 0 {
                x.lease_minutes = input.lease_minutes;
            }
        });

        let commands = self.store.take_cmds(&m.id, &input.ack);
        // Máy chủ vừa nhận việc, hoặc vừa có người xin đăng nhập: bảo agent quay
        // lại sớm thay vì ngủ hết năm giây.
        let next_poll = if busy || !commands.is_empty() {
            POLL_BUSY
        } else {
            POLL_IDLE
        };

        // Đọc lại để lấy đúng trạng thái liên kết sau khi đã xử lý sự kiện.
        let fresh = self.store.get(&m.id).unwrap_or(m);
        (
            200,
            json(&SyncOut {
                linked: fresh.linked(),
                chat_name: fresh.chat_name.clone(),
                commands,
                next_poll,
                bot: self.bot_username.clone(),
            }),
        )
    }

    /// Trả `true` nếu sự kiện này là dấu hiệu người dùng sắp cần phản hồi nhanh.
    fn on_event(&self, mid: &str, e: &EventIn) -> bool {
        match e.kind.as_str() {
            "knock" => {
                if e.ip.is_empty() {
                    return false;
                }
                if self.store.knock(mid, &e.ip) {
                    let _ = self.notices.send(Notice::Knock {
                        mid: mid.to_string(),
                        ip: e.ip.clone(),
                    });
                }
                true
            }
            "login" => {
                let _ = self.notices.send(Notice::Login {
                    mid: mid.to_string(),
                    user: clip(&e.user, 64),
                    ip: clip(&e.ip, 45),
                });
                false
            }
            "blocked" => {
                let _ = self.notices.send(Notice::Blocked {
                    mid: mid.to_string(),
                    ip: clip(&e.ip, 45),
                    tries: e.tries,
                });
                false
            }
            _ => false,
        }
    }

    // ------------------------------------------------------------ liên kết

    /// Máy gõ mã nhận máy vào.
    ///
    /// Mã sai trả 400 kèm đúng câu giải thích để giao diện hiện lại nguyên
    /// văn — người dùng cần biết là sai mã hay là mã đã hết hạn.
    fn claim(&self, body: &str, auth: Option<&str>) -> (u16, String) {
        let Some(m) = self.who(auth) else {
            return (401, err("chưa đăng ký hoặc bí mật sai"));
        };
        let input: ClaimIn = serde_json::from_str(body).unwrap_or_default();
        if input.code.trim().is_empty() {
            return (400, err("chưa nhập mã"));
        }

        match self.store.claim(&input.code, &m.id) {
            Ok(linked) => {
                let _ = self.notices.send(Notice::Claimed {
                    mid: linked.id.clone(),
                });
                (
                    200,
                    json(&ClaimOut {
                        chat_name: linked.chat_name.clone(),
                        machine: linked.label(),
                    }),
                )
            }
            Err(why) => (400, err(&why)),
        }
    }

    fn unlink(&self, auth: Option<&str>) -> (u16, String) {
        let Some(m) = self.who(auth) else {
            return (401, err("chưa đăng ký hoặc bí mật sai"));
        };
        if m.linked() {
            let _ = self.notices.send(Notice::Unlinked {
                mid: m.id.clone(),
            });
        }
        self.store.unlink(&m.id);
        (200, "{\"ok\":true}".to_string())
    }

    fn who(&self, auth: Option<&str>) -> Option<crate::store::Machine> {
        let (id, secret) = parse_bearer(auth?)?;
        self.store.auth(&id, &secret)
    }
}

// -------------------------------------------------------------- hàm thuần

/// Bóc `Bearer <id>.<bí mật>`.
fn parse_bearer(h: &str) -> Option<(String, String)> {
    let v = h.trim();
    let v = v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer "))?;
    let (id, secret) = v.trim().split_once('.')?;
    if id.is_empty() || secret.is_empty() {
        return None;
    }
    Some((id.to_string(), secret.to_string()))
}

/// `name` phải là hằng chuỗi: tiny_http so sánh tên tiêu đề với một
/// `&'static str`, và mọi chỗ gọi ở đây đều truyền chữ viết thẳng.
fn header(rq: &Request, name: &'static str) -> Option<String> {
    rq.headers()
        .iter()
        .find(|h| h.field.equiv(name))
        .map(|h| h.value.as_str().to_string())
}

/// Địa chỉ thật của agent.
///
/// Đứng sau reverse proxy thì `remote_addr` luôn là 127.0.0.1, nên phải đọc
/// `X-Forwarded-For`. Chỉ lấy phần tử ĐẦU, là thứ proxy ngoài cùng ghi vào;
/// những phần tử sau do client tự bịa được.
fn client_ip(rq: &Request) -> String {
    if let Some(v) = header(rq, "x-forwarded-for") {
        if let Some(first) = v.split(',').next() {
            let first = first.trim();
            if !first.is_empty() {
                return first.to_string();
            }
        }
    }
    rq.remote_addr()
        .map(|a| a.ip().to_string())
        .unwrap_or_default()
}

fn read_body(rq: &mut Request) -> String {
    let mut buf = Vec::new();
    let _ = rq.as_reader().take(MAX_BODY as u64).read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}

fn json<T: Serialize>(v: &T) -> String {
    serde_json::to_string(v).unwrap_or_else(|_| "{}".to_string())
}

fn err(msg: &str) -> String {
    json(&ErrOut {
        error: msg.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::Receiver;

    struct Tam {
        api: Api,
        store: Arc<Store>,
        rx: Receiver<Notice>,
        path: std::path::PathBuf,
    }

    impl Drop for Tam {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    fn tam() -> Tam {
        let path = std::env::temp_dir().join(format!(
            "vpsm-api-test-{}.json",
            crate::ids::random_hex(6)
        ));
        let store = Arc::new(Store::open(&path).expect("mở được kho rỗng"));
        let (tx, rx) = std::sync::mpsc::channel();
        Tam {
            api: Api::new(Arc::clone(&store), tx, "CloudSunBot".into()),
            store,
            rx,
            path,
        }
    }

    /// Đăng ký một máy và trả về chuỗi `Bearer ...` của nó.
    fn dang_ky(t: &Tam) -> (String, String) {
        let (code, body) = t.api.handle(
            "POST",
            "/v1/machines",
            None,
            "9.9.9.9",
            r#"{"name":"VPS-1","os":"Windows Server"}"#,
        );
        assert_eq!(code, 200, "{body}");
        let v: serde_json::Value = serde_json::from_str(&body).expect("JSON hợp lệ");
        let id = v["machine_id"].as_str().expect("có mã máy").to_string();
        let secret = v["secret"].as_str().expect("có bí mật").to_string();
        (id.clone(), format!("Bearer {id}.{secret}"))
    }

    #[test]
    fn ca_luong_dang_ky_lien_ket_roi_nhan_lenh() {
        let t = tam();
        let (id, auth) = dang_ky(&t);

        // Chưa liên kết thì đồng bộ vẫn chạy, chỉ là không có ai để hỏi.
        let (code, body) = t
            .api
            .handle("POST", "/v1/sync", Some(&auth), "9.9.9.9", "{}");
        assert_eq!(code, 200);
        let v: serde_json::Value = serde_json::from_str(&body).expect("JSON hợp lệ");
        assert_eq!(v["linked"], false);

        // Người dùng nhắn /them cho bot, rồi gõ mã vào máy.
        let ma = t.store.new_claim(777, "@toi");
        let (code, body) = t.api.handle(
            "POST",
            "/v1/claim",
            Some(&auth),
            "9.9.9.9",
            &format!(r#"{{"code":"{ma}"}}"#),
        );
        assert_eq!(code, 200, "{body}");
        let v: serde_json::Value = serde_json::from_str(&body).expect("JSON hợp lệ");
        assert_eq!(v["chat_name"], "@toi");
        match t.rx.try_recv().expect("phải báo cho người dùng biết đã nhận máy") {
            Notice::Claimed { mid } => assert_eq!(mid, id),
            _ => panic!("sai loại tin"),
        }

        // Người dùng bấm nút duyệt trên Telegram.
        t.store
            .push_cmd(&id, crate::store::Cmd::open("1.2.3.4", 15, "@toi"));

        let (code, body) = t
            .api
            .handle("POST", "/v1/sync", Some(&auth), "9.9.9.9", "{}");
        assert_eq!(code, 200);
        let v: serde_json::Value = serde_json::from_str(&body).expect("JSON hợp lệ");
        assert_eq!(v["linked"], true);
        assert_eq!(v["chat_name"], "@toi");
        assert_eq!(v["bot"], "CloudSunBot", "máy phải biết tên bot để chỉ cho người dùng");
        assert_eq!(v["commands"][0]["ip"], "1.2.3.4");
        assert_eq!(v["next_poll"], POLL_BUSY, "có việc thì hỏi lại sớm");

        // Máy báo đã làm xong; lượt sau hộp lệnh phải rỗng.
        let cmd_id = v["commands"][0]["id"].as_str().expect("có mã lệnh");
        let (_, body) = t.api.handle(
            "POST",
            "/v1/sync",
            Some(&auth),
            "9.9.9.9",
            &format!(r#"{{"ack":["{cmd_id}"]}}"#),
        );
        let v: serde_json::Value = serde_json::from_str(&body).expect("JSON hợp lệ");
        assert_eq!(v["commands"].as_array().expect("mảng").len(), 0);
        assert_eq!(v["next_poll"], POLL_IDLE, "hết việc thì ngủ dài hơn");
    }

    #[test]
    fn khong_co_the_thi_khong_lam_gi_duoc() {
        let t = tam();
        let (_, auth) = dang_ky(&t);

        for (method, url) in [("POST", "/v1/sync"), ("POST", "/v1/claim"), ("DELETE", "/v1/link")] {
            let (code, _) = t.api.handle(method, url, None, "9.9.9.9", "{}");
            assert_eq!(code, 401, "{method} {url} phải đòi thẻ");

            let (code, _) = t
                .api
                .handle(method, url, Some("Bearer sai.bet"), "9.9.9.9", "{}");
            assert_eq!(code, 401, "{method} {url} phải từ chối thẻ sai");
        }

        // Thẻ đúng thì qua.
        let (code, _) = t
            .api
            .handle("POST", "/v1/sync", Some(&auth), "9.9.9.9", "{}");
        assert_eq!(code, 200);
    }

    #[test]
    fn go_cua_lam_may_chu_nhan_tin_dung_mot_lan() {
        let t = tam();
        let (id, auth) = dang_ky(&t);
        let ma = t.store.new_claim(777, "@toi");
        t.api.handle(
            "POST",
            "/v1/claim",
            Some(&auth),
            "9.9.9.9",
            &format!(r#"{{"code":"{ma}"}}"#),
        );
        t.rx.try_recv().expect("tin đã nhận máy");

        let go = r#"{"events":[{"kind":"knock","ip":"5.5.5.5"}]}"#;
        let (_, body) = t.api.handle("POST", "/v1/sync", Some(&auth), "9.9.9.9", go);
        let v: serde_json::Value = serde_json::from_str(&body).expect("JSON hợp lệ");
        assert_eq!(v["next_poll"], POLL_BUSY, "vừa có người gõ thì hỏi dày lên");

        match t.rx.try_recv().expect("phải có một tin chờ gửi") {
            Notice::Knock { mid, ip } => {
                assert_eq!(mid, id);
                assert_eq!(ip, "5.5.5.5");
            }
            _ => panic!("sai loại tin"),
        }

        // Gõ tiếp ngay thì không nhắn lại, nếu không điện thoại rung không
        // ngớt khi gặp máy quét.
        t.api.handle("POST", "/v1/sync", Some(&auth), "9.9.9.9", go);
        assert!(t.rx.try_recv().is_err(), "không được nhắn lần hai");
    }

    #[test]
    fn dang_ky_qua_nhieu_lan_tu_mot_dia_chi_bi_chan() {
        let t = tam();
        for i in 0..REGISTER_PER_HOUR {
            let (code, _) = t
                .api
                .handle("POST", "/v1/machines", None, "6.6.6.6", "{}");
            assert_eq!(code, 200, "lần {i} vẫn phải được");
        }
        let (code, _) = t
            .api
            .handle("POST", "/v1/machines", None, "6.6.6.6", "{}");
        assert_eq!(code, 429);

        // Địa chỉ khác không bị vạ lây.
        let (code, _) = t
            .api
            .handle("POST", "/v1/machines", None, "7.7.7.7", "{}");
        assert_eq!(code, 200);
    }

    #[test]
    fn duong_khong_co_thi_tra_404() {
        let t = tam();
        let (code, _) = t.api.handle("GET", "/", None, "9.9.9.9", "");
        assert_eq!(code, 404);
        let (code, body) = t.api.handle("GET", "/healthz", None, "9.9.9.9", "");
        assert_eq!((code, body.as_str()), (200, "ok"));
    }

    #[test]
    fn boc_duoc_the_bearer() {
        assert_eq!(
            parse_bearer("Bearer abc.def"),
            Some(("abc".to_string(), "def".to_string()))
        );
        assert_eq!(
            parse_bearer("  bearer  abc.def  "),
            Some(("abc".to_string(), "def".to_string()))
        );
        assert_eq!(parse_bearer("abc.def"), None, "thiếu chữ Bearer");
        assert_eq!(parse_bearer("Bearer abcdef"), None, "thiếu dấu chấm");
        assert_eq!(parse_bearer("Bearer .def"), None);
        assert_eq!(parse_bearer("Bearer abc."), None);
    }
}
