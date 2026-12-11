//! Phía Telegram: hiểu lệnh người dùng gõ, và soạn tin báo gửi đi.
//!
//! Mọi tin nhắn đều là chữ thường, không Markdown. Tên máy do người dùng tự
//! đặt, nhúng thẳng vào Markdown là mở đường cho một cái tên có dấu `*` làm
//! hỏng cả tin nhắn — hoặc tệ hơn, giả làm chữ của bot.

use crate::store::{now, Cmd, Machine, MsgKind, Store};
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;
use vpsm_tg::{Bot, Button, Event, Update};

/// Danh sách lệnh để Telegram gợi ý khi người dùng gõ `/`.
pub const COMMANDS: &[(&str, &str)] = &[
    ("start", "Bắt đầu và xem hướng dẫn"),
    ("add", "Lấy mã để thêm một máy"),
    ("machines", "Danh sách máy đã liên kết"),
    ("open", "Cho phép một địa chỉ đăng nhập"),
    ("close", "Khoá cổng, thu hồi hết quyền"),
    ("status", "Máy đang khoá hay đang mở"),
    ("unblock", "Bỏ chặn một địa chỉ"),
    ("unlink", "Huỷ liên kết một máy"),
];

pub struct Service {
    pub store: Arc<Store>,
    pub bot: Bot,
}

impl Service {
    /// Xử lý một cập nhật. Lỗi gửi tin được nuốt tại đây: một tin không gửi
    /// được không có lý do gì làm chết vòng lặp của cả máy chủ.
    pub fn handle(&self, u: Update) {
        match &u.event {
            Event::Text(t) => {
                let reply = self.on_text(&u, t);
                // Xoá dòng lệnh người dùng vừa gõ: nó không mang thông tin
                // gì sau khi đã được trả lời, mà để lại thì khung chat toàn
                // là `/trangthai` nối nhau.
                if t.starts_with('/') {
                    self.bot.delete(u.chat, u.message);
                }
                if reply.is_empty() {
                    return;
                }
                // Trả lời lệnh cũng chỉ giữ một bản: hỏi trạng thái mười lần
                // thì chỉ nên còn câu trả lời mới nhất.
                match self.store.of_chat(u.chat).first() {
                    Some(m) => self.say_once(&m.clone(), MsgKind::Reply, &reply, &[]),
                    None => {
                        self.say(u.chat, &reply);
                    }
                }
            }
            Event::Pressed { callback_id, data } => {
                let (toast, rewrite) = self.on_press(&u, data);
                let _ = self.bot.answer(callback_id, &toast);
                if let Some(text) = rewrite {
                    let _ = self.bot.edit(u.chat, u.message, &text);
                }
            }
        }
    }

    /// Gửi một tin, trả về `message_id` (0 nếu hỏng).
    fn say(&self, chat: i64, text: &str) -> i64 {
        self.say_buttons(chat, text, &[])
    }

    fn say_buttons(&self, chat: i64, text: &str, buttons: &[Button]) -> i64 {
        if text.is_empty() {
            return 0;
        }
        match self.bot.send(chat, text, buttons) {
            Ok(id) => id,
            Err(e) => {
                eprintln!("[WARN] không gửi được tin cho {chat}: {e}");
                0
            }
        }
    }

    /// Gửi tin và xoá tin cùng loại trước đó của máy này.
    ///
    /// Khung chat chỉ nên giữ MỘT tin báo sống cho mỗi máy. Không dọn thì
    /// một đêm bị quét là sáng ra vài chục tin giống nhau, và tin đáng đọc
    /// trôi lên tận đâu.
    fn say_once(&self, m: &Machine, kind: MsgKind, text: &str, buttons: &[Button]) {
        let id = self.say_buttons(m.chat, text, buttons);
        let old = self.store.swap_msg(&m.id, kind, id);
        if old != 0 && old != id {
            self.bot.delete(m.chat, old);
        }
    }

    // ---------------------------------------------------------------- chữ

    fn on_text(&self, u: &Update, text: &str) -> String {
        let (cmd, rest) = split_command(text);
        let machines = self.store.of_chat(u.chat);

        match cmd.as_str() {
            "/start" | "/help" | "/giupdo" | "/batdau" => help(&machines),
            "/add" | "/them" | "/themmay" => self.new_claim(u),
            "/machines" | "/list" | "/may" => self.list(&machines),
            "/status" | "/trangthai" => self.status(u.chat, &machines),
            "/open" | "/mo" => self.open(u.chat, &machines, &rest),
            "/close" | "/dong" => self.close(u.chat, &machines),
            "/unblock" | "/bochan" => self.offer_unblock(u.chat, &machines),
            "/unlink" | "/huy" => self.ask_unlink(u.chat, &machines),
            _ => {
                // Người dùng hay dán ngược: cầm mã máy chủ vừa cấp rồi gửi
                // lại vào đây. Nói rõ mã phải đi về phía nào.
                if looks_like_code(text) {
                    return "Mã này phải gõ vào VPS Manager trên máy chủ, không gửi lại cho \
                            bot. Mở thẻ \"Đăng nhập nâng cao\", dán mã vào ô rồi bấm \
                            Liên kết."
                        .to_string();
                }
                if machines.is_empty() {
                    return help(&machines);
                }
                "Không hiểu lệnh này. Gõ /help để xem danh sách lệnh.".to_string()
            }
        }
    }

    /// Cấp mã để người dùng gõ vào một máy.
    fn new_claim(&self, u: &Update) -> String {
        let who = if u.from_name.is_empty() {
            format!("id {}", u.from)
        } else {
            u.from_name.clone()
        };
        let code = self.store.new_claim(u.chat, &who);
        format!(
            "🔑 Mã nhận máy\n\n{}\n\n\
             Trên máy chủ: mở VPS Manager → thẻ \"Đăng nhập nâng cao\" → dán mã vào ô → \
             bấm Liên kết.\n\n\
             ⏳ Mã sống 10 phút, nhận đúng một máy. Cần thêm máy thì nhắn /add lần nữa.",
            group(&code)
        )
    }

    fn list(&self, machines: &[Machine]) -> String {
        if machines.is_empty() {
            return no_machine();
        }
        let t = now();
        let mut out = format!("🖥 {} máy đã liên kết\n", machines.len());
        for m in machines {
            if m.alive(t) {
                out.push_str(&format!("\n🟢 {}", m.label()));
                if !m.status.is_empty() {
                    out.push_str(&format!("\n     {}", m.status));
                }
            } else {
                out.push_str(&format!(
                    "\n🔴 {}\n     mất liên lạc {} trước",
                    m.label(),
                    ago(t.saturating_sub(m.last_seen))
                ));
            }
        }
        out
    }

    fn status(&self, chat: i64, machines: &[Machine]) -> String {
        if machines.is_empty() {
            return no_machine();
        }
        if machines.len() == 1 {
            return self.list(machines);
        }
        self.pick(chat, machines, "s", "Xem trạng thái máy nào?");
        String::new()
    }

    fn close(&self, chat: i64, machines: &[Machine]) -> String {
        match machines {
            [] => no_machine(),
            [m] => {
                self.store.push_cmd(&m.id, Cmd::simple("close", "lệnh /dong"));
                format!("🔒 Đã khoá cổng {} và thu hồi hết quyền.{}", m.label(), late(m))
            }
            _ => {
                self.pick(chat, machines, "c", "Khoá cổng máy nào?");
                String::new()
            }
        }
    }

    /// Đưa ra các IP vừa chặn từ Telegram, mỗi cái một nút gỡ.
    fn offer_unblock(&self, chat: i64, machines: &[Machine]) -> String {
        match machines {
            [] => no_machine(),
            [m] => {
                let fresh = self.store.get(&m.id).unwrap_or_else(|| m.clone());
                if fresh.blocked.is_empty() {
                    return format!(
                        "Chưa chặn địa chỉ nào từ Telegram cho {}.\n\n\
                         Danh sách chặn đầy đủ nằm trong VPS Manager, thẻ Bảo mật.",
                        m.label()
                    );
                }
                let buttons: Vec<Button> = fresh
                    .blocked
                    .iter()
                    .map(|ip| Button::new(format!("↩️ Bỏ chặn {ip}"), format!("n:{}:{ip}", m.id)))
                    .collect();
                self.say_buttons(
                    chat,
                    &format!("Các địa chỉ vừa chặn tại {}. Gỡ cái nào?", m.label()),
                    &buttons,
                );
                String::new()
            }
            _ => {
                self.pick(chat, machines, "N", "Bỏ chặn ở máy nào?");
                String::new()
            }
        }
    }

    fn ask_unlink(&self, chat: i64, machines: &[Machine]) -> String {
        match machines {
            [] => no_machine(),
            _ => {
                self.pick(chat, machines, "u", "Huỷ liên kết máy nào?");
                String::new()
            }
        }
    }

    fn open(&self, chat: i64, machines: &[Machine], rest: &str) -> String {
        if machines.is_empty() {
            return no_machine();
        }
        let mut parts = rest.split_whitespace();
        let ip = parts.next().unwrap_or("");
        // Gõ kèm số phút thì theo người dùng; không gõ thì theo cấu hình máy.
        let asked = parts.next().and_then(|s| s.parse::<u32>().ok());
        let minutes = asked.unwrap_or(0).min(1440);

        if ip.is_empty() {
            // Không nói IP nào: đưa ra những địa chỉ vừa xin đăng nhập, vì
            // gần như bao giờ cũng là một trong số đó.
            return match machines {
                [m] => self.offer_knocks(chat, m),
                _ => {
                    self.pick(chat, machines, "k", "Cho phép ở máy nào?");
                    String::new()
                }
            };
        }

        if IpAddr::from_str(ip).is_err() {
            return format!("⚠️ \"{ip}\" không phải một địa chỉ IP. Ví dụ: /open 1.2.3.4");
        }

        match machines {
            [m] => {
                self.store.push_cmd(&m.id, Cmd::open(ip, minutes, "lệnh /mo"));
                let shown = if minutes == 0 { m.lease() } else { minutes };
                format!(
                    "🔓 Đã cho {ip} đăng nhập {}.\n\nCổng mở {shown} phút để kết nối; quyền \
                     tự gia hạn trong lúc còn phiên.{}",
                    m.label(),
                    late(m)
                )
            }
            _ => {
                let buttons: Vec<Button> = machines
                    .iter()
                    .map(|m| Button::new(m.label(), format!("o:{}:{ip}|{minutes}", m.id)))
                    .collect();
                self.say_buttons(chat, &format!("Cho {ip} đăng nhập vào máy nào?"), &buttons);
                String::new()
            }
        }
    }

    /// Đưa ra danh sách IP vừa xin đăng nhập vào một máy, mỗi IP một nút.
    fn offer_knocks(&self, chat: i64, m: &Machine) -> String {
        let fresh = self.store.get(&m.id).unwrap_or_else(|| m.clone());
        if fresh.knocks.is_empty() {
            return format!(
                "Chưa có yêu cầu đăng nhập nào vào {} gần đây.\n\n\
                 Muốn cho phép một địa chỉ cụ thể thì gõ:\n/open 1.2.3.4",
                m.label()
            );
        }
        let t = now();
        let buttons: Vec<Button> = fresh
            .knocks
            .iter()
            .map(|k| {
                Button::new(
                    format!("✅ {} — {} trước", k.ip, ago(t.saturating_sub(k.at))),
                    format!("o:{}:{}|0", m.id, k.ip),
                )
            })
            .collect();
        self.say_buttons(
            chat,
            &format!(
                "Các địa chỉ vừa xin đăng nhập vào {}. Cho phép địa chỉ nào? Cổng sẽ mở {} phút.",
                m.label(),
                m.lease()
            ),
            &buttons,
        );
        String::new()
    }

    /// Gửi một hàng nút để chọn máy, mỗi nút mang sẵn động từ sẽ làm.
    fn pick(&self, chat: i64, machines: &[Machine], verb: &str, prompt: &str) {
        let buttons: Vec<Button> = machines
            .iter()
            .map(|m| Button::new(m.label(), format!("{verb}:{}:", m.id)))
            .collect();
        self.say_buttons(chat, prompt, &buttons);
    }

    // ---------------------------------------------------------------- nút

    /// Trả về (chữ hiện lên trên nút bấm, nội dung viết đè tin nhắn cũ).
    fn on_press(&self, u: &Update, data: &str) -> (String, Option<String>) {
        let mut it = data.splitn(3, ':');
        let verb = it.next().unwrap_or("");
        let mid = it.next().unwrap_or("");
        let arg = it.next().unwrap_or("");

        let Some(m) = self.store.get(mid) else {
            return ("Máy này không còn".into(), Some("Máy này không còn.".into()));
        };
        // Nút cũ trong một cuộc trò chuyện cũ không được điều khiển máy của
        // người khác: chủ của máy mới là người bấm được.
        if m.chat != u.chat {
            return (
                "Máy này không còn liên kết với bạn".into(),
                Some("Máy này không còn liên kết với tài khoản của bạn.".into()),
            );
        }

        let who = if u.from_name.is_empty() {
            format!("id {}", u.from)
        } else {
            u.from_name.clone()
        };

        match verb {
            "o" => {
                let (ip, minutes) = match arg.split_once('|') {
                    Some((ip, mm)) => (ip, mm.parse().unwrap_or(0)),
                    None => (arg, 0),
                };
                if IpAddr::from_str(ip).is_err() {
                    return ("Địa chỉ không hợp lệ".into(), None);
                }
                self.store.push_cmd(&m.id, Cmd::open(ip, minutes, &who));
                // 0 nghĩa là "theo cấu hình của máy"; hiện lại con số thật
                // chứ không in số 0 ra cho người dùng đọc.
                let minutes = if minutes == 0 { m.lease() } else { minutes };
                (
                    format!("Đã mở cho {ip}"),
                    Some(format!(
                        "🔓 Đã cho {ip} đăng nhập {} — {who} duyệt.\n\n\
                         Cổng mở {minutes} phút để kết nối. Vào được rồi thì cứ làm việc — \
                         quyền tự gia hạn trong lúc còn phiên, và hết hạn {minutes} phút sau \
                         khi bạn ngắt kết nối.{}",
                        m.label(),
                        late(&m)
                    )),
                )
            }
            "b" => {
                let ip = arg;
                if IpAddr::from_str(ip).is_err() {
                    return ("Địa chỉ không hợp lệ".into(), None);
                }
                self.store.push_cmd(&m.id, Cmd::block(ip, &who));
                self.store.remember_block(&m.id, ip);
                // Kèm sẵn đường gỡ. Chặn nhầm chính địa chỉ của mình là mất
                // luôn đường vào máy để mà mở app ra bỏ chặn, nên lối thoát
                // phải nằm ngay đây chứ không phải trong app.
                self.say_buttons(
                    u.chat,
                    &format!(
                        "🚫 Đã chặn {ip} tại {} — {who} bấm.\n\n\
                         Địa chỉ này mất mọi đường vào máy, kể cả khi gõ đúng mật khẩu.\n\
                         Bấm nhầm thì gỡ lại ngay bên dưới, hoặc nhắn /unblock bất cứ lúc nào.{}",
                        m.label(),
                        late(&m)
                    ),
                    &[Button::new("↩️ Bỏ chặn lại", format!("n:{}:{ip}", m.id))],
                );
                (format!("Đã chặn {ip}"), None)
            }
            "n" => {
                let ip = arg;
                if IpAddr::from_str(ip).is_err() {
                    return ("Địa chỉ không hợp lệ".into(), None);
                }
                self.store.push_cmd(&m.id, Cmd::unblock(ip, &who));
                self.store.forget_block(&m.id, ip);
                (
                    format!("Đã bỏ chặn {ip}"),
                    Some(format!(
                        "↩️ Đã bỏ chặn {ip} tại {} — {who} bấm.{}",
                        m.label(),
                        late(&m)
                    )),
                )
            }
            "c" => {
                self.store.push_cmd(&m.id, Cmd::simple("close", &who));
                (
                    "Đã đóng".into(),
                    Some(format!(
                        "🔒 Đã khoá cổng {} và thu hồi hết quyền — {who} bấm.{}",
                        m.label(),
                        late(&m)
                    )),
                )
            }
            "s" => {
                let line = if m.status.is_empty() {
                    "Máy chưa báo trạng thái về.".to_string()
                } else {
                    m.status.clone()
                };
                ("".into(), Some(format!("{}\n{line}", m.label())))
            }
            "k" => {
                self.offer_knocks(u.chat, &m);
                ("".into(), None)
            }
            "N" => {
                self.offer_unblock(u.chat, std::slice::from_ref(&m));
                ("".into(), None)
            }
            "u" => {
                self.say_buttons(
                    u.chat,
                    &format!(
                        "Huỷ liên kết {}?\n\nSau khi huỷ, máy sẽ tắt duyệt đăng nhập và mở \
                         lại cổng RDP theo danh sách IP tĩnh của nó. Nếu danh sách đó không có \
                         địa chỉ của bạn thì bạn sẽ mất đường vào máy.",
                        m.label()
                    ),
                    &[
                        Button::new("Huỷ liên kết", format!("U:{}:", m.id)),
                        Button::new("Thôi", format!("x:{}:", m.id)),
                    ],
                );
                ("".into(), None)
            }
            "U" => {
                // Cắt liên kết TRƯỚC rồi mới xếp lệnh: `unlink` dọn sạch hộp
                // lệnh, làm ngược lại thì chính lệnh này bị xoá mất.
                self.store.unlink(&m.id);
                self.store.push_cmd(&m.id, Cmd::simple("unlink", &who));
                (
                    "Đã huỷ liên kết".into(),
                    Some(format!(
                        "Đã huỷ liên kết {} — {who} bấm.\n\nMáy sẽ tắt duyệt đăng nhập và mở \
                         lại cổng theo danh sách IP tĩnh ngay khi nhận được tin.",
                        m.label()
                    )),
                )
            }
            // Bỏ qua thì xoá hẳn tin báo. Để lại một dòng "thôi không làm
            // gì cả" chỉ là thêm rác vào đúng chỗ người dùng vừa dọn.
            "x" => {
                self.bot.delete(u.chat, u.message);
                ("Đã bỏ qua".into(), None)
            }
            _ => ("Nút này không còn dùng được".into(), None),
        }
    }

    // ------------------------------------------------------------- tin báo

    /// Có người xin đăng nhập vào cổng RDP đang khoá.
    pub fn notify_knock(&self, m: &Machine, ip: &str) {
        let text = format!(
            "🔔 Yêu cầu đăng nhập RDP\n\n\
             🖥 {}\n\
             🌐 {ip}\n\n\
             Là bạn thì bấm Cho phép — cổng mở {} phút để bạn kết nối.\n\
             Không phải bạn thì bỏ qua, cổng vẫn khoá.",
            m.label(),
            m.lease()
        );
        // Một nút duyệt, không bắt chọn thời hạn. Thời hạn là một thiết lập
        // trong app, không phải quyết định đưa ra lúc điện thoại đang rung.
        // Gửi 0 để máy tự lấy cấu hình của nó: người dùng đổi thiết lập thì
        // có hiệu lực ngay, không phải đợi máy chủ biết.
        let buttons = vec![
            Button::new(
                "✅ Cho phép vào".to_string(),
                format!("o:{}:{ip}|0", m.id),
            ),
            Button::new("🚫 Chặn hẳn IP này", format!("b:{}:{ip}", m.id)),
            Button::new("✖️ Bỏ qua", format!("x:{}:", m.id)),
        ];
        self.notice(m, &text, &buttons);
    }

    /// Có người đăng nhập được vào máy.
    pub fn notify_login(&self, m: &Machine, user: &str, ip: &str) {
        let text = format!(
            "✅ Đã đăng nhập thành công\n\n\
             🖥 {}\n\
             👤 {user}\n\
             🌐 {ip}\n\n\
             Không phải bạn? Khoá cổng rồi đổi mật khẩu ngay.",
            m.label()
        );
        let mut buttons = vec![Button::new("🔒 Khoá cổng ngay", format!("c:{}:", m.id))];
        // Đăng nhập tại console không có địa chỉ nào để chặn, nên không bày
        // ra một cái nút bấm vào thì báo lỗi.
        if IpAddr::from_str(ip).is_ok() {
            buttons.push(Button::new("🚫 Chặn hẳn IP này", format!("b:{}:{ip}", m.id)));
        }
        self.notice(m, &text, &buttons);
    }

    /// Máy vừa tự chặn một địa chỉ dò mật khẩu.
    pub fn notify_blocked(&self, m: &Machine, ip: &str, tries: u32) {
        let text = format!(
            "🛡 Đã tự chặn một địa chỉ dò mật khẩu\n\n\
             🖥 {}\n\
             🌐 {ip} — sai {tries} lần",
            m.label()
        );
        self.notice(m, &text, &[]);
    }

    /// Gửi một tin báo: bỏ qua bản sao, và dọn tin báo cũ của cùng máy.
    fn notice(&self, m: &Machine, text: &str, buttons: &[Button]) {
        if !m.linked() {
            return;
        }
        if !self.store.allow_notice(&m.id, text) {
            return;
        }
        self.say_once(m, MsgKind::Notice, text, buttons);
    }

    /// Vừa nhận thêm một máy.
    ///
    /// Nói rõ tên máy và địa chỉ: ai bị lừa dán mã của người lạ thì đây là
    /// chỗ họ nhìn thấy một cái tên không phải của mình.
    pub fn notify_claimed(&self, m: &Machine) {
        if !m.linked() {
            return;
        }
        self.say(
            m.chat,
            &format!(
                "🤝 Đã nhận máy\n\n\
                 🖥 {}\n\
                 💽 {}\n\
                 🌐 {}\n\n\
                 Không phải máy của bạn? Nhắn /huy để bỏ ngay.\n\n\
                 Từ giờ mỗi lần có người xin đăng nhập RDP vào máy này, bạn sẽ nhận được \
                 tin ở đây kèm nút duyệt.",
                m.label(),
                if m.os.is_empty() { "không rõ" } else { &m.os },
                if m.last_ip.is_empty() { "không rõ" } else { &m.last_ip },
            ),
        );
    }

    /// Máy chủ vừa huỷ liên kết theo yêu cầu từ phía máy.
    pub fn notify_unlinked(&self, m: &Machine) {
        if !m.linked() {
            return;
        }
        self.say(
            m.chat,
            &format!(
                "🔌 {} đã huỷ liên kết từ phía máy chủ.\n\n\
                 Bot sẽ không nhận thêm lệnh nào cho máy này nữa.",
                m.label()
            ),
        );
    }
}

// -------------------------------------------------------------- hàm thuần

/// Tách `/lenh@tenbot  phần còn lại` thành `("/lenh", "phần còn lại")`.
///
/// Trong nhóm, Telegram đính `@tenbot` vào sau lệnh; chữ hoa chữ thường cũng
/// do bàn phím điện thoại quyết định chứ không do người gõ.
fn split_command(text: &str) -> (String, String) {
    let text = text.trim();
    let (head, rest) = match text.split_once(char::is_whitespace) {
        Some((h, r)) => (h, r.trim()),
        None => (text, ""),
    };
    let head = head.split('@').next().unwrap_or(head).to_lowercase();
    (head, rest.to_string())
}

/// Một chuỗi có đúng dáng mã nhận máy không: 8 ký tự trong bảng chữ của mã.
///
/// Bỏ qua gạch nối và khoảng trắng, vì bot hiện mã dưới dạng `ABCD-2345` và
/// người dùng hay chép nguyên cả dấu gạch.
fn looks_like_code(s: &str) -> bool {
    let s: String = s.chars().filter(|c| *c != '-' && !c.is_whitespace()).collect();
    s.chars().count() == 8
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() && !"IOio01".contains(c))
}

/// "3 phút", "2 giờ", "4 ngày" — đủ để biết chuyện vừa xảy ra hay đã lâu.
fn ago(secs: u64) -> String {
    match secs {
        0..=59 => format!("{secs} giây"),
        60..=3599 => format!("{} phút", secs / 60),
        3600..=86399 => format!("{} giờ", secs / 3600),
        _ => format!("{} ngày", secs / 86400),
    }
}

/// Câu nhắc thêm khi máy đang không liên lạc được.
fn late(m: &Machine) -> String {
    if m.alive(now()) {
        String::new()
    } else {
        "\n\nLưu ý: máy đang không báo về, lệnh sẽ chạy khi máy online lại.".to_string()
    }
}

fn no_machine() -> String {
    "👋 Chưa có máy nào liên kết với tài khoản này.\n\n\
     Nhắn /add để lấy mã, rồi dán mã đó vào VPS Manager trên máy chủ \
     (thẻ \"Đăng nhập nâng cao\")."
        .to_string()
}

/// Chia mã thành hai cụm bốn ký tự cho dễ đọc và dễ gõ lại.
fn group(code: &str) -> String {
    if code.chars().count() != 8 {
        return code.to_string();
    }
    let v: Vec<char> = code.chars().collect();
    format!(
        "{}-{}",
        v[..4].iter().collect::<String>(),
        v[4..].iter().collect::<String>()
    )
}

fn help(machines: &[Machine]) -> String {
    if machines.is_empty() {
        return no_machine();
    }
    "🛡 VPS Manager — duyệt đăng nhập RDP\n\n\
     ➕ /add — lấy mã để thêm một máy\n\
     🖥 /machines — danh sách máy đã liên kết\n\
     ✅ /open — cho phép một địa chỉ đăng nhập\n\
     ✅ /open 1.2.3.4 60 — cho phép địa chỉ đó trong 60 phút\n\
     🔒 /close — khoá cổng, thu hồi hết quyền\n\
     📊 /status — máy đang khoá hay đang mở\n\
     ↩️ /unblock — bỏ chặn một địa chỉ\n\
     🔌 /unlink — huỷ liên kết một máy\n\n\
     Thường thì không phải gõ lệnh nào: có ai xin đăng nhập là bot nhắn ngay kèm nút duyệt."
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tach_duoc_lenh_kem_ten_bot() {
        assert_eq!(split_command("/mo@CloudSunBot 1.2.3.4 60"),
                   ("/mo".to_string(), "1.2.3.4 60".to_string()));
        assert_eq!(split_command("  /DONG  "), ("/dong".to_string(), String::new()));
        assert_eq!(split_command("/start ABCD2345"),
                   ("/start".to_string(), "ABCD2345".to_string()));
    }

    #[test]
    fn nhan_ra_ma_lien_ket_dan_thang() {
        assert!(looks_like_code("ABCD2345"));
        assert!(looks_like_code("  ABCD2345 "));
        assert!(looks_like_code("ABCD-2345"), "bot hiện mã có gạch nối");
        assert!(!looks_like_code("ABCD234"), "bảy ký tự thì không phải");
        assert!(!looks_like_code("ABCD2I45"), "mã không bao giờ có chữ I");
        assert!(!looks_like_code("xin chào"));
        assert!(!looks_like_code("/trangthai"));
    }

    #[test]
    fn doc_khoang_thoi_gian_cho_nguoi() {
        assert_eq!(ago(5), "5 giây");
        assert_eq!(ago(59), "59 giây");
        assert_eq!(ago(60), "1 phút");
        assert_eq!(ago(3599), "59 phút");
        assert_eq!(ago(3600), "1 giờ");
        assert_eq!(ago(90000), "1 ngày");
    }

    #[test]
    fn chia_ma_thanh_hai_cum_cho_de_doc() {
        assert_eq!(group("ABCD2345"), "ABCD-2345");
        // Mã dài khác thường thì để nguyên, còn hơn cắt sai chỗ.
        assert_eq!(group("ABC"), "ABC");
    }

    #[test]
    fn du_lieu_nut_nam_trong_gioi_han_64_byte_cua_telegram() {
        // Mã máy 16 ký tự, IPv6 dài nhất 45 ký tự, thời hạn 4 chữ số.
        let data = format!(
            "o:{}:{}|{}",
            "0123456789abcdef", "2001:0db8:85a3:0000:0000:8a2e:0370:7334", 1440
        );
        assert!(
            data.len() <= 64,
            "dữ liệu nút dài {} byte, Telegram chỉ cho 64",
            data.len()
        );
    }
}
