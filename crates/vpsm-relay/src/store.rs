//! Kho dữ liệu: danh sách máy, liên kết Telegram và hộp lệnh chờ gửi.
//!
//! Một tệp JSON duy nhất, giữ cả trong bộ nhớ. Dữ liệu ở đây bé và thay đổi
//! thưa (đăng ký máy, liên kết, một dòng trạng thái mỗi vài giây), nên một
//! cơ sở dữ liệu thật chỉ thêm thứ phải cài trên máy chủ mà không đổi được
//! gì. Mốc để nghĩ lại: khoảng mười nghìn máy, lúc đó mỗi lần ghi cả tệp
//! bắt đầu thành chuyện.

use crate::ids;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// Số lệnh chờ tối đa của một máy. Máy mất mạng lâu thì lệnh cũ vô nghĩa,
/// giữ lại chỉ để đến lúc máy sống lại nó cho một IP của hôm qua vào.
const MAX_OUTBOX: usize = 8;

/// Số máy tối đa một người Telegram được quản.
const MAX_PER_CHAT: usize = 32;

/// Mã liên kết sống bao lâu.
pub const CODE_SECS: u64 = 600;

/// Hạn một lần duyệt khi máy chưa kịp báo cấu hình của nó lên.
pub const DEFAULT_LEASE_MINUTES: u32 = 15;

/// Máy đăng ký rồi bỏ đó, không liên kết, quá hạn này thì xoá.
const ORPHAN_SECS: u64 = 7 * 24 * 3600;

/// Lệnh chờ quá hạn này thì bỏ, dù máy chưa nhận.
const CMD_TTL_SECS: u64 = 300;

/// Cùng một IP xin đăng nhập lại trong khoảng này thì không nhắn nữa.
const KNOCK_QUIET_SECS: u64 = 600;

/// Nhớ nhiều nhất bấy nhiêu IP vừa xin đăng nhập, để `/mo` có sẵn nút bấm.
const MAX_KNOCKS: usize = 5;

/// Cùng một tin báo cho cùng một máy trong khoảng này thì bỏ qua.
///
/// Agent giao sự kiện theo kiểu "ít nhất một lần": nó chỉ xoá sự kiện khỏi
/// hàng sau khi máy chủ trả lời, nên một lần mất gói trả lời là nó gửi lại
/// nguyên vẹn. Không có cửa chặn này thì đường truyền chập chờn biến thành
/// một chuỗi tin nhắn giống hệt nhau.
const NOTICE_QUIET_SECS: u64 = 120;

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Một việc người dùng đã duyệt trên Telegram, chờ máy đến lấy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Cmd {
    #[serde(default)]
    pub id: String,
    /// `open` | `close` | `block` | `unblock` | `unlink`
    pub kind: String,
    #[serde(default)]
    pub ip: String,
    #[serde(default)]
    pub minutes: u32,
    /// Ai đã duyệt, để ghi vào nhật ký của máy.
    #[serde(default)]
    pub by: String,
    #[serde(default)]
    pub at: u64,
}

impl Cmd {
    pub fn open(ip: &str, minutes: u32, by: &str) -> Self {
        Self {
            id: String::new(),
            kind: "open".into(),
            ip: ip.to_string(),
            minutes,
            by: by.to_string(),
            at: 0,
        }
    }

    pub fn block(ip: &str, by: &str) -> Self {
        Self {
            id: String::new(),
            kind: "block".into(),
            ip: ip.to_string(),
            minutes: 0,
            by: by.to_string(),
            at: 0,
        }
    }

    pub fn unblock(ip: &str, by: &str) -> Self {
        Self {
            id: String::new(),
            kind: "unblock".into(),
            ip: ip.to_string(),
            minutes: 0,
            by: by.to_string(),
            at: 0,
        }
    }

    pub fn simple(kind: &str, by: &str) -> Self {
        Self {
            id: String::new(),
            kind: kind.to_string(),
            ip: String::new(),
            minutes: 0,
            by: by.to_string(),
            at: 0,
        }
    }
}

/// Một lần có người xin đăng nhập vào cổng RDP đang khoá.
#[derive(Debug, Clone)]
pub struct Knock {
    pub ip: String,
    pub at: u64,
    /// Lần cuối đã nhắn cho người dùng về IP này. Chặn việc một máy quét
    /// xin đăng nhập trăm lần một phút làm điện thoại rung trăm lần.
    pub told: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Machine {
    pub id: String,
    pub secret_hash: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub os: String,
    /// 0 nghĩa là chưa liên kết với ai.
    #[serde(default)]
    pub chat: i64,
    #[serde(default)]
    pub chat_name: String,
    #[serde(default)]
    pub created: u64,
    #[serde(default)]
    pub last_seen: u64,
    #[serde(default)]
    pub last_ip: String,
    /// Một dòng máy tự mô tả mình, hiện lại khi người dùng hỏi trạng thái.
    #[serde(default)]
    pub status: String,
    /// Một lần duyệt cho vào bao nhiêu phút, theo cấu hình của máy.
    #[serde(default)]
    pub lease_minutes: u32,
    #[serde(default)]
    pub outbox: Vec<Cmd>,
    /// Các IP vừa xin đăng nhập cổng RDP, mới nhất đứng đầu.
    ///
    /// Không ghi xuống đĩa: đây là thứ của vài phút vừa rồi, khởi động lại
    /// máy chủ thì nó cũng hết ý nghĩa.
    #[serde(skip)]
    pub knocks: Vec<Knock>,

    /// Tin báo gần nhất đã gửi: nội dung rút gọn và lúc gửi. Dùng để bỏ qua
    /// bản sao do agent gửi lại.
    #[serde(skip)]
    pub last_notice: (String, u64),

    /// `message_id` của tin báo đang hiển thị. Gửi tin mới thì xoá tin này
    /// đi, để trong khung chat luôn chỉ có một tin báo sống của mỗi máy.
    #[serde(skip)]
    pub notice_msg: i64,

    /// `message_id` của câu trả lời lệnh gần nhất, cũng xoá theo kiểu trên.
    #[serde(skip)]
    pub reply_msg: i64,

    /// Các IP vừa bị chặn TỪ TELEGRAM, mới nhất đứng đầu.
    ///
    /// Không ghi xuống đĩa và không phải toàn bộ danh sách chặn của máy —
    /// chỉ đủ để `/bochan` dựng sẵn nút gỡ cho cái vừa bấm nhầm.
    #[serde(skip)]
    pub blocked: Vec<String>,
}

impl Machine {
    /// Hạn một lần duyệt. Máy chưa kịp báo thì lấy mặc định chung.
    pub fn lease(&self) -> u32 {
        if self.lease_minutes == 0 {
            DEFAULT_LEASE_MINUTES
        } else {
            self.lease_minutes
        }
    }

    pub fn linked(&self) -> bool {
        self.chat != 0
    }

    /// Tên để hiện trong tin nhắn: tên máy, kèm 4 ký tự cuối của mã để phân
    /// biệt hai máy trùng tên.
    pub fn label(&self) -> String {
        let tail: String = {
            let mut v: Vec<char> = self.id.chars().rev().take(4).collect();
            v.reverse();
            v.into_iter().collect()
        };
        if self.name.is_empty() {
            format!("máy {tail}")
        } else {
            format!("{} · {tail}", self.name)
        }
    }

    /// Máy có còn báo về trong vòng hai phút không.
    pub fn alive(&self, now: u64) -> bool {
        now.saturating_sub(self.last_seen) <= 120
    }
}

/// Một phiếu nhận máy: người dùng đã xin mã trên Telegram, đang chờ gõ mã
/// đó vào một máy nào đó.
///
/// Phiếu thuộc về CHAT chứ không thuộc về máy: lúc người dùng xin mã thì
/// chưa có máy nào liên quan, nên không có chỗ nào khác để gắn nó vào.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claim {
    pub code: String,
    pub chat: i64,
    #[serde(default)]
    pub chat_name: String,
    pub until: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Db {
    #[serde(default)]
    machines: Vec<Machine>,
    #[serde(default)]
    claims: Vec<Claim>,
    /// Mốc `getUpdates` đã xử lý tới đâu, để khởi động lại không đọc lại
    /// những lệnh cũ.
    #[serde(default)]
    tg_offset: i64,
}

pub struct Store {
    path: PathBuf,
    db: Mutex<Db>,
    dirty: AtomicBool,
}

impl Store {
    /// Đọc kho từ đĩa. Tệp chưa có thì bắt đầu từ rỗng; tệp hỏng thì dừng
    /// hẳn chứ không âm thầm bỏ hết liên kết của khách.
    pub fn open(path: &Path) -> std::io::Result<Self> {
        let db = match std::fs::read_to_string(path) {
            Ok(s) => serde_json::from_str(&s).map_err(|e| {
                std::io::Error::other(format!("{} hỏng, không đọc được: {e}", path.display()))
            })?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Db::default(),
            Err(e) => return Err(e),
        };
        Ok(Self {
            path: path.to_path_buf(),
            db: Mutex::new(db),
            dirty: AtomicBool::new(false),
        })
    }

    fn touch(&self) {
        self.dirty.store(true, Ordering::Relaxed);
    }

    /// Ghi xuống đĩa nếu có gì đổi. Ghi ra tệp tạm rồi đổi tên: mất điện
    /// giữa chừng thì tệp cũ vẫn nguyên vẹn, không còn một tệp cụt.
    pub fn flush(&self) -> std::io::Result<()> {
        if !self.dirty.swap(false, Ordering::Relaxed) {
            return Ok(());
        }
        let text = {
            let db = self.db.lock().expect("kho bị nhiễm độc");
            serde_json::to_string_pretty(&*db)?
        };
        let tmp = self.path.with_extension("tmp");
        {
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(text.as_bytes())?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, &self.path)
    }

    pub fn tg_offset(&self) -> i64 {
        self.db.lock().expect("kho bị nhiễm độc").tg_offset
    }

    pub fn set_tg_offset(&self, v: i64) {
        self.db.lock().expect("kho bị nhiễm độc").tg_offset = v;
        self.touch();
    }

    /// Đăng ký một máy mới, trả về `(id, bí mật)`. Bí mật chỉ tồn tại ở lần
    /// trả lời này — kho chỉ giữ bản băm.
    pub fn register(&self, name: &str, os: &str, ip: &str) -> (String, String) {
        let id = ids::random_hex(8);
        let secret = ids::random_hex(32);
        let m = Machine {
            id: id.clone(),
            secret_hash: ids::hash(&secret),
            name: clip(name, 64),
            os: clip(os, 64),
            created: now(),
            last_seen: now(),
            last_ip: clip(ip, 45),
            ..Default::default()
        };
        self.db.lock().expect("kho bị nhiễm độc").machines.push(m);
        self.touch();
        (id, secret)
    }

    /// Kiểm tra cặp id/bí mật. Trả về bản sao của máy khi đúng.
    pub fn auth(&self, id: &str, secret: &str) -> Option<Machine> {
        let db = self.db.lock().expect("kho bị nhiễm độc");
        let m = db.machines.iter().find(|m| m.id == id)?;
        if ids::same(&m.secret_hash, &ids::hash(secret)) {
            Some(m.clone())
        } else {
            None
        }
    }

    /// Sửa một máy tại chỗ. Trả `None` khi không còn máy đó.
    pub fn with<T>(&self, id: &str, f: impl FnOnce(&mut Machine) -> T) -> Option<T> {
        let mut db = self.db.lock().expect("kho bị nhiễm độc");
        let m = db.machines.iter_mut().find(|m| m.id == id)?;
        let out = f(m);
        drop(db);
        self.touch();
        Some(out)
    }

    pub fn get(&self, id: &str) -> Option<Machine> {
        let db = self.db.lock().expect("kho bị nhiễm độc");
        db.machines.iter().find(|m| m.id == id).cloned()
    }

    /// Cấp một phiếu nhận máy cho người vừa nhắn cho bot.
    ///
    /// Mỗi chat chỉ giữ một phiếu: xin mã mới thì mã cũ hết hiệu lực ngay,
    /// để không có chuyện ba cái mã cùng sống mà người dùng quên mất cái nào
    /// là cái vừa xin.
    pub fn new_claim(&self, chat: i64, who: &str) -> String {
        let code = ids::link_code();
        let mut db = self.db.lock().expect("kho bị nhiễm độc");
        db.claims.retain(|c| c.chat != chat && c.until > now());
        db.claims.push(Claim {
            code: code.clone(),
            chat,
            chat_name: clip(who, 64),
            until: now() + CODE_SECS,
        });
        drop(db);
        self.touch();
        code
    }

    /// Một máy gõ mã vào: nối nó với chat đã xin mã đó.
    ///
    /// Trả về `Err` kèm lời giải thích để nói lại cho người dùng, thay vì
    /// một câu "sai mã" chung chung cho mọi nguyên nhân.
    pub fn claim(&self, code: &str, machine_id: &str) -> Result<Machine, String> {
        let code = code.trim().to_uppercase().replace(['-', ' '], "");
        let mut db = self.db.lock().expect("kho bị nhiễm độc");
        let t = now();

        let Some(pos) = db.claims.iter().position(|c| c.code == code) else {
            return Err("Mã không đúng. Nhắn /them cho bot để xin mã mới.".to_string());
        };
        if db.claims[pos].until < t {
            db.claims.remove(pos);
            drop(db);
            self.touch();
            return Err("Mã đã quá hạn (mã chỉ sống 10 phút). Nhắn /them để xin mã mới.".to_string());
        }
        let chat = db.claims[pos].chat;
        let chat_name = db.claims[pos].chat_name.clone();

        let dang_quan = db.machines.iter().filter(|m| m.chat == chat).count();

        let Some(m) = db.machines.iter_mut().find(|m| m.id == machine_id) else {
            return Err("Máy này không còn trong kho máy chủ.".to_string());
        };

        if m.chat == chat {
            db.claims.remove(pos);
            drop(db);
            self.touch();
            return Err("Máy này đã liên kết với bạn rồi.".to_string());
        }
        if m.linked() {
            return Err("Máy này đang liên kết với một tài khoản Telegram khác. Bấm Huỷ \
                        liên kết trên máy trước đã."
                .to_string());
        }
        if dang_quan >= MAX_PER_CHAT {
            return Err(format!(
                "Tài khoản Telegram đó đang quản {MAX_PER_CHAT} máy rồi, nhiều nhất là bấy \
                 nhiêu. Huỷ bớt một máy đã."
            ));
        }

        m.chat = chat;
        m.chat_name = chat_name;
        let out = m.clone();
        db.claims.remove(pos);
        drop(db);
        self.touch();
        Ok(out)
    }

    /// Cắt liên kết. Trả về máy vừa cắt.
    pub fn unlink(&self, id: &str) -> Option<Machine> {
        self.with(id, |m| {
            m.chat = 0;
            m.chat_name.clear();
            m.outbox.clear();
            m.clone()
        })
    }

    pub fn of_chat(&self, chat: i64) -> Vec<Machine> {
        let db = self.db.lock().expect("kho bị nhiễm độc");
        let mut v: Vec<Machine> = db
            .machines
            .iter()
            .filter(|m| m.chat == chat)
            .cloned()
            .collect();
        v.sort_by(|a, b| a.name.cmp(&b.name));
        v
    }

    /// Xếp một lệnh vào hộp chờ của máy.
    pub fn push_cmd(&self, id: &str, mut cmd: Cmd) -> bool {
        cmd.id = ids::random_hex(6);
        cmd.at = now();
        self.with(id, |m| {
            // Đầy thì bỏ lệnh cũ nhất: lệnh mới bao giờ cũng đúng ý người
            // dùng hơn lệnh họ bấm từ mười phút trước.
            if m.outbox.len() >= MAX_OUTBOX {
                m.outbox.remove(0);
            }
            m.outbox.push(cmd);
        })
        .is_some()
    }

    /// Máy đến lấy lệnh: xác nhận những lệnh đã làm xong, nhận phần còn lại.
    pub fn take_cmds(&self, id: &str, ack: &[String]) -> Vec<Cmd> {
        let t = now();
        self.with(id, |m| {
            m.outbox
                .retain(|c| !ack.contains(&c.id) && t.saturating_sub(c.at) <= CMD_TTL_SECS);
            m.outbox.clone()
        })
        .unwrap_or_default()
    }

    /// Ghi nhận một lần xin đăng nhập. Trả `true` nếu nên nhắn cho người dùng.
    pub fn knock(&self, id: &str, ip: &str) -> bool {
        let t = now();
        self.with(id, |m| {
            if let Some(k) = m.knocks.iter_mut().find(|k| k.ip == ip) {
                k.at = t;
                if t.saturating_sub(k.told) < KNOCK_QUIET_SECS {
                    return false;
                }
                k.told = t;
                return true;
            }
            m.knocks.insert(
                0,
                Knock {
                    ip: ip.to_string(),
                    at: t,
                    told: t,
                },
            );
            m.knocks.truncate(MAX_KNOCKS);
            true
        })
        .unwrap_or(false)
    }

    /// Tin báo này có phải bản sao của tin vừa gửi không.
    ///
    /// Trả `true` khi NÊN gửi; `false` khi vừa gửi đúng nội dung đó.
    pub fn allow_notice(&self, id: &str, body: &str) -> bool {
        let t = now();
        self.with(id, |m| {
            if m.last_notice.0 == body && t.saturating_sub(m.last_notice.1) < NOTICE_QUIET_SECS {
                return false;
            }
            m.last_notice = (body.to_string(), t);
            true
        })
        .unwrap_or(false)
    }

    /// Đổi `message_id` đang nhớ, trả về id cũ để bên gọi xoá nó đi.
    pub fn swap_msg(&self, id: &str, kind: MsgKind, new: i64) -> i64 {
        self.with(id, |m| {
            let slot = match kind {
                MsgKind::Notice => &mut m.notice_msg,
                MsgKind::Reply => &mut m.reply_msg,
            };
            std::mem::replace(slot, new)
        })
        .unwrap_or(0)
    }

    /// Ghi nhớ một IP vừa bị chặn từ Telegram.
    pub fn remember_block(&self, id: &str, ip: &str) {
        self.with(id, |m| {
            m.blocked.retain(|x| x != ip);
            m.blocked.insert(0, ip.to_string());
            m.blocked.truncate(MAX_KNOCKS);
        });
    }

    /// Quên một IP vừa được bỏ chặn.
    pub fn forget_block(&self, id: &str, ip: &str) {
        self.with(id, |m| m.blocked.retain(|x| x != ip));
    }

    /// Dọn máy đăng ký rồi bỏ đó. Gọi định kỳ.
    pub fn sweep(&self) -> usize {
        let t = now();
        let mut db = self.db.lock().expect("kho bị nhiễm độc");
        let before = db.machines.len();
        db.machines
            .retain(|m| m.linked() || t.saturating_sub(m.last_seen) < ORPHAN_SECS);
        let gone = before - db.machines.len();
        db.claims.retain(|c| c.until > t);
        drop(db);
        if gone > 0 {
            self.touch();
        }
        gone
    }

    /// Số máy, và số máy đã liên kết — chỉ để ghi một dòng nhật ký.
    pub fn counts(&self) -> (usize, usize) {
        let db = self.db.lock().expect("kho bị nhiễm độc");
        (
            db.machines.len(),
            db.machines.iter().filter(|m| m.linked()).count(),
        )
    }
}

/// Hai chỗ nhớ `message_id` của mỗi máy.
#[derive(Debug, Clone, Copy)]
pub enum MsgKind {
    /// Tin báo do máy chủ tự gửi: xin đăng nhập, đăng nhập, chặn IP.
    Notice,
    /// Câu trả lời cho một lệnh người dùng gõ.
    Reply,
}

/// Cắt chuỗi người dùng gửi lên theo số KÝ TỰ, không theo byte: cắt giữa một
/// ký tự tiếng Việt sẽ cho ra chuỗi không hợp lệ.
pub fn clip(s: &str, n: usize) -> String {
    s.trim().chars().take(n).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Tam {
        store: Store,
        path: PathBuf,
    }

    impl Drop for Tam {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    fn tam() -> Tam {
        let path =
            std::env::temp_dir().join(format!("vpsm-relay-test-{}.json", ids::random_hex(6)));
        Tam {
            store: Store::open(&path).expect("mở được kho rỗng"),
            path,
        }
    }

    #[test]
    fn dang_ky_roi_xac_thuc_duoc() {
        let t = tam();
        let (id, secret) = t.store.register("VPS-1", "Windows", "1.2.3.4");
        assert!(t.store.auth(&id, &secret).is_some());
        assert!(
            t.store.auth(&id, "bi-mat-sai").is_none(),
            "sai bí mật phải trượt"
        );
        assert!(t.store.auth("khong-co", &secret).is_none());
    }

    #[test]
    fn ma_nhan_may_dung_mot_lan_roi_het() {
        let t = tam();
        let (id, _) = t.store.register("VPS-1", "Windows", "1.2.3.4");
        let code = t.store.new_claim(555, "@toi");

        let m = t.store.claim(&code, &id).expect("lần đầu phải nhận");
        assert_eq!(m.chat, 555);
        assert_eq!(m.chat_name, "@toi");

        let (id2, _) = t.store.register("VPS-2", "Windows", "1.2.3.4");
        assert!(
            t.store.claim(&code, &id2).is_err(),
            "mã đã dùng thì không nhận thêm máy thứ hai"
        );
    }

    #[test]
    fn ma_nhan_may_bo_qua_gach_noi_va_chu_thuong() {
        let t = tam();
        let (id, _) = t.store.register("VPS-1", "Windows", "1.2.3.4");
        let code = t.store.new_claim(555, "@toi");
        let go = format!("{}-{}", code[..4].to_lowercase(), code[4..].to_lowercase());
        assert!(
            t.store.claim(&go, &id).is_ok(),
            "người dùng gõ lại mã kiểu gì cũng phải nhận: {go}"
        );
    }

    #[test]
    fn ma_qua_han_thi_tu_choi() {
        let t = tam();
        let (id, _) = t.store.register("VPS-1", "Windows", "1.2.3.4");
        let code = t.store.new_claim(555, "@toi");
        {
            let mut db = t.store.db.lock().expect("đọc được");
            db.claims[0].until = now() - 1;
        }
        let why = t.store.claim(&code, &id).expect_err("phải từ chối");
        assert!(why.contains("quá hạn"), "lý do phải nói rõ: {why}");
    }

    #[test]
    fn xin_ma_moi_thi_ma_cu_het_hieu_luc() {
        let t = tam();
        let (id, _) = t.store.register("VPS-1", "Windows", "1.2.3.4");
        let cu = t.store.new_claim(555, "@toi");
        let moi = t.store.new_claim(555, "@toi");
        assert!(t.store.claim(&cu, &id).is_err(), "mã cũ phải chết");
        assert!(t.store.claim(&moi, &id).is_ok());
    }

    #[test]
    fn mot_may_chi_thuoc_mot_nguoi() {
        let t = tam();
        let (id, _) = t.store.register("VPS-1", "Windows", "1.2.3.4");
        let a = t.store.new_claim(111, "@a");
        t.store.claim(&a, &id).expect("người đầu nhận được");

        let b = t.store.new_claim(222, "@b");
        let why = t.store.claim(&b, &id).expect_err("người thứ hai phải trượt");
        assert!(why.contains("khác"), "{why}");

        // Huỷ xong thì người khác nhận được, đó là lúc sang tay máy.
        t.store.unlink(&id);
        let b2 = t.store.new_claim(222, "@b");
        assert!(t.store.claim(&b2, &id).is_ok());
    }

    #[test]
    fn mot_nguoi_quan_duoc_nhieu_may() {
        let t = tam();
        for i in 0..3 {
            let (id, _) = t.store.register(&format!("VPS-{i}"), "Windows", "1.2.3.4");
            let code = t.store.new_claim(999, "@toi");
            t.store.claim(&code, &id).expect("máy nào cũng nhận được");
        }
        assert_eq!(t.store.of_chat(999).len(), 3);
    }

    #[test]
    fn hop_lenh_khong_phinh_vo_han() {
        let t = tam();
        let (id, _) = t.store.register("VPS-1", "Windows", "1.2.3.4");
        for i in 0..20 {
            t.store
                .push_cmd(&id, Cmd::open(&format!("10.0.0.{i}"), 15, "@toi"));
        }
        let cmds = t.store.take_cmds(&id, &[]);
        assert_eq!(cmds.len(), MAX_OUTBOX);
        assert_eq!(cmds[0].ip, "10.0.0.12", "lệnh cũ nhất bị đẩy ra trước");

        let ids: Vec<String> = cmds.iter().map(|c| c.id.clone()).collect();
        assert!(
            t.store.take_cmds(&id, &ids).is_empty(),
            "xác nhận xong thì hộp phải rỗng"
        );
    }

    #[test]
    fn lenh_qua_han_tu_roi_khoi_hop() {
        let t = tam();
        let (id, _) = t.store.register("VPS-1", "Windows", "1.2.3.4");
        t.store.push_cmd(&id, Cmd::open("10.0.0.1", 15, "@toi"));
        t.store.with(&id, |m| m.outbox[0].at = now() - CMD_TTL_SECS - 1);
        assert!(
            t.store.take_cmds(&id, &[]).is_empty(),
            "lệnh của năm phút trước không còn đúng ý ai"
        );
    }

    #[test]
    fn huy_lien_ket_xoa_sach_dau_vet() {
        let t = tam();
        let (id, _) = t.store.register("VPS-1", "Windows", "1.2.3.4");
        let code = t.store.new_claim(111, "@a");
        t.store.claim(&code, &id).expect("liên kết được");
        t.store.push_cmd(&id, Cmd::open("10.0.0.1", 15, "@a"));

        let m = t.store.unlink(&id).expect("có máy");
        assert_eq!(m.chat, 0);
        assert!(m.outbox.is_empty(), "lệnh của chủ cũ không được chạy tiếp");
        assert!(t.store.of_chat(111).is_empty());
    }

    #[test]
    fn go_cua_don_dap_chi_nhan_mot_lan() {
        let t = tam();
        let (id, _) = t.store.register("VPS-1", "Windows", "1.2.3.4");
        assert!(t.store.knock(&id, "9.9.9.9"), "lần đầu phải nhắn");
        assert!(!t.store.knock(&id, "9.9.9.9"), "ngay sau đó thì thôi");
        assert!(t.store.knock(&id, "8.8.8.8"), "IP khác thì vẫn nhắn");

        t.store.with(&id, |m| {
            for k in &mut m.knocks {
                k.told = now() - KNOCK_QUIET_SECS - 1;
            }
        });
        assert!(t.store.knock(&id, "9.9.9.9"), "im một lúc rồi thì nhắn lại");
    }

    #[test]
    fn chi_nho_nam_ip_go_cua_gan_nhat() {
        let t = tam();
        let (id, _) = t.store.register("VPS-1", "Windows", "1.2.3.4");
        for i in 0..12 {
            t.store.knock(&id, &format!("7.7.7.{i}"));
        }
        let m = t.store.get(&id).expect("có máy");
        assert_eq!(m.knocks.len(), MAX_KNOCKS);
        assert_eq!(m.knocks[0].ip, "7.7.7.11", "mới nhất đứng đầu");
    }

    #[test]
    fn bo_qua_tin_bao_trung_nhung_nhan_tin_khac() {
        let t = tam();
        let (id, _) = t.store.register("VPS-1", "Windows", "1.2.3.4");

        assert!(t.store.allow_notice(&id, "có người xin đăng nhập 1.1.1.1"));
        assert!(
            !t.store.allow_notice(&id, "có người xin đăng nhập 1.1.1.1"),
            "agent gửi lại y hệt thì không nhắn lần hai"
        );
        assert!(
            t.store.allow_notice(&id, "có người xin đăng nhập 2.2.2.2"),
            "nội dung khác thì vẫn phải nhắn"
        );

        // Im một lúc rồi thì tin cũ được nhắn lại — có thể là chuyện mới
        // xảy ra thật, không còn là bản sao của lần gửi hỏng.
        t.store
            .with(&id, |m| m.last_notice.1 = now() - NOTICE_QUIET_SECS - 1);
        assert!(t.store.allow_notice(&id, "có người xin đăng nhập 2.2.2.2"));
    }

    #[test]
    fn nho_va_tra_lai_ma_tin_nhan_cu_de_xoa() {
        let t = tam();
        let (id, _) = t.store.register("VPS-1", "Windows", "1.2.3.4");

        assert_eq!(t.store.swap_msg(&id, MsgKind::Notice, 11), 0, "lần đầu chưa có gì để xoá");
        assert_eq!(t.store.swap_msg(&id, MsgKind::Notice, 22), 11);

        // Hai chỗ nhớ tách nhau: trả lời lệnh không đụng tới tin báo.
        assert_eq!(t.store.swap_msg(&id, MsgKind::Reply, 33), 0);
        assert_eq!(t.store.swap_msg(&id, MsgKind::Notice, 44), 22);
        assert_eq!(t.store.swap_msg(&id, MsgKind::Reply, 55), 33);
    }

    #[test]
    fn don_may_dang_ky_roi_bo_do() {
        let t = tam();
        let (bo, _) = t.store.register("bỏ hoang", "Windows", "1.2.3.4");
        let (giu, _) = t.store.register("đang dùng", "Windows", "1.2.3.4");
        let code = t.store.new_claim(111, "@a");
        t.store.claim(&code, &giu).expect("liên kết được");

        t.store.with(&bo, |m| m.last_seen = now() - ORPHAN_SECS - 1);
        t.store.with(&giu, |m| m.last_seen = now() - ORPHAN_SECS - 1);

        assert_eq!(t.store.sweep(), 1);
        assert!(t.store.get(&bo).is_none());
        assert!(
            t.store.get(&giu).is_some(),
            "máy đã liên kết thì không bao giờ xoá"
        );
    }

    #[test]
    fn ghi_roi_doc_lai_khong_mat_gi() {
        let t = tam();
        let (id, secret) = t.store.register("VPS-1", "Windows", "1.2.3.4");
        let code = t.store.new_claim(111, "@a");
        t.store.claim(&code, &id).expect("liên kết được");
        t.store.flush().expect("ghi được");

        let s2 = Store::open(&t.path).expect("đọc lại được");
        assert!(s2.auth(&id, &secret).is_some());
        assert_eq!(s2.of_chat(111).len(), 1);
    }

    #[test]
    fn cat_chuoi_theo_ky_tu_khong_theo_byte() {
        assert_eq!(clip("Máy chủ Hà Nội", 6), "Máy ch");
    }

    #[test]
    fn nhan_may_co_duoi_ma_de_phan_biet_trung_ten() {
        let m = Machine {
            id: "abcdef0123456789".into(),
            name: "VPS Hà Nội".into(),
            ..Default::default()
        };
        assert_eq!(m.label(), "VPS Hà Nội · 6789");
    }
}
