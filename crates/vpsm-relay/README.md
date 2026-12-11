# vpsm-relay — máy chủ trung chuyển

Một tiến trình duy nhất đọc tin nhắn của bot Telegram rồi chia lại cho từng
VPS. Không có nó thì không dùng chung một bot được: `getUpdates` của Telegram
là hàng đợi **một người đọc**, nhiều VPS cùng hỏi một bot thì mỗi tin chỉ rơi
vào đúng một máy, ngẫu nhiên — các máy cướp lệnh của nhau.

## Luồng liên kết

```
Người dùng                 Bot (máy chủ này)              VPS Manager
    |                             |                            |
    |------ /them --------------->|                            |
    |<--- "Mã nhận máy: ABCD-2345"|                            |
    |                             |                            |
    |------------------ gõ mã vào thẻ Đăng nhập nâng cao --->|
    |                             |<--- POST /v1/claim ---------|
    |<--- "Đã nhận máy VPS-HN" ---|---- đã liên kết ----------->|
```

Mã do **bot cấp**, không phải máy cấp: lúc người dùng xin mã thì chưa có máy
nào liên quan, nên chỉ máy chủ mới biết tin nhắn đó là của ai. Mã sống 10
phút, nhận đúng một máy, và mỗi tài khoản chỉ giữ một mã — xin mã mới thì mã
cũ chết ngay.

Một VPS chỉ thuộc một tài khoản Telegram. Một tài khoản quản được tối đa 32
máy, nên mọi tin nhắn đều kèm tên máy.

Hệ quả cần biết rõ trước khi dựng:

- **Đây là đường DUY NHẤT.** Bản Windows không còn chế độ "bot riêng": mọi
  máy đều đi qua bot của bạn và máy chủ này.
- **Token bot nằm ở đây và chỉ ở đây.** Nhét token vào bản cài gửi cho khách
  thì ai mở tệp `.exe` ra cũng đọc được, và người đó đọc được tin nhắn của mọi
  khách hàng khác.
- **Máy chủ này mở được cổng RDP của mọi máy đã liên kết.** Nó bị chiếm thì kẻ
  chiếm mở được cổng — nhưng vẫn phải có mật khẩu mới đăng nhập được, nên mức
  thiệt hại là "quay về như lúc chưa có cửa gác", không phải mất máy.
- **Máy chủ chết là cả hệ thống mất đường duyệt.** Agent tự lùi về danh sách IP
  tĩnh sau `offline_grace_minutes` (mặc định 10 phút) nên không ai bị khoá
  ngoài, nhưng trong 10 phút đó thì không ai vào được máy đang đóng cổng.

## Dựng

Máy chủ chạy HTTP thuần ở `127.0.0.1` và nằm sau một reverse proxy lo TLS.
Không tự ôm chứng chỉ: proxy đã lo gia hạn và nạp lại hộ.

```sh
# Trên máy chủ Linux, trong thư mục mã nguồn:
cargo build --release -p vpsm-relay
install -m755 target/release/vpsm-relay /usr/local/bin/
```

`cargo build -p vpsm-relay` chỉ build đúng crate này. `vpsm-core` và
`vpsm-ui` gắn với Windows và sẽ không biên dịch trên Linux — đừng chạy
`cargo build --workspace` ở đây.

Kiểm tra token trước khi chạy thật:

```sh
VPSM_BOT_TOKEN=123456:abc... vpsm-relay --check
# Token hợp lệ. Bot là @TenBotCuaBan
```

### systemd

`/etc/systemd/system/vpsm-relay.service`:

```ini
[Unit]
Description=VPS Manager relay
After=network-online.target

[Service]
User=vpsm
Environment=VPSM_BIND=127.0.0.1:8787
Environment=VPSM_STATE=/var/lib/vpsm-relay/db.json
EnvironmentFile=/etc/vpsm-relay.env
ExecStart=/usr/local/bin/vpsm-relay
Restart=always
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
StateDirectory=vpsm-relay

[Install]
WantedBy=multi-user.target
```

`/etc/vpsm-relay.env` — **chmod 600**, chỉ có một dòng:

```
VPSM_BOT_TOKEN=123456:abc...
```

### Caddy

```
gate.cloudsun.vn {
    reverse_proxy 127.0.0.1:8787
}
```

Caddy tự đặt `X-Forwarded-For`; máy chủ chỉ đọc phần tử đầu của tiêu đề đó,
là thứ proxy ngoài cùng ghi vào. Nếu dùng nginx thì nhớ `proxy_set_header
X-Forwarded-For $remote_addr;` — **ghi đè**, đừng nối thêm, kẻo client tự bịa
được địa chỉ đứng trước.

Xong thì đổi hằng `DEFAULT_URL` trong `crates/vpsm-core/src/relay.rs` thành
tên miền của bạn rồi build lại bản Windows. Giao diện **không có ô nào** sửa
địa chỉ này: với người dùng cuối thì chỉ có đúng một bot và đúng một máy chủ.
Lúc chạy thử thì đặt `relay_url` trong
`C:\ProgramData\CloudSun\VPSManager\agent.json` để trỏ đi chỗ khác.

## Biến môi trường

| Biến | Mặc định | Nghĩa |
|---|---|---|
| `VPSM_BOT_TOKEN` | *(bắt buộc)* | Token từ @BotFather |
| `VPSM_BIND` | `127.0.0.1:8787` | Địa chỉ nghe |
| `VPSM_STATE` | `./vpsm-relay.json` | Tệp kho dữ liệu |
| `VPSM_WORKERS` | `8` | Số luồng phục vụ HTTP |

## Cờ dòng lệnh

- `--check` — hỏi Telegram xem token có dùng được không rồi thoát.
- `--no-telegram` — chạy **chỉ phần HTTP**, không nối Telegram. Dùng để chạy
  thử đường agent ↔ máy chủ trên máy không có token. Ở chế độ này không ai
  nhận được tin nhắn nào, đừng chạy thật bằng nó.

## Đường HTTP

Agent luôn là bên gọi ra; máy chủ không bao giờ gọi ngược vào VPS. Thẻ xác
thực là `Authorization: Bearer <mã máy>.<bí mật>`.

| Đường | Thẻ | Việc |
|---|---|---|
| `GET /healthz` | không | Sống hay chết |
| `POST /v1/machines` | không | Đăng ký máy, nhận mã máy và bí mật |
| `POST /v1/sync` | có | Gửi sự kiện và trạng thái, nhận lệnh đã duyệt |
| `POST /v1/claim` | có | Gõ mã nhận máy người dùng xin được từ bot |
| `DELETE /v1/link` | có | Cắt liên kết từ phía máy |

Kho chỉ giữ **bản băm** của bí mật, nên kho bị lộ cũng không giả mạo được máy.
Mỗi địa chỉ IP chỉ đăng ký được 10 máy mới một giờ.

## Dữ liệu lưu

Một tệp JSON: mã máy, bản băm bí mật, tên máy, hệ điều hành, chat id Telegram,
địa chỉ IP gần nhất, một dòng trạng thái, và hộp lệnh đang chờ. Nội dung tin
nhắn không được lưu. Máy đăng ký rồi bỏ đó quá 7 ngày sẽ bị xoá; máy đã liên
kết thì không bao giờ tự xoá.

Mốc để nghĩ lại cách lưu: khoảng mười nghìn máy — lúc đó mỗi lần ghi cả tệp
bắt đầu thành chuyện.
