# VPS Manager — CloudSun.vn

Công cụ quản trị Windows VPS, viết lại bằng Rust với mục tiêu nhẹ và an toàn.

## Vì sao viết lại

Hai công cụ tiền nhiệm (`vps-manager` của CloudVPSViet, `VM-QuickConfig` của
LowEndViet) đã chứng minh tập tính năng là đúng nhu cầu, nhưng mang theo một số
vấn đề không sửa được bằng cách vá:

| Vấn đề ở bản cũ | Cách bản này xử lý |
|---|---|
| Token Telegram nhúng cứng trong mã nguồn công khai | Không có secret nào trong binary |
| Tự tắt NLA và bật lại CVE-2018-0886 mỗi lần khởi động | Không thay đổi cấu hình bảo mật ngầm |
| Ghi mật khẩu dạng thô ra Desktop | Không bao giờ ghi mật khẩu ra tệp |
| Tắt xác thực TLS toàn tiến trình, tải installer qua HTTP | HTTPS bắt buộc, xác thực chứng chỉ luôn bật |
| Giải nén không chặn zip-slip, chạy bằng quyền admin | Kiểm tra đường dẫn từng entry trước khi ghi |
| Ghi tệp thực thi vào `C:\Users\Public` rồi chạy bằng admin | Dùng `%ProgramData%` và `%AppData%` |
| Logic hệ thống trộn trong lớp giao diện, không kiểm thử được | Tách `vpsm-core` độc lập hoàn toàn với UI |

## Kiến trúc

```
crates/
  vpsm-core/   Toàn bộ thao tác hệ thống. Không phụ thuộc thư viện giao diện.
    ops/       Mỗi tệp một nhóm thao tác: ram, temp, rdp, firewall, tune…
  vpsm-ui/     Giao diện Slint. Chỉ hiển thị và chuyển tiếp sự kiện.
ui/
  app.slint       Khung cửa sổ: thanh bên, tiêu đề, thanh trạng thái
  globals.slint   Dữ liệu và sự kiện của từng tab
  pages/          Một tệp mỗi tab
  components/     Thành phần dùng lại: Card, Button, Toggle, TextField…
```

Dữ liệu mỗi tab nằm trong một `global` riêng thay vì nhồi hết vào cửa sổ: đọc
một tệp trang là thấy đủ những gì nó phụ thuộc.

Ranh giới này là có chủ đích: phần nguy hiểm nhất của chương trình (registry,
tài khoản, firewall) nằm ở nơi có thể kiểm thử mà không cần bật cửa sổ, và việc
đổi toolkit giao diện sau này không động tới nó.

## Lựa chọn kỹ thuật

- **Slint + software renderer** — VPS thường không có driver đồ họa. Renderer
  phần mềm không phụ thuộc bất kỳ graphics API nào, và vẽ lại theo vùng thay
  đổi nên tiết kiệm băng thông khi làm việc qua RDP.
- **Gọi Win32 trực tiếp, không `cmd.exe`** — nối chuỗi lệnh là nguồn gốc lỗi
  command injection ở công cụ tiền nhiệm, và exit code của `cmd` không phản ánh
  thao tác thật sự có thành công hay không.
- **Không dùng tokio** — chương trình chỉ cần vài luồng. `ureq` chặn đồng bộ
  phù hợp hơn và tiết kiệm bộ nhớ.

## Yêu cầu build

- Rust stable, target `x86_64-pc-windows-msvc`
- Visual Studio Build Tools (cần linker MSVC)

```bash
cargo run  -p vpsm-ui              # chạy thử (quyền người dùng thường)
cargo build -p vpsm-ui --release   # bản phát hành (yêu cầu Administrator)
cargo test -p vpsm-core            # kiểm thử lớp lõi
cargo run  -p vpsm-core --example probe   # kiểm chứng các lệnh gọi Win32
cargo run  -p vpsm-core --example ops     # kiểm chứng các thao tác hệ thống
```

`--example ops` mặc định chỉ chạy những thao tác không mất dữ liệu. Dọn temp
và đồng bộ giờ phải gọi tên rõ ràng (`-- --clean-temp`, `-- --sync-time`);
khởi động lại không có cờ nào vì chỉ được phép đi qua giao diện, nơi người
dùng đã xác nhận.

Bản debug chạy ở mức `asInvoker` để không bật UAC mỗi lần build thử; chỉ bản
release mới nhúng `requireAdministrator`.

## Các tab

| Tab | Nội dung |
|---|---|
| Tổng quan | CPU/RAM/đĩa theo thời gian thực, thông tin máy chủ, sáu thao tác nhanh, nhật ký hoạt động |
| Tối ưu | Năm mục tinh chỉnh Windows cho máy cấu hình thấp |
| Bảo mật & RDP | Cổng RDP, NLA, tự khóa tài khoản, danh sách IP chặn, nhật ký đăng nhập |
| Tiện ích | Tải phần mềm thường dùng từ trang chủ nhà phát hành |
| NRO Teamobi / NRO Băng | Tải công cụ hỗ trợ |

### Thao tác nhanh (tab Tổng quan)

| Thao tác | Cách làm | Cần Administrator |
|---|---|---|
| Tối ưu RAM | `EmptyWorkingSet` trên mọi tiến trình mở được | không, nhưng có quyền thì thu hồi được nhiều hơn |
| Dọn temp | Xóa tệp trong `%TEMP%` và `%SystemRoot%\Temp` | không, trừ thư mục của Windows |
| Tối ưu CPU | `PowerSetActiveScheme` sang sơ đồ Hiệu năng cao | có |
| Đồng bộ giờ | Bật dịch vụ `W32Time` rồi `w32tm /resync` | có |
| Khởi động lại | `InitiateSystemShutdownExW`, chờ 15 giây | có |
| Task Manager | Mở `taskmgr.exe` | không |

Vài quyết định đáng nói:

- **Đo lượng RAM giải phóng bằng RAM khả dụng của toàn máy.** Bản cũ đo heap
  .NET của chính nó rồi báo đó là "RAM đã tiết kiệm" — con số không liên quan
  gì tới thực tế.
- **Dọn temp từ chối thư mục không mang tên `Temp`/`tmp` và không đi qua
  reparse point.** `%TEMP%` bị đặt sai, hoặc một junction đặt trong thư mục
  tạm trỏ về `C:\Windows`, sẽ biến thao tác dọn dẹp thành lệnh phá hoại.
  Tệp vừa thay đổi trong một giờ qua được giữ lại vì có thể đang được dùng.
- **Khởi động lại phải xác nhận và vẫn chờ 15 giây.** Phiên RDP của người
  dùng đứt ngay khi lệnh chạy, nên một cú nhấp nhầm là quá đắt.
- **Thao tác chậm chạy trên luồng nền**, trả kết quả qua kênh về luồng giao
  diện. Luồng nền không chạm vào bất cứ đối tượng Slint nào.

Mọi kết quả — thành công hay thất bại, kèm nguyên nhân thật — đều đi vào nhật
ký kiểm toán và hiện ngay trên giao diện.

### Tab Tối ưu

Năm mục: sơ đồ nguồn Hiệu năng cao, tắt hiệu ứng giao diện, tắt SysMain, tắt
Windows Search, tắt ngủ đông.

Mỗi mục đọc trạng thái THẬT từ hệ thống và đọc lại sau mỗi lần gạt, kể cả khi
thao tác thất bại — công tắc trên màn hình phải phản ánh hệ thống, không phản
ánh ý định của người bấm. Mọi mục đều đảo ngược được.

Windows Update, Defender và Firewall cố ý không có mặt ở đây. Bản tiền nhiệm
tắt chúng cho "nhẹ máy" và biến VPS thành mục tiêu dễ — đó là cái giá không ai
nói với người dùng.

### Tab Bảo mật & RDP

| Chức năng | Cách làm |
|---|---|
| Đổi cổng RDP | Ghi registry + quy tắc tường lửa, **mở tường lửa trước** |
| Bật NLA | `UserAuthentication=1`. Không có đường tắt NLA |
| Tự khóa tài khoản | `NetUserModalsSet`, mặc định khóa 30 phút sau 10 lần sai |
| Chặn / bỏ chặn IP | Quy tắc `netsh` mang tiền tố `VPSManager_` |
| Quét & chặn tự động | Đọc sự kiện 4625, chặn IP sai quá 5 lần trong 30 phút |
| Nhật ký đăng nhập | Sự kiện 4625 (thất bại) và 21/25 (phiên RDP) |

**Bản cũ tắt NLA mỗi lần khởi động** — đặt `UserAuthentication=0`,
`SecurityLayer=0` và `AllowEncryptionOracle=2`, tức bật lại CVE-2018-0886 — để
máy khách đời cũ kết nối được. Bản này chỉ cho BẬT NLA. Nếu một máy khách
không vào được, câu trả lời đúng là cập nhật máy khách, không phải hạ bảo mật
của máy chủ.

Đọc sự kiện 4625 cần quyền Administrator. Thiếu quyền thì phần đăng nhập thành
công vẫn hiện, kèm một lời nhắc đúng nguyên nhân — không im lặng trả về danh
sách rỗng.

### Tab Tiện ích và NRO

Danh mục nằm trong `catalog.json` (thư mục dữ liệu, hoặc bản dựng sẵn trong
binary), nên thêm/sửa một mục không phải build lại. Mục nào không dùng HTTPS
sẽ bị loại ngay khi nạp — một mục không bao giờ tải được thì không nên xuất
hiện trên giao diện.

Tệp tải về đi vào `%UserProfile%\Downloads\VPS Manager`, tải vào tệp `.part`
rồi mới đổi tên nguyên khối. Tên tệp lấy từ danh mục chứ không lấy từ header
của máy chủ: tin vào `Content-Disposition` là để máy chủ chọn đường ghi tệp
trên máy mình.

Tệp `.rar`/`.zip`/`.7z` được giải nén nếu máy có sẵn 7-Zip hoặc WinRAR. Rust
chưa có thư viện giải nén RAR dùng được về mặt giấy phép, nên khi không có
công cụ, chương trình nói thẳng thay vì để lại một tệp người dùng không mở
được.

## Trạng thái

Cả sáu tab đã có nội dung và chức năng thật.

Tab **NRO Băng** hiện trống: danh mục dựng sẵn mới có các công cụ Teamobi lấy
từ `tools.json` của bản tiền nhiệm. Thêm mục có `"section": "Bang"` vào
`catalog.json` là chúng hiện ra.
