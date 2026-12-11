# VPS Manager — CloudSun.vn

Công cụ quản trị Windows VPS, viết lại bằng Rust với mục tiêu nhẹ và an toàn.

## Vì sao viết lại

Hai công cụ tiền nhiệm (`vps-manager` của CloudVPSViet, `VM-QuickConfig` của
LowEndViet) đã chứng minh tập tính năng là đúng nhu cầu, nhưng mang theo một số
vấn đề không sửa được bằng cách vá:

| Vấn đề ở bản cũ | Cách bản này xử lý |
|---|---|
| Token Telegram nhúng cứng trong mã nguồn công khai | Không có secret nào trong binary |
| Tự tắt NLA và bật lại CVE-2018-0886 mỗi lần khởi động | Không chạm tới NLA, không thay đổi cấu hình bảo mật ngầm |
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
| Đăng nhập & RDP | Tài khoản Windows (đổi tên, đổi mật khẩu) và cổng kết nối RDP |
| Bảo mật | Giới hạn IP kết nối RDP, chặn IP, tự khóa khi đăng nhập sai, nhật ký đăng nhập |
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

### Tab Đăng nhập & RDP

| Chức năng | Cách làm |
|---|---|
| Danh sách tài khoản | `NetUserEnum` mức 1, bỏ các tài khoản dịch vụ của Windows |
| Đổi tên đăng nhập | `NetUserSetInfo` mức 0 — giữ nguyên SID, hồ sơ, tệp và quyền |
| Đặt mật khẩu | `NetUserSetInfo` mức 1003 |
| Đổi cổng RDP | Ghi registry + quy tắc tường lửa, **mở tường lửa trước** |

Cả ba thao tác đều hỏi lại trước khi làm, và câu hỏi nhắc lại đúng giá trị vừa
gõ. Khi tài khoản được chọn chính là tài khoản đang đăng nhập, hộp xác nhận
nói thêm hậu quả của việc đó.

**Mật khẩu không bao giờ rời khỏi đường đi của nó**: ô nhập → tham số Win32.
Nó không vào nhật ký kiểm toán, không vào câu trạng thái, không vào tệp nào,
và bản sao trong bộ nhớ bị xóa ngay sau lệnh gọi. Hai ô nhập được xóa ngay khi
người dùng bấm, kể cả khi thao tác thất bại hoặc bị hủy. Bản tiền nhiệm ghi
mật khẩu dạng thô ra Desktop.

Mã lỗi của `netapi32` được dịch sang câu nói rõ phải làm gì: "mã lỗi 2245" chỉ
làm người dùng bế tắc, "mật khẩu không đạt chính sách độ phức tạp" thì không.

### Tab Bảo mật

| Chức năng | Cách làm |
|---|---|
| Giới hạn IP kết nối RDP | Phạm vi `remoteip` trên chính quy tắc cho phép RDP |
| Tự chặn IP dò mật khẩu | Nền, mỗi phút đọc sự kiện 4625 rồi chặn IP vượt ngưỡng |
| Chặn / bỏ chặn IP | Nhận cả danh sách dải CIDR dán vào, gộp vào vài quy tắc `netsh` |
| Tự khóa tài khoản | `NetUserModalsSet`, mặc định khóa 30 phút sau 10 lần sai |
| Nhật ký đăng nhập | Sự kiện 4625 (thất bại) và 21/25 (phiên RDP) |

**Tự chặn IP không bao giờ chặn mất đường vào của người quản trị.** Hai lớp
bảo vệ: địa chỉ của phiên đang điều khiển máy — đọc từ
`WTSQuerySessionInformation(WTSClientAddress)` — không bao giờ bị chặn, và
địa chỉ nào từng đăng nhập THÀNH CÔNG trong cùng cửa sổ thời gian cũng được
tha. Kẻ dò mật khẩu không đăng nhập được; ai đăng nhập được thì gõ sai mấy
lần đầu cũng chỉ là người quên mật khẩu.

**Khóa tài khoản là con dao hai lưỡi, và giao diện nói thẳng điều đó.** Trên
một máy chủ mở RDP ra Internet, kẻ tấn công không cần đoán đúng mật khẩu: gõ
sai đủ số lần là tài khoản bị khóa, và người bị khóa ra ngoài là chủ máy.
Đây là cách biến chính sách bảo mật thành công cụ từ chối dịch vụ. Khi bật
khóa tài khoản, thẻ hiện một cảnh báo nói rõ và chỉ sang tự chặn IP.

**Nhiều địa chỉ gộp vào vài quy tắc tường lửa, không phải mỗi IP một quy
tắc.** Mỗi lệnh `netsh` mất vài chục mili giây: chặn 200 dải từng cái một sẽ
treo giao diện hơn chục giây và để lại 200 quy tắc khiến bảng quy tắc của
Windows không đọc được bằng mắt. Gộp lại thì cả danh sách dài vẫn áp xong
dưới một giây.

Hệ quả của việc gộp: **tệp danh sách trở thành nguồn sự thật**, vì từ một
quy tắc gộp không suy ngược ra được từng địa chỉ. Mọi thay đổi là "sửa danh
sách rồi ghi lại toàn bộ", và chương trình ghi lại một lần nữa lúc khởi động
— quy tắc có thể đã bị xóa bằng tay hoặc chưa bao giờ được tạo vì lần chặn
trước chạy không có quyền. Một danh sách nói "đã chặn 40 IP" trong khi tường
lửa trống là lời nói dối nguy hiểm hơn việc không có danh sách nào.

**Giới hạn IP gắn vào quy tắc CHO PHÉP, không thêm quy tắc chặn.** Trong
Windows Firewall quy tắc chặn luôn thắng quy tắc cho phép, nên "chặn mọi IP
trừ danh sách" không diễn đạt được — và một cách diễn đạt sai ở đây sẽ chặn
luôn người đang quản trị.

Đây là thao tác dễ tự khóa mình ra ngoài nhất trong cả chương trình, nên nút
**"Mở cho mọi IP"** không hỏi lại: đó là đường quay về, người dùng bấm nó lúc
đang lo mất đường vào máy, không phải lúc để thêm một hộp thoại. Nó cũng không
cần đọc được tệp danh sách, nên tệp hỏng vẫn quay về được.

Danh sách lưu ở `rdp-allowed-ips.json` trong thư mục dữ liệu và là nguồn sự
thật để hiển thị. Đọc ngược từ `netsh` sẽ phải bóc chuỗi kết quả, mà tên các
trường trong đó đổi theo ngôn ngữ Windows — bản tiền nhiệm vấp đúng chỗ này
khi đọc `net accounts` bằng biểu thức chính quy.

**NLA không có mặt ở đây, và đó là chủ ý.** Windows Server bật NLA sẵn từ
2012 R2 nên không cần nút bật; còn đường tắt thì không bao giờ có. Bản tiền
nhiệm đặt `UserAuthentication=0`, `SecurityLayer=0` và
`AllowEncryptionOracle=2` — tức bật lại CVE-2018-0886 cho cả máy — mỗi lần
khởi động, chỉ để máy khách đời cũ kết nối được. Bản này không ghi vào ba giá
trị đó.

Đọc sự kiện 4625 cần quyền Administrator. Thiếu quyền thì phần đăng nhập thành
công vẫn hiện, kèm một lời nhắc đúng nguyên nhân — không im lặng trả về danh
sách rỗng.

### Tab Tiện ích và NRO

Danh mục nằm trong `catalog.json` (thư mục dữ liệu, hoặc bản dựng sẵn trong
binary), nên thêm/sửa một mục không phải build lại. Mục nào không dùng HTTPS
sẽ bị loại ngay khi nạp — một mục không bao giờ tải được thì không nên xuất
hiện trên giao diện.

Mỗi nhóm đi một nơi, theo cách người dùng sẽ dùng nó:

| Tab | Nơi tải về | Sau khi tải |
|---|---|---|
| Tiện ích | `%UserProfile%\Downloads\VPS Manager` | Nút đổi thành **Cài đặt** |
| NRO Teamobi / NRO Băng | Desktop | Giải nén ra Desktop, xóa kho nén |

Công cụ NRO là thứ mở ra dùng ngay nên ra thẳng Desktop; phần mềm ở tab Tiện
ích chỉ cài một lần rồi quên nên nằm trong Downloads cho gọn. Hai tab NRO
không có dòng "Lưu vào…" vì chỗ lưu đã nằm ngay trước mắt người dùng.

Kho nén chỉ bị xóa khi đã giải nén **thành công**. Thất bại mà xóa luôn thì
người dùng mất cả tệp vừa tải lẫn đường thử lại bằng tay.

**Chương trình không bao giờ tự chạy tệp vừa tải.** Tải về là một việc, chạy
một tệp thực thi bằng quyền của người dùng là một việc khác, và người dùng
phải được quyết định việc thứ hai. Sau khi tải xong, nút ở tab Tiện ích đổi
thành "Cài đặt" (kèm "Tải lại" bên cạnh) và chỉ chạy khi được bấm. Chỉ `.exe`
và `.msi` có nút đó; `.msi` chạy qua `msiexec /i`. Một nút "Cài đặt" mở ra thứ
không phải trình cài đặt là cách nhanh nhất để người dùng mất lòng tin vào cả
chương trình. Tải lại cũng gỡ nút "Cài đặt" của lần trước ngay lập tức: một
nút trỏ vào tệp của lần tải cũ là cách lặng lẽ nhất để cài nhầm phiên bản.

Tải vào tệp `.part` rồi mới đổi tên nguyên khối. Tên tệp lấy từ danh mục chứ
không lấy từ header của máy chủ: tin vào `Content-Disposition` là để máy chủ
chọn đường ghi tệp trên máy mình.

Tên thư mục giải nén lấy từ trường `folder` trong danh mục, không lấy từ tên
kho nén: người dùng muốn thấy `[NRO] Auto UpDeTu` trên Desktop của mình, chứ
không phải `NRO.Auto.UpDeTu`. Bỏ trống thì lùi về tên kho nén. Giá trị này
đến từ JSON sửa được nên bị lọc trước khi dùng làm đường ghi — chỉ phần sau
dấu phân cách cuối được giữ, nên `..\..\Windows\System32` chỉ còn `System32`.

Tệp `.rar`/`.zip`/`.7z` được giải nén nếu máy có sẵn 7-Zip hoặc WinRAR. Rust
chưa có thư viện giải nén RAR dùng được về mặt giấy phép, nên khi không có
công cụ, chương trình nói thẳng thay vì để lại một tệp người dùng không mở
được.

Đường dẫn Desktop hỏi Windows (`SHGetKnownFolderPath`) chứ không ghép
`%UserProfile%\Desktop`: khi OneDrive đang đồng bộ Desktop, thư mục thật nằm ở
chỗ khác và đường ghép tay sẽ tạo một thư mục thứ hai mà người dùng không
nhìn thấy trên màn hình của mình.

## Trạng thái

Cả bảy tab đã có nội dung và chức năng thật.

Tab **NRO Băng** hiện trống: danh mục dựng sẵn mới có các công cụ Teamobi lấy
từ `tools.json` của bản tiền nhiệm. Thêm mục có `"section": "Bang"` vào
`catalog.json` là chúng hiện ra.
