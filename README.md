# Phát hiện LSASS Dump → Pass-the-Hash (MITRE ATT&CK T1003.001 → T1021.002)

Home lab Splunk + Active Directory tự dựng. Mô phỏng chuỗi tấn công thật từ một máy trạm đã
bị chiếm: chạy PowerShell ẩn, vô hiệu hóa Windows Defender, dump bộ nhớ LSASS để lấy NTLM
hash, rồi dùng hash đó di chuyển ngang (Pass-the-Hash) sang máy khác.

**Kỹ thuật:** T1059.001 (PowerShell) · T1562.001 (Impair Defenses) · T1003.001 (LSASS Memory)
· T1021.002 (SMB/Admin Shares) · T1053.005 (Scheduled Task)

Tất cả nội dung dưới đây là kết quả đã chạy và kiểm chứng thật trong lab, không phải logic
viết sẵn chưa test.

---

## Kiến trúc lab

| Máy | IP | Vai trò |
|------|-----|------|
| SPL01 | 192.168.48.20 | Splunk Enterprise (SIEM) |
| DC01 | 192.168.48.10 | Domain Controller — `lab.internal` |
| WS01 | 192.168.48.101 | Máy trạm bị chiếm — nơi `it.admin` từng đăng nhập |
| WS02 | 192.168.48.102 | Máy trạm đích di chuyển ngang |
| Kali | 192.168.48.50 | Máy tấn công |

**Nguồn log:** Sysmon + Windows Security log + PowerShell Script Block Logging (4104) +
Windows Defender log, gửi về Splunk qua Universal Forwarder.

**Tiền đề:** `it.admin` là Domain Admin, từng đăng nhập WS01 — nên credential của tài khoản
đặc quyền này nằm trong bộ nhớ LSASS của một máy trạm thường. Đây là vi phạm nguyên tắc
*tiered administration* rất phổ biến, và là gốc rễ của toàn bộ chuỗi tấn công.

```mermaid
flowchart LR
    Kali["Kali<br/>(attacker)"] -->|kéo file dump qua SMB| WS01["WS01<br/>(lsass.dmp)"]
    Kali -->|Pass-the-Hash| WS02["WS02"]
    WS01 -->|UF| SPL01["SPL01<br/>Splunk"]
    WS02 -->|UF| SPL01
```

---

## Tấn công

> 📄 Các bước tái hiện đầy đủ ở [`ATTACK.md`](ATTACK.md).

| Giờ | Máy | Hành động | Kỹ thuật |
|---|---|---|---|
| 12:12 | WS01 | PowerShell `-EncodedCommand -WindowStyle Hidden` | T1059.001 |
| 12:16 | WS01 | Dump LSASS qua `comsvcs.dll` → **Defender chặn** | T1003.001 |
| 12:19 | WS01 | `Set-MpPreference -DisableRealtimeMonitoring $true` | T1562.001 |
| 12:20 | WS01 | Dump LSASS lại → **thành công** | T1003.001 |
| ~12:31 | Kali | `pypykatz` trích NTLM hash từ file dump | T1003.001 |
| 12:38 | WS02 | Pass-the-Hash (`it.admin`) → `Pwn3d!` | T1021.002 |

Sysmon EID 1 ghi lại lệnh PowerShell mã hóa và lệnh dump `comsvcs.dll`:

![Sysmon EID 1 — lệnh tấn công](screenshots/00-attack-commandline.png)

Lần dump đầu bị Defender chặn (1116/1117), buộc kẻ tấn công tắt Real-Time Protection (5001)
rồi thử lại:

![Timeline Defender](screenshots/01-defender-timeline.png)

Trích NTLM hash rồi Pass-the-Hash sang WS02 (ảnh pypykatz đã cắt bỏ dòng lệnh chứa mật khẩu
— xem Ghi chú an toàn):

![pypykatz trích hash](screenshots/02-pypykatz-hash.png)
![Pass-the-Hash — Pwn3d trên WS02](screenshots/03-pass-the-hash.png)

---

## Detection

Ba rule, mỗi rule bắt một giai đoạn của chuỗi tấn công. Tất cả đã chạy trên dữ liệu tấn công
thật và lưu thành scheduled alert.

### 1. Dump LSASS (T1003.001)

```spl
index=sysmon EventCode=10 TargetImage="*\\lsass.exe" (CallTrace="*comsvcs.dll*" OR CallTrace="*dbghelp.dll*" OR CallTrace="*dbgcore.dll*") earliest=-24h latest=now
| table _time host SourceImage GrantedAccess CallTrace
```

Sysmon EID 10 ghi lại việc một tiến trình truy cập LSASS. Nếu `CallTrace` (ngăn xếp gọi hàm)
đi qua `comsvcs.dll`/`dbghelp.dll`/`dbgcore.dll` thì gần như chắc chắn là thao tác dump bộ
nhớ, không phải truy cập bình thường. Chạy trên 24h: **đúng 2 sự kiện, khớp 2 lần dump thật,
0 báo nhầm.**

![CallTrace — 2/2 sự kiện đúng](screenshots/07-lsass-calltrace-highconf.png)

### 2. Vô hiệu hóa Defender (T1562.001)

```spl
index=wineventlog host=WS01 source="*PowerShell/Operational" EventCode=4104 earliest=-90m latest=now
| regex ScriptBlockText="(Add-MpPreference|Set-MpPreference|DisableRealtimeMonitoring)"
| eval len=len(ScriptBlockText)
| where len < 200
| dedup ScriptBlockText
| table _time len ScriptBlockText
```

Script Block Logging (4104) ghi lại nội dung script, kể cả lệnh chạy ngay trong phiên
PowerShell (không tạo tiến trình mới → Sysmon EID 1 không thấy). Điều kiện `len < 200` là
cần thiết: regex ban đầu khớp luôn một block dài hàng nghìn ký tự — module Defender tự nạp
mỗi phiên có **định nghĩa** các hàm cùng tên, bị khớp theo tên hàm chứ không phải vì ai gọi
lệnh thật. Lọc độ dài loại bỏ nhiễu đó.

![4104 sạch — 2 lệnh thật](screenshots/08-4104-defense-evasion.png)

### 3. Pass-the-Hash / Lateral Movement (T1021.002)

```spl
index=wineventlog host=WS02 source="XmlWinEventLog:Security" EventCode IN (4624,4672) earliest=-60m latest=now
| eval src_ip=replace(IpAddress,"^::ffff:","")
| search (EventCode=4624 AND LogonType=3 AND src_ip="192.168.48.50") OR (EventCode=4672 AND SubjectUserName="it.admin")
| table _time EventCode TargetUserName SubjectUserName LogonType src_ip
```

`it.admin` (Domain Admin) đăng nhập LogonType 3 (network) vào WS02 từ `192.168.48.50` (Kali)
— không phải máy trạm thường dùng của tài khoản này — kèm 4672 (được gán đặc quyền đặc biệt).

![4624 Type 3 + 4672 cho it.admin](screenshots/04-lateral-movement-detect.png)

**Lưu ý field:** `4672` ghi tài khoản ở `SubjectUserName`, **không phải** `TargetUserName`
như `4624`/`4625` — nhầm field này rule sẽ không bao giờ khớp.

---

## Bài học chính

- **AV chặn tại thời điểm khởi chạy → Sysmon không thấy gì.** Lần dump bị chặn (12:16) không
  sinh EID 1/10 nào — log Defender (1116/1117) là bằng chứng DUY NHẤT của lần thử đó. Một
  pipeline chỉ thu Sysmon sẽ bỏ lỡ hoàn toàn nỗ lực tấn công đầu tiên.
- **Sysmon EID 1 mù với cmdlet chạy trong phiên PowerShell đang mở** (không tạo tiến trình
  mới) — chỉ thấy trong 4104.
- **Path exclusion ≠ behavioral exclusion.** Loại trừ `C:\temp` không cứu được dump vì
  Defender bắt theo *hành vi* đọc LSASS, không theo đường dẫn file — bằng chứng: lần dump đầu
  vẫn bị chặn dù đã có exclusion.
- **Pass-the-Hash bỏ qua hoàn toàn mật khẩu** — chỉ đổi mật khẩu mới vô hiệu hóa một hash đã
  bị đánh cắp; tăng độ phức tạp mật khẩu không có tác dụng.
- **Gốc rễ là vi phạm tiered administration:** Domain Admin đăng nhập máy trạm thường = để lộ
  credential đặc quyền cho bất kỳ ai chiếm được máy đó sau này.

## Ghi chú an toàn

Trong lúc làm lab, một lệnh `smbclient` đã gõ mật khẩu trực tiếp trên command line — đây là
lỗi thao tác, không phải kỹ thuật tấn công. Ảnh `02-pypykatz-hash.png` đã cắt bỏ dòng lệnh đó
trước khi đưa vào repo công khai. Mật khẩu liên quan cần được đổi (đã từng xuất hiện plaintext
trong shell history).

## Giới hạn

- Phải tắt Defender thật để chuỗi chạy được — thực tế, Defender chặn thành công là một thắng
  lợi phòng thủ; lab này luyện trường hợp AV đã bị vô hiệu hóa.
- Lan ngang qua ATEXEC (scheduled task) vì chỉ mở cổng 445, RPC động bị chặn — không khái
  quát thành "luôn dùng ATEXEC", chỉ là kết quả cấu hình firewall của lab.
- Một máy nạn nhân chính, baseline ngắn, chưa đo tỷ lệ báo nhầm ngoài thực tế.

---

## Phụ lục — Ghi chú nâng cao (tùy chọn)

Phần này không cần thiết để hiểu project; tách riêng vì nó phức tạp hơn và cần tuning theo
môi trường.

### Rule LSASS tầng rộng (allowlist) — và câu chuyện 49 báo nhầm

Rule CallTrace ở trên chỉ bắt dump qua comsvcs/dbghelp/dbgcore. Một rule rộng hơn bắt **mọi**
truy cập LSASS rồi loại trừ tiến trình hợp lệ — đổi lại phải tuning liên tục:

```spl
index=sysmon EventCode=10 TargetImage="*\\lsass.exe" earliest=-24h latest=now
| eval SourceProc=lower(replace(SourceImage,".*\\\\",""))
| search NOT SourceProc IN ("svchost.exe","wininit.exe","msmpeng.exe","msmpengcp.exe","csrss.exe","services.exe","wmiprvse.exe","sysmon64.exe","taskhostw.exe","vmtoolsd.exe")
| search GrantedAccess!="0x1000" AND GrantedAccess!="0x1400"
| table _time host SourceProc GrantedAccess CallTrace
```

Bản đầu (chỉ allowlist theo tên tiến trình) gây **49 báo nhầm** — EdgeUpdate, compattelrunner,
sysmon64, taskhostw, vmtoolsd đều truy cập LSASS hợp lệ:

![49 báo nhầm](screenshots/05-lsass-broad-fp.png)

Nguyên nhân: `GrantedAccess=0x1000` chỉ là quyền "query" thông tin cơ bản, **không phải đọc
bộ nhớ**. Dump thật cần quyền đọc (`0x1010`/`0x1410`/`0x1fffff`). Thêm điều kiện loại
`0x1000`/`0x1400` + allowlist tên tiến trình đặc thù môi trường thì giảm được nhiễu:

![Sau khi lọc quyền](screenshots/06-lsass-broad-tuned.png)

**Kết luận:** rule CallTrace (mục Detection #1) nên là rule chính để tạo alert; rule allowlist
này dùng để threat-hunting định kỳ, không nên tự động alert vì còn cần tuning theo từng môi
trường.
