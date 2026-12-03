# Gitleaks ฉบับภาษาไทย (Kruoop Thai fork)

> fork ของ [gitleaks/gitleaks](https://github.com/gitleaks/gitleaks) (MIT License, © 2019 Zachary Rice) ดูแลโดย [Kruoop](https://kruoop.com)
> เพิ่ม **กฎตรวจความลับของบริการไทย**, **คำภาษาไทยรอบการกำหนดค่า** และ **โหมดข้อมูลส่วนบุคคลไทย (PDPA)**
> โค้ดและกฎเดิมของ upstream ใช้ได้ครบเหมือนเดิม — ลิขสิทธิ์และเครดิตของต้นฉบับอยู่ใน [LICENSE](LICENSE)

## ติดตั้ง

```sh
git clone https://github.com/kruoop-th/gitleaks.git
cd gitleaks && git checkout thai
go build -o gitleaks .
```

## ใช้งาน

```sh
# สแกนโฟลเดอร์ (กฎ upstream + กฎไทยทำงานอัตโนมัติ)
./gitleaks dir .

# สแกนประวัติ git ทั้งหมด
./gitleaks git .

# โหมด PDPA: เพิ่มการตรวจเลขบัตรประชาชน / เลขบัญชี / เบอร์มือถือ (ปิดไว้เป็นค่าเริ่มต้น)
./gitleaks dir . --config config/thai-pii.toml --redact
```

> ⚠️ **โหมด PII ให้ใช้ `--redact` ทุกครั้ง** ไม่อย่างนั้นไฟล์รายงานจะกลายเป็นที่เก็บข้อมูลส่วนบุคคลเสียเอง

## กฎภาษาไทยที่เพิ่ม (`config/thai.toml` — เปิดเป็นค่าเริ่มต้น)

| Rule ID | ตรวจอะไร | วิธีจับ |
|---|---|---|
| `line-channel-secret` | LINE Channel Secret (Messaging API / LINE Login) | ชื่อคีย์ `channel_secret`, `LINE_*_SECRET` + hex 32 ตัว |
| `line-channel-access-token` | LINE Channel Access Token (long-lived) | ชื่อคีย์ `channel_access_token`, `LINE_*_ACCESS_TOKEN` + base64 100–250 ตัว |
| `line-notify-token` | LINE Notify Token (บริการปิดแล้ว 31 มี.ค. 2025) | ชื่อคีย์ `line_notify*` + 43 ตัว |
| `omise-secret-key` | Omise / Opn Payments Secret Key (test + live) | prefix `skey_` |
| `omise-public-key` | Omise / Opn Payments Public Key | prefix `pkey_` |
| `2c2p-secret-key` | 2C2P Secret Key (Merchant SHA Key) | ชื่อคีย์มีคำว่า `2c2p` + hex 64 ตัว |
| `gbprimepay-key` | GB Prime Pay secret key / token / customer key | ชื่อคีย์ `gbprimepay*` + entropy |
| `kbank-api-secret` | KBank K-API consumer secret | ชื่อคีย์ `kbank*`/`kapi*` + secret/key/token |
| `scb-api-secret` | SCB Open API key / secret | ชื่อคีย์ `scb*` + secret/key/token, `applicationSecret` |
| `thaibulksms-api-secret` | ThaiBulkSMS API key / secret | ชื่อคีย์ `thaibulksms*` |
| `thai-generic-secret` | ความลับที่กำหนดค่าไว้หลังคำไทย | `รหัสผ่าน`, `พาสเวิร์ด`/`พาสเวิด`, `รหัสลับ`, `คีย์`, `โทเคน`/`โทเค็น`, `ความลับ`, `ซีเคร็ต`/`ซีเคร็ท`, `กุญแจลับ` ตามด้วย `=`, `:`, `：` หรือ `คือ` |

กฎ `thai-generic-secret` จับเฉพาะค่าที่เป็นอักขระ ASCII เท่านั้น ข้อความภาษาไทยหลัง `รหัสผ่าน:` (เช่นคำอธิบายในไฟล์แปลภาษา) จึงไม่ถูกนับเป็นความลับ และข้าม `คีย์บอร์ด`, `คีย์ลัด`, placeholder อย่าง `<YOUR_TOKEN>`, `xxxxxxxx`, `process.env.*`

## โหมดข้อมูลส่วนบุคคล PDPA (`config/thai-pii.toml` — ต้องเปิดเอง)

| Rule ID | ตรวจอะไร | เงื่อนไข |
|---|---|---|
| `thai-national-id` | เลขประจำตัวประชาชน 13 หลัก | ต้องผ่าน check digit และ (อยู่ในรูป `X-XXXX-XXXXX-XX-X` หรือมีคำ เช่น `เลขประจำตัวประชาชน`, `บัตรประชาชน`, `citizen_id`, `national_id` นำหน้า) |
| `thai-bank-account` | เลขบัญชีธนาคาร 10 หรือ 12 หลัก | ต้องมีคำ เช่น `เลขที่บัญชี`, `เลขบัญชี`, `bank_account`, `account_number` นำหน้า |
| `thai-mobile-number` | เบอร์มือถือ 06/08/09 | รูป `+66…` หรือ `08X-XXX-XXXX` ได้เลย; เลข 10 หลักติดกันต้องมีคำ `เบอร์`, `โทร`, `มือถือ`, `phone`, `tel` นำหน้า |

**ข้อจำกัดที่ตั้งใจไว้:** เลข 13 หลักติดกันที่ไม่มีคำกำกับจะไม่ถูกจับ เพราะ timestamp แบบมิลลิวินาทีก็ยาว 13 หลัก และราว 1 ใน 10 ผ่าน check digit ได้โดยบังเอิญ (ไฟล์ CSV ที่มีหัวคอลัมน์อยู่ไกลจากตัวเลขจึงอาจหลุด)

## ปิดการแจ้งเตือนเฉพาะจุด

- ใส่คอมเมนต์ `gitleaks:allow` ไว้ท้ายบรรทัดที่ตั้งใจให้มีค่าตัวอย่าง
- ใส่ fingerprint ของ finding ลงไฟล์ `.gitleaksignore`

## สิ่งที่แก้จาก upstream (บั๊กที่เจอระหว่างทำภาษาไทย)

- `detect/utils.go` — ค่า entropy นับตัวอักษรเป็น rune แต่หารด้วยจำนวน byte ทำให้ข้อความไทย (3 byte ต่ออักษร) ได้ค่า entropy ผิด แก้ให้หารด้วยจำนวน rune (ผลกับ ASCII เท่าเดิม)
- `detect/thai.go` — ตรวจ check digit ของเลขประจำตัวประชาชน (กฎ `thai-national-id`)

## ทดสอบ

```sh
go test ./detect -run 'Thai|ShannonEntropy'   # ชุดทดสอบภาษาไทย
go test ./...                 # ชุดทดสอบเดิมของ upstream ต้องผ่านทั้งหมด
```

ชุดทดสอบภาษาไทยอยู่ที่ `testdata/thai/cases.json` (ทั้ง true positive และ false positive ทุกกฎ) และ `testdata/thai/prose/` (ข้อความไทย, ไฟล์แปลภาษา, URL ภาษาไทยที่ percent-encode ซึ่งต้องไม่มี finding เลย)
ไฟล์ทั้งสองเหมือนกันทุก byte ใน fork ของ gitleaks และ betterleaks เพื่อยืนยันว่ากฎไทยทำงานเหมือนกันทั้งสองตัว

## ข้อจำกัด

- คำอธิบายกฎเดิมของ upstream ทั้งหมดยังเป็นภาษาอังกฤษ เฉพาะกฎไทยที่มีคำอธิบายภาษาไทยในรายงาน
- รูปแบบคีย์ของ LINE, 2C2P, GB Prime Pay, KBank, SCB และ ThaiBulkSMS ไม่มีเอกสารสาธารณะระบุความยาว/ตัวอักษรชัดเจน กฎเหล่านี้จึงยึดชื่อตัวแปร + entropy แทนการเดา prefix (มีเพียง Omise ที่ใช้ prefix ได้)
