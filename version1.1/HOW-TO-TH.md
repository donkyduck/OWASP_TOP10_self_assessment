# ทดสอบ OWASP self-check แบบ Docker (ใช้เวลา ~10–15 นาที)

ชุดทดสอบนี้เช็คว่า scanner ทุกตัว (Semgrep, gitleaks, Trivy, Checkov) รันผ่าน Docker ได้จริงบนเครื่องคุณ
โดยรันเป็น user ของคุณเอง (ไม่ใช่ root) และพิมพ์ผล PASS/FAIL ทีละข้อ ไม่แก้ไขอะไรใน repo ของคุณ

## ต้องมี
- Docker Desktop / Docker Engine ที่ **เปิดอยู่** (เช็คด้วย `docker info`)
- Python 3.8+ และ git
- ครั้งแรกจะดาวน์โหลด image ราว 2 GB และฐานข้อมูลช่องโหว่ของ Trivy

## ขั้นตอน
1. แตกไฟล์ `owasp-selfcheck.zip` แล้วเปิด terminal ในโฟลเดอร์ `owasp-selfcheck`
2. รันคำสั่งเดียว
   - macOS / Linux / WSL: `./docker-test/run-docker-test.sh`
   - Windows PowerShell: `.\docker-test\run-docker-test.ps1`
3. (ถ้าต้องการ) ทดสอบกับ repo จริงของทีมด้วย เช่น P4:
   - `./docker-test/run-docker-test.sh ../recommendation p4-recommendation`
   - `.\docker-test\run-docker-test.ps1 -Target ..\recommendation -Profile p4-recommendation`
   ชุดทดสอบจะ copy repo ไปไว้ในโฟลเดอร์ชั่วคราวแล้วลบทิ้งหลังจบ ในไฟล์ผลจะมีแค่จำนวน finding ต่อหมวด OWASP
   ไม่มีโค้ด path หรือ secret
4. ดูบรรทัดสุดท้าย `RESULT: PASS` หรือ `RESULT: FAIL` แล้วส่งไฟล์
   `docker-test/docker-test-result.txt` กลับมาที่ทีม security

## ข้อที่เช็ค
| ส่วน | เช็คอะไร |
|---|---|
| 0 | Docker เปิดอยู่, มี git, มีโปรเจกต์ตัวอย่าง |
| 1 | pull image ตาม version ที่ pin ไว้ได้ (ไม่ใช้ `:latest`) |
| 2 | สแกน `sample-vulnerable` ครบทุก scanner ใน Docker, เจอช่องโหว่ที่ฝังไว้ (SQLi, BOLA, prompt injection, Keycloak, เลขบัตร ปชช., AWS key, dependency เก่า, IaC), gate = FAIL, รายงานไม่แสดงตัวอักษรของ secret, ไฟล์รายงานไม่เป็นของ root |
| 3 | โหมด `--changed-since` รายงานเฉพาะไฟล์ที่เพิ่งแก้ |
| 4 | ถ้า scanner รันไม่ได้ gate ต้อง FAIL (`--require-all`) และ `--allow-skipped` ต้องเตือนในรายงาน |
| 5 | pre-commit hook บล็อก commit ที่มี SQLi + AWS key และปล่อย commit ที่แก้แล้ว |
| 6 | (ถ้าใส่ repo) scanner ทุกตัวรันกับ repo จริงได้ |

## ถ้า FAIL
- `docker running` FAIL → เปิด Docker Desktop แล้วรันใหม่
- `pull ...` FAIL → เช็ค proxy / สิทธิ์เข้า Docker Hub และ ghcr.io
- `trivy ...` FAIL ครั้งแรก → มักเป็นการโหลดฐานข้อมูล Trivy ไม่สำเร็จ ลองรันใหม่อีกครั้ง
- ข้ออื่น → ส่งไฟล์ `docker-test-result.txt` มาให้ทีม security ได้เลย
