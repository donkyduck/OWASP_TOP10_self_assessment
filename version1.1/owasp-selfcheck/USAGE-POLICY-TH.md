# เงื่อนไขการใช้ SkillMap OWASP self-check

ฉบับที่ 1.0 · มีผล 2026-12-11 · ใช้กับทุกรีโปของ SkillMap (P1–P9, frontend, IaC) ที่ส่งโค้ดเข้า `main`

สรุปสั้น: สคริปต์นี้ใช้ในขั้น **dev** เท่านั้น นักพัฒนารันบนเครื่องตัวเองและผ่าน pre-commit hook แล้ว GitLab CI ตรวจซ้ำในทุก Merge Request
ปัญหาระดับ high ขึ้นไป, secret และเลขบัตรประชาชนจริง ห้าม merge เด็ดขาด ส่วน staging และ production ต้องใช้การทดสอบอื่นเพิ่ม (ดูข้อ 6)

ค่าที่เป็นตัวเลขในเอกสารนี้ (SLA, 90 วัน) เป็นค่าตั้งต้นที่เสนอ ทีม security ปรับได้โดยแก้เอกสารนี้ผ่าน MR

## 1. ต้องรันเมื่อไร

| จุดที่รัน | ใครเป็นคนรัน | คำสั่ง / กลไก | บังคับไหม |
|---|---|---|---|
| ทุกครั้งที่ `git commit` | อัตโนมัติ (pre-commit hook) | `hooks/pre-commit` ตรวจ secret และปัญหาใหม่ระดับ high | บังคับ: ทุกคนต้องติดตั้ง hook |
| ก่อนเปิด Merge Request | นักพัฒนา | `owasp-check.sh . --changed-since origin/main` | บังคับ: แนบผลใน MR |
| ทุก Merge Request | GitLab CI | job `owasp-selfcheck:mr` | บังคับ: เปิด "Pipelines must succeed" |
| หลัง merge เข้า `main` | GitLab CI | job `owasp-selfcheck:full` (สแกนทั้งรีโป + git history) | บังคับ |
| ทุกสัปดาห์ | GitLab CI schedule (ทีม security ตั้งค่า) | job `owasp-selfcheck:full` | บังคับ: จับ CVE ใหม่ในไลบรารีเดิม |
| เพิ่มหรืออัปเกรด dependency | นักพัฒนา | `owasp-check.sh .` (เต็ม) | บังคับ |
| ก่อนติด release tag / deploy ขึ้น staging | หัวหน้าทีม | ดูผล job `full` ล่าสุดบน `main` ต้องไม่มี critical/high ที่เปิดอยู่ | บังคับ |

## 2. เกณฑ์ผ่าน / ไม่ผ่าน

| ผลที่พบ | บน MR | ถ้าพบบน `main` (job full / schedule) |
|---|---|---|
| Secret, API key, รหัสผ่าน, เลขบัตรประชาชนจริง (gitleaks) | **ห้าม merge** ยกเว้นไม่ได้ | rotate/revoke ภายใน 24 ชั่วโมง แล้วแจ้งทีม security เพื่อล้าง git history |
| Critical | **ห้าม merge** | แก้ภายใน 7 วัน |
| High | **ห้าม merge** | แก้ภายใน 30 วัน |
| Medium | merge ได้ ถ้าแก้ใน MR นี้ หรือเปิด ticket พร้อมวันครบกำหนด | แก้ภายใน 90 วัน |
| Low / Info | ไม่บังคับ | พิจารณาตาม backlog |
| ตัวสแกนขึ้น `SKIPPED` หรือ `FAILED` (ทั้งบนเครื่องและใน CI) | **ไม่ผ่าน** (เป็นค่าเริ่มต้นตั้งแต่ v1.1) | แก้ pipeline ภายใน 2 วันทำการ |
| Manual checks ของ profile ทีม | ต้องติ๊กใน MR description และ reviewer ตรวจ | ทบทวนทุก release |

ห้ามแก้ `OWASP_FAIL_ON` ให้หลวมกว่า `high`, ห้ามใช้ `--allow-skipped` ใน CI, ห้ามลบหรือปิด job `owasp-selfcheck:*` และห้ามใส่ `allow_failure: true` โดยไม่มีการอนุมัติจากทีม security

## 3. การข้ามหรือยกเว้น

| วิธี | ใช้ได้เมื่อ | ใครอนุมัติ | ข้อจำกัด |
|---|---|---|---|
| `git commit --no-verify` | งาน WIP บน branch ส่วนตัวเท่านั้น | ไม่ต้อง | ห้ามใช้ข้ามคำเตือนเรื่อง secret, CI ยังตรวจเหมือนเดิม |
| `// nosemgrep: <rule-id>` ในโค้ด | false positive ที่อธิบายได้ เช่น ตรวจสิทธิ์ใน middleware | reviewer ของ MR | ต้องมีเหตุผลต่อท้ายในบรรทัดเดียวกัน |
| รายการ `ignore` ใน `.owasp-check.json` | ยอมรับความเสี่ยงชั่วคราว เช่น ไลบรารียังไม่มีเวอร์ชันแก้ | หัวหน้าทีม **และ** security champion ผ่าน MR | ต้องมี `reason`, `owner`, `expires` ไม่เกิน 90 วัน |

สคริปต์บังคับเงื่อนไขในตารางนี้เอง: รายการ `ignore` ที่ไม่มี `reason`, `owner` หรือ `expires`, ที่ `expires` เกิน 90 วัน หรือที่พยายามยกเว้น secret/เลขบัตรประชาชน จะไม่ถูกนำมาใช้ และรายงานจะแสดงไว้ในหัวข้อ "Suppression file problems" เมื่อหมดอายุ ปัญหาจะกลับมานับใหม่

แนะนำให้เพิ่ม `.owasp-check.json` และ `tools/owasp-selfcheck/` ใน `CODEOWNERS` ให้ security champion ต้องอนุมัติทุกครั้งที่มีการแก้ไข

## 4. หน้าที่ของแต่ละคน

| บทบาท | หน้าที่ |
|---|---|
| นักพัฒนา | ติดตั้ง hook, รันก่อนเปิด MR, แก้ปัญหาตามเกณฑ์ข้อ 2, ติ๊ก manual checks |
| Reviewer | ดูว่า job ผ่าน, อ่านเหตุผลของ `nosemgrep` และรายการ `ignore`, ตรวจ manual checks ที่ติ๊กไว้ |
| หัวหน้าทีม | ตั้งค่า CI และ profile ของรีโป, อนุมัติการยกเว้น, ติดตาม SLA ของปัญหาบน `main` |
| Security champion (1 คนต่อทีม) | ร่วมอนุมัติการยกเว้น, ทบทวนรายการ `ignore` ที่ใกล้หมดอายุทุกเดือน |
| ทีม security | ดูแลกฎและเวอร์ชันของเครื่องมือ, ตั้ง schedule รายสัปดาห์, อนุมัติการเปลี่ยนเกณฑ์ |

## 5. เวอร์ชันของเครื่องมือ

- ทีม security เป็นผู้ออกเวอร์ชันใหม่ของ `owasp-selfcheck` (กฎ, profile, เวอร์ชันตัวสแกน)
- แต่ละรีโปต้องอัปเดต `tools/owasp-selfcheck/` เป็นเวอร์ชันล่าสุดภายใน 2 สัปดาห์หลังประกาศ
- ห้ามแก้กฎใน `tools/owasp-selfcheck/rules/` ในรีโปของทีมเอง ถ้าต้องการกฎเพิ่มหรือพบ false positive ซ้ำ ให้แจ้งทีม security

## 6. สิ่งที่สคริปต์นี้ไม่ครอบคลุม

ผ่านสคริปต์นี้ไม่ได้แปลว่าระบบปลอดภัยพร้อมขึ้น production สคริปต์ตรวจ **โค้ดและไฟล์ตั้งค่าในรีโป** ในขั้น dev เท่านั้น สิ่งเหล่านี้ต้องทำแยก:

| ขั้น | สิ่งที่ต้องทำเพิ่ม | ผู้รับผิดชอบ |
|---|---|---|
| Staging | DAST แบบ login แล้ว (ZAP active scan / Burp) กับ API และเว็บ, ทดสอบ BOLA ข้าม P2/P5/P6 ด้วยผู้ใช้ 2 คน | ทีม security |
| Staging | Red team / prompt injection test ของ P6 AI Advisory บน Bedrock จริง | ทีม security + ทีม P6 |
| ก่อน go-live และปีละครั้ง | Penetration test โดยผู้ทดสอบอิสระ รวม ThaiID/Keycloak flow | ทีม security |
| AWS runtime | AWS Security Hub, Config, GuardDuty ตรวจค่าที่ตั้งจริงบนบัญชี (สคริปต์เห็นแค่ Terraform ในรีโป) | ทีม P9 / platform |
| Production | Log, alert และ incident response ตาม A09 | ทีม P9 + SOC |

ตัว `--target-url` ของสคริปต์เป็นแค่ ZAP baseline แบบ passive ใช้กับ dev เพื่อดู header และค่าพื้นฐาน ไม่ทดแทน DAST บน staging
