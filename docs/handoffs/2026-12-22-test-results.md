<!--
SPDX-FileCopyrightText: 2026 aeterna-rongroi contributors
SPDX-License-Identifier: CC-BY-SA-4.0
-->

# Handoff — หน้าผลทดสอบ ฟอร์ม tester และ ledger ที่บอก commit

> **สถานะ:** เปิดใช้บน `dev` แล้วเมื่อ 2026-12-22 · เหลือสรุปผลหลัง release ถัดไป (หัวข้อ 4)
> **ADR:** [0074](../adr/0074-a-coverage-table-for-the-rules.md) และ [0076](../adr/0076-lab-replay.md) (หัวข้อที่ลงวันที่ 2026-12-22)
> **เจ้าของการตัดสินใจ:** Pik · **ทำโดย:** Claude Code - Claude Opus 5.6 (Orchestrator) กับ engineer run ผ่าน `aeterna-delegate`

## 1. สิ่งที่มีแล้ว

| อะไร | ที่ไหน |
|---|---|
| หน้าผลทดสอบ ไทยและอังกฤษ | [`docs/test-results.md`](../test-results.md) · [`docs/test-results.th.md`](../test-results.th.md) (#342) |
| ฟอร์ม "ฉันทดสอบแล้ว" | `.github/ISSUE_TEMPLATE/test-report.yml` (#342 · #343 ให้ช่องผลเริ่มที่ "ไม่แน่ใจ") |
| วิธีช่วยทดสอบ | [`CONTRIBUTING.md`](../../CONTRIBUTING.md) หัวข้อ "Help test" |
| โพสต์ชวน tester | [Discussion 344](https://github.com/aeterna/aeterna-rongroi/discussions/344) |
| ผล lab บน 0.19.0 | ผ่าน 11 จาก 11 ฉาก รหัสการรันอยู่ใน ADR 0076 และมี 15 แถวใน `rules/measured.csv` |
| ช่อง `commit` ใน ledger | `cargo xtask lab-check --evidence … --date … --commit …` |

## 2. กฎสั้นสำหรับ session อื่น

- **ลงตาราง "Found, fixed and released" ได้เมื่อครบทุกข้อ:** อยู่ใน release แล้ว มีหลักฐานตรวจซ้ำ และถ้ามาจากการตรวจ security ภายใน เรื่องนั้นต้องปิดแล้ว
- เขียนอาการ ผลกระทบ และสิ่งที่แก้ ไม่เขียนวิธีหลบการตรวจ และไม่ใส่เลขเคสภายใน
- ผลจากชุมชนอยู่ตารางของตัวเอง ไม่ลง `rules/measured.csv` และไม่ใช้เลื่อนสถานะ rule (ADR 0074)
- แก้หน้าไทยหรืออังกฤษ ให้แก้อีกภาษาใน PR เดียวกัน
- repo เป็น public และเผยแพร่ตั้งแต่ push ข้อความถึง tester (หน้าผล ฟอร์ม โพสต์ คำตอบ) ให้ Pik อ่านก่อน push
- ฉากจากคนนอก: อ่านสคริปต์ทั้งไฟล์ก่อนรัน และใช้สำเนาใหม่ของ `share.img` ทุกครั้ง

## 3. คัดกรองผลจาก tester

ไม่มีอะไรเฝ้า issue อัตโนมัติ เปิด session แล้วสั่ง "คัดกรองผลทดสอบ Rongroi"

1. ดู issue ที่ติดป้าย `type: test report`
2. มีข้อมูลส่วนตัวหรือวิธีหลบการตรวจ ให้ลบเนื้อหาออกจาก issue รวมถึงประวัติการแก้ไขก่อน
3. ข้อมูลไม่ครบ ให้ถามใน issue เดิม
4. ผลไม่ตรงตามคาด ให้เปิดเป็นบั๊กหรือผลผิด
5. ข้อมูลครบ ให้เพิ่มลงตาราง "Reported by the community" ทั้งสองภาษา พร้อมลิงก์ issue และชื่อเครดิตถ้าเจ้าตัวให้ไว้

ข้อความตอบที่ Pik อนุมัติแล้วเก็บไว้ในเอกสารแผน (นอก repo)

## 4. งานที่เหลือ

**ตอน release ถัดไป** (อยู่ใน `GOVERNANCE.md` "How to release" แล้ว)

- รัน lab ทุกฉากบน tag ใหม่ แล้วเพิ่มแถวใน ledger
- อัปเดตหน้าผลทั้งสองภาษา รวมจำนวน rule ที่ยังเป็น experimental
- เปลี่ยนภารกิจทดสอบ 3 ถึง 5 ข้อ
- สรุปให้ Pik: มีคนส่งผลไหม ข้อมูลครบไหม ใช้เวลาคัดกรองเท่าไร แล้วให้ Pik ตัดสินเรื่องขึ้นเว็บ

**ยังไม่ทราบสาเหตุ:** ฉากเปลี่ยนเวลาเครื่องเห็นการเปลี่ยนหนึ่งครั้งจากสองครั้ง (ADR 0078)

## 5. ทางถอย

- หน้าและฟอร์ม: revert #342 และ #343 ส่วน issue ที่ส่งเข้ามาแล้วยังอยู่
- ช่อง `commit`: revert PR ของ ledger ทั้งอัน เพราะตัวอ่านกับไฟล์ต้องเปลี่ยนพร้อมกัน
