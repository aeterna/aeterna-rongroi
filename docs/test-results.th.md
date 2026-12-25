# ผลทดสอบ

ทดสอบอะไรไปแล้ว เจอและแก้อะไรแล้ว พร้อม commit ของแต่ละรายการ เพื่อให้ทุกคนตรวจงานของเราได้

English: [test-results.md](test-results.md) · วิธีช่วยทดสอบ: [CONTRIBUTING.md](../CONTRIBUTING.md#help-test)

## อ่านก่อน

- lab คือเครื่องเสมือนหนึ่งเครื่อง: Windows 11 บน Arm, build 26300 ไม่ใช่ PC เล่นเกมทั่วไป
- ฉากที่ผ่านแปลว่าโปรแกรมแสดงร่องรอยนั้นได้ ไม่ได้แปลว่าหาชีตเจอทุกแบบ
- ไม่มีผลใดในหน้านี้บอกว่าเครื่องสะอาด ([ADR 0002](adr/0002-evidence-not-verdict.md))
- ใน 0.20.0 มี rule 74 จาก 85 ตัวที่ยังเป็น experimental ดูจำนวนเต็มที่ [coverage.md](coverage.md)

## แสดงได้จริงใน lab

ผ่านครบสิบเอ็ดฉากเมื่อ 2026-12-25 ด้วย build จาก tag 0.20.0 ([`383164b`](https://github.com/aeterna/aeterna-rongroi/commit/383164b)) ผู้ดูแลสร้างเองจาก source เดียวกับ release
ไม่ใช่ไฟล์ที่แจกใน release และผ่านครบเช่นกันเมื่อ 2026-12-22 ด้วย build ของ 0.19.0 ([`37181bd`](https://github.com/aeterna/aeterna-rongroi/commit/37181bd)) รายการรันอยู่ใน [ADR 0076](adr/0076-lab-replay.md)

| ฉาก | เพิ่มใน | build ก่อนหน้าที่ทดสอบ |
|---|---|---|
| [โปรแกรมไม่มีลายเซ็นที่ตั้งให้เปิดพร้อมบัญชีผู้ใช้](../lab/scenarios/autostart/unsigned-program-in-profile-run-key/README.md) | [`61e149b`](https://github.com/aeterna/aeterna-rongroi/commit/61e149b) | [`2d0c11d`](https://github.com/aeterna/aeterna-rongroi/commit/2d0c11d) |
| [โฟลเดอร์ FiveM ถูกยกเว้นจาก Microsoft Defender](../lab/scenarios/defender_exclusion/fivem-folder-excluded/README.md) | [`61e149b`](https://github.com/aeterna/aeterna-rongroi/commit/61e149b) | [`2d0c11d`](https://github.com/aeterna/aeterna-rongroi/commit/2d0c11d) |
| [Application log ถูกล้าง](../lab/scenarios/evtx/application-log-cleared/README.md) | [`61e149b`](https://github.com/aeterna/aeterna-rongroi/commit/61e149b) | [`2d0c11d`](https://github.com/aeterna/aeterna-rongroi/commit/2d0c11d) |
| [ไฟล์ Application log ถูกตั้งเป็นอ่านอย่างเดียว](../lab/scenarios/evtx/application-log-read-only/README.md) | [`61e149b`](https://github.com/aeterna/aeterna-rongroi/commit/61e149b) | [`2d0c11d`](https://github.com/aeterna/aeterna-rongroi/commit/2d0c11d) |
| [ชื่อของ FiveM อยู่ในไฟล์ hosts](../lab/scenarios/net_config/fivem-name-in-hosts/README.md) | [`61e149b`](https://github.com/aeterna/aeterna-rongroi/commit/61e149b) | [`2d0c11d`](https://github.com/aeterna/aeterna-rongroi/commit/2d0c11d) |
| [ปิด script block logging ของ Windows PowerShell](../lab/scenarios/posture/script-block-logging-off-by-machine-policy/README.md) | [`61e149b`](https://github.com/aeterna/aeterna-rongroi/commit/61e149b) | [`2d0c11d`](https://github.com/aeterna/aeterna-rongroi/commit/2d0c11d) |
| [ปิด script block logging ของ PowerShell 7](../lab/scenarios/posture/pwsh-script-block-logging-off-by-machine-policy/README.md) | [`61e149b`](https://github.com/aeterna/aeterna-rongroi/commit/61e149b) | [`2d0c11d`](https://github.com/aeterna/aeterna-rongroi/commit/2d0c11d) |
| [เวลาเครื่องถูกเปลี่ยนก่อนเข้าเกม](../lab/scenarios/game_windows/clock-changed-before-the-session/README.md) | [`85f4215`](https://github.com/aeterna/aeterna-rongroi/commit/85f4215) | [`508ab46`](https://github.com/aeterna/aeterna-rongroi/commit/508ab46) |
| [โปรแกรมที่ยังมีป้ายบอกว่าดาวน์โหลดมา](../lab/scenarios/game_windows/downloaded-program-with-its-zone/README.md) | [`85f4215`](https://github.com/aeterna/aeterna-rongroi/commit/85f4215) | [`508ab46`](https://github.com/aeterna/aeterna-rongroi/commit/508ab46) |
| [โปรแกรมที่เปลี่ยนชื่อ รัน แล้วถูกลบ](../lab/scenarios/game_windows/renamed-program-run-then-deleted/README.md) | [`85f4215`](https://github.com/aeterna/aeterna-rongroi/commit/85f4215) | [`508ab46`](https://github.com/aeterna/aeterna-rongroi/commit/508ab46) |
| [โปรแกรมที่เปลี่ยนชื่อขณะรันอยู่](../lab/scenarios/game_windows/program-renamed-while-running/README.md) | [`bb1f48f`](https://github.com/aeterna/aeterna-rongroi/commit/bb1f48f) | [`d5c4975`](https://github.com/aeterna/aeterna-rongroi/commit/d5c4975) |

ฉากเปลี่ยนเวลาเครื่องเปลี่ยนเวลาสองครั้ง โปรแกรมแสดงหนึ่งในสองครั้ง ทั้งในเดือนตุลาคม บน 0.19.0 และบน 0.20.0 และยังไม่ทราบสาเหตุ
([ADR 0078](adr/0078-programs-recorded-near-a-game-session.md)) ฉากนี้กำหนดไว้แค่ว่าต้องเห็นอย่างน้อยหนึ่งครั้ง

## เจอ แก้ และ release แล้ว

ตัวแก้แต่ละรายการมาพร้อมเทสต์อัตโนมัติที่จะล้มถ้าปัญหากลับมา รายการเหล่านี้ไม่ใช่การรันใน lab

| ปัญหา | แก้ใน | release แรก | เทสต์ |
|---|---|---|---|
| โฟลเดอร์ FiveM ที่อ่านไม่ได้หนึ่งอัน ทำให้ทุก rule เรื่องโฟลเดอร์ FiveM วัดไม่ได้ | [`5aa8eb2`](https://github.com/aeterna/aeterna-rongroi/commit/5aa8eb2) | 0.3.0 | `a_rule_for_a_place_that_was_read_keeps_its_answer_when_another_place_was_not` |
| Event Log service ที่ไม่ตอบ ทำให้ rule อื่นเรื่อง event log ใช้ไม่ได้ไปด้วย | [`9ec9498`](https://github.com/aeterna/aeterna-rongroi/commit/9ec9498) | 0.3.0 | `a_service_that_never_answers_costs_the_configuration_and_not_the_logs` |
| การอ่านที่ล้มอาจถูกนับรวมแทนที่จะแสดงให้เห็น | [`5f42c5c`](https://github.com/aeterna/aeterna-rongroi/commit/5f42c5c) | 0.2.0 | `ss_view_lists_a_read_failed_result_even_though_its_rule_declared_it` |
| ด่านตรวจ rule ของเราเองสองตัวไม่มีวันล้ม | [`44dde86`](https://github.com/aeterna/aeterna-rongroi/commit/44dde86) | 0.2.0 | `a_match_field_the_collector_cannot_emit_is_rejected` |
| หน้าภาพรวมอาจบอกว่าสแกนโดยไม่มีสิทธิ์ผู้ดูแลระบบ ทั้งที่มีสิทธิ์นั้น | [`56de0ee`](https://github.com/aeterna/aeterna-rongroi/commit/56de0ee) | 0.20.0 | `does not say an administrator's scan ran without those rights` |

รายการสุดท้ายตรวจซ้ำด้วยไฟล์ที่แจกใน release 0.20.0 ด้วย โดยรันแบบผู้ดูแลระบบบน PC Windows 11

เราเพิ่มรายการที่นี่เมื่อตัวแก้อยู่ใน release และตรวจซ้ำแล้วเท่านั้น ส่วนรายงานเรื่องวิธีหลบการตรวจจัดการแบบส่วนตัว
([SECURITY.md](../SECURITY.md))

## ชุมชนรายงาน

ผลที่คนส่งเข้ามา เรายังไม่ได้ทดสอบซ้ำเอง และผลเหล่านี้ไม่เปลี่ยนสถานะของ rule

ยังไม่มีรายงาน

## การทดสอบที่ช่วยเราได้ตอนนี้

ส่งผลด้วยฟอร์ม [ฉันทดสอบแล้ว](https://github.com/aeterna/aeterna-rongroi/issues/new?template=test-report.yml)

1. **รัน Self Check หนึ่งครั้งบน Windows 10** ผลที่คาด: สแกนจบ และรายการที่วัดไม่ได้มีเหตุผลกำกับ
2. **รัน Self Check บนเครื่องที่ใช้ antivirus อื่นนอกจาก Microsoft Defender** ผลที่คาด: เหมือนข้อ 1
3. **ดูภาพวันที่ในหน้าภาพรวมบนจอของคุณ** ผลที่คาด: วันที่ไม่ทับกัน และไม่ถูกตัดที่ขอบภาพ บอกขนาดจอและค่า scale ของ Windows มาด้วย
4. **เปิดโหมด SS กับเพื่อน** ผลที่คาด: ไม่เห็นชื่อผู้ใช้ Windows ของคุณ
5. **อ่านผลของตัวเอง** แล้วบอกเราว่าประโยคไหนอ่านยาก ข้อนี้ไม่มีคำตอบที่ถูกหรือผิด
