<div align="center">

[English](README.md) · **ภาษาไทย**

# aeterna-rongroi (ร่องรอย)

**โปรแกรมเช็คเครื่อง FiveM ฟรี ทำงาน offline แสดงหลักฐาน ไม่ตัดสินแทนคน**

<a href="https://aeterna.github.io/aeterna-rongroi/">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/trace-slabs-th-dark.svg">
  <img alt="ภาพเคลื่อนไหวจากข้อมูลตัวอย่าง แหล่งข้อมูลของ Windows ห้าแหล่งวางเรียงกันเป็นแผ่น แต่ละแผ่นยาวเท่าจำนวนวันที่ยังย้อนดูได้ แผ่นสแกนเลื่อนจากวันนี้ไปถึง 30 วันก่อนแล้วทำเครื่องหมายสิ่งที่เจอ จากนั้นไฟล์โปรแกรมหายไป แต่ร่องรอยใน USN Journal, Prefetch และ UserAssist ยังอยู่" src="docs/assets/trace-slabs-th-light.svg" width="100%">
</picture>
</a>

### [ดาวน์โหลดแอป (Windows, 0.20.0)](https://github.com/aeterna/aeterna-rongroi/releases/download/v2026.12.25-0.20.0/aeterna-rongroi-0.20.0-windows-x64.exe)

ไฟล์เดียว ไม่ต้องติดตั้ง ไม่ต่อเน็ต · [ไฟล์ทั้งหมดและ SHA256SUMS](https://github.com/aeterna/aeterna-rongroi/releases/tag/v2026.12.25-0.20.0)

**[ลองบนเว็บ](https://aeterna.github.io/aeterna-rongroi/) · [คู่มือ SS](docs/screenshare-guide.th.md) · [Rules](docs/rules-reference.th.md) · [ผลทดสอบ](docs/test-results.th.md) · [ความเป็นส่วนตัว](PRIVACY.md) · [ผู้สนับสนุน](docs/supporters.th.md) · [Discord](https://discord.gg/eZ8CNrGe2b)**

[![Release](https://img.shields.io/badge/Release-0.20.0-0869b0?style=flat-square&logo=windows)](https://github.com/aeterna/aeterna-rongroi/releases)
[![Rules](https://img.shields.io/badge/Rules-85-6a4fe0?style=flat-square)](docs/rules-reference.th.md)
[![License](https://img.shields.io/badge/License-GPL--3.0-4f5d77?style=flat-square)](LICENSE)

[เริ่มใช้งาน](#เริ่มต้นใช้งานด่วน) · [ใช้คู่กับรายงานเซิร์ฟเวอร์](#ใช้คู่กับรายงานจากเซิร์ฟเวอร์ของคุณ) · [ตรวจอะไรบ้าง](#ขอบเขตการตรวจ-85-rules-จาก-27-collectors) · [ตรวจสอบไฟล์](#การตรวจสอบความถูกต้องของไฟล์ที่ดาวน์โหลด) · [สถาปัตยกรรม](#สถาปัตยกรรมทางนิติวิทยาศาสตร์คอมพิวเตอร์-forensic-architecture)

</div>

> [!WARNING]
> **ยังเป็นรุ่นทดลอง (pre-alpha)** ตอนนี้โปรแกรมตรวจด้วย rule ทั้งหมด 85 ตัว จาก collector 27 ตัว เกือบทั้งหมดยังอยู่ในสถานะทดลอง (experimental) และยังไม่ได้ผ่านการสอบทานกับเครื่องจริงมากพอ ห้ามแบนผู้เล่นโดยอาศัยรายงานนี้เพียงอย่างเดียว และห้ามใช้โปรแกรมนี้เพื่อรับรองว่าเครื่อง "สะอาด"

**รุ่นล่าสุด: [0.20.0](https://github.com/aeterna/aeterna-rongroi/releases/tag/v2026.12.25-0.20.0)**, 25 ธันวาคม 2026.

**โปรแกรมตรวจเครื่อง (PC check) สำหรับชุมชน FiveM แบบ open-source ทำงาน offline** มองหาร่องรอยที่โปรโกงทิ้งไว้บนเครื่อง Windows และการตั้งค่าเครื่องที่เปิดทางให้โกงได้ง่าย แล้วแสดงหลักฐานพร้อมที่มาทางเทคนิคให้คนดู **ไม่มีวันบอกว่าเครื่อง "สะอาด"**

ผู้เล่นสามารถเปิดตรวจเครื่องตัวเองได้ หรือให้แอดมินดูผ่านการแชร์หน้าจอ (SS) โดยผู้เล่นต้องได้รับข้อมูลและให้ความยินยอมก่อนเสมอ

*rongroi* แปลว่า "ร่องรอย" (Traces)

## เริ่มต้นใช้งานด่วน

### 1. แอปแบบหน้าต่าง Desktop (แนะนำ)
1. ดาวน์โหลดไฟล์ `aeterna-rongroi-0.20.0-windows-x64.exe` จาก [Official Releases](https://github.com/aeterna/aeterna-rongroi/releases)
2. เปิดใช้งานได้ทันที (ไม่ต้องติดตั้ง เป็นไฟล์เดี่ยว portable ทำงาน offline)
3. เลือก **ตรวจเครื่องตัวเอง (Self Check)** หรือ **โหมดแชร์หน้าจอ (SS Mode)** สำหรับให้แอดมินตรวจ
4. สลับดูระหว่าง **สรุปภาพรวม (Overview Summary)** สำหรับคนทั่วไปพร้อมปุ่มส่งให้ AI ช่วยวิเคราะห์ และ **รายงานฉบับเต็ม (Detailed Report)** สำหรับหลักฐานเชิงลึก

### 2. แบบบรรทัดคำสั่ง Standalone CLI (สำหรับเครื่องที่ไม่มี WebView)
เปิด Command Prompt (`cmd`) แล้วรัน:
```bat
.\aeterna-rongroi-cli-0.20.0-windows-x64.exe scan --mode self --lang th
```
สำหรับการตรวจผ่านการแชร์หน้าจอพร้อมซ่อน path ผู้ใช้:
```bat
.\aeterna-rongroi-cli-0.20.0-windows-x64.exe scan --mode ss --lang th
```

## ใช้คู่กับรายงานจากเซิร์ฟเวอร์ของคุณ

Rongroi เห็นแค่ร่องรอยบนเครื่องผู้เล่น ส่วนเซิร์ฟเวอร์เห็นว่าเกิดอะไรในเกม วางเวลาของสองฝั่งเทียบกัน แล้วให้ทีมงานตัดสิน อย่าใช้ฝั่งเดียวแบนใคร

ถ้าเซิร์ฟเวอร์ยังไม่มีรายงาน ใช้ [Nakara Guard](https://aeterna.github.io/nakara-oss/guard/) ของเราได้ฟรี (MIT) มันเช็ค event ที่คุณลงทะเบียนไว้ก่อนโค้ดของคุณทำงาน และจดเหตุผลพร้อมรหัสทุกครั้งที่หยุด Guard [ไม่ใช่ anticheat](https://github.com/aeterna/nakara-oss/blob/main/docs/guard-is-not-an-anticheat.md) และสองโปรแกรมนี้ไม่ได้ส่งข้อมูลหากัน คนเป็นผู้เทียบเอง

## คืออะไร — และไม่ใช่อะไร

| คือ | ไม่ใช่ |
|---|---|
| ตัวช่วยดูหลักฐาน ให้ผู้เล่นตรวจเครื่องตัวเอง หรือให้แอดมินดูโดยผู้เล่นยินยอม | หลักฐานว่าใครบริสุทธิ์หรือผิด |
| โปรแกรมระดับผู้ใช้ (User-mode) ที่ **อ่านอย่างเดียว** | kernel driver, service หรืออะไรที่แอบรันเบื้องหลัง |
| เปิดเผย: rule และการตรวจทุกตัวอยู่ใน repo นี้ ตรวจสอบได้ทุกบรรทัด | มองเห็นโปรแบบฮาร์ดแวร์ (DMA) หรือเมนูที่ซ่อนจากการแชร์จอ |
| Offline: โค้ดของเราไม่ส่งข้อมูลอะไรออกไปไหนทั้งสิ้น (มี CI ดักตรวจ) | บริการออนไลน์หรือรายชื่อแบน |

## การรับประกันความเป็นส่วนตัว (Privacy Guarantee)

- **ไม่มีโค้ดต่อเน็ต 100%:** โค้ดของ aeterna-rongroi ไม่มีส่วนต่อเน็ตเลย และ Continuous Integration (CI) จะปฏิเสธ build ทันทีหากมีการใส่โค้ด network เข้ามา
- **ไม่ละเมิดความเป็นส่วนตัว:** ไม่ถ่ายภาพหน้าจอ ไม่อ่านประวัติเบราว์เซอร์ ไม่มีการรีโมตเข้าเครื่อง และไม่มีการ dump หน่วยความจำ
- **ระบบขอความยินยอมในโหมด SS:** โหมดสำหรับแชร์หน้าจอจะอธิบายว่าจะตรวจอะไรบ้าง และให้ผู้เล่นเป็นคนกดอนุญาตเท่านั้น ผู้เล่นมีสิทธิ์ปฏิเสธ และหากปฏิเสธ โปรแกรมจะไม่แตะต้องข้อมูลใดๆ
- **GUI และ CLI:** รุ่นหน้าต่างใช้ Microsoft WebView2 (ส่วนประกอบมาตรฐานของ Windows) หากผู้ใช้ไม่ต้องการให้มี WebView2 สามารถใช้งานรุ่นบรรทัดคำสั่ง (`aeterna-rongroi-cli`) ซึ่งทำงานบน Terminal 100%

รายละเอียด: [PRIVACY.md](PRIVACY.md)

## ขอบเขตการตรวจ (85 Rules จาก 27 Collectors)

| หัวข้อการตรวจ | ขอบเขตทางเทคนิคและหลักฐานที่อ่าน |
|---|---|
| **ตัว FiveM เอง** | ตรวจสอบลายเซ็นดิจิทัล (Authenticode), ไฟล์ในโฟลเดอร์ `plugins`, `asi`, DLL ปลอมในโฟลเดอร์หลัก (`version.dll`, `dxgi.dll`), และแคชเซิร์ฟเวอร์ |
| **โปรแกรมที่เคยรัน** | ร่องรอยจาก Prefetch, BAM (Background Activity Moderator), PCA, และตรวจจับโปรแกรมที่เคยรันจากโฟลเดอร์ชั่วคราวแต่ปัจจุบันไฟล์หายไป (Ephemeral Execution) |
| **ร่องรอยการลบบันทึก** | ตรวจจับความผิดปกติของ NTFS Change Journal (USN Truncation / Reset), การลบโฟลเดอร์ DigitalEntitlements, และการเคลียร์ Windows Event Logs |
| **การป้องกันของ Windows** | ตรวจสอบสถานะ Microsoft Defender, การยกเว้นโฟลเดอร์ (Exclusions), UEFI Secure Boot, TPM 2.0, HVCI (Memory Integrity), และโหมด Test-signing |
| **ไดรเวอร์อันตราย** | เปรียบเทียบไดรเวอร์ทั้งหมดที่ลงทะเบียนไว้กับฐานข้อมูล **1,847 แฮชไดรเวอร์อันตรายของ LOLDrivers** (การโจมตีแบบ BYOVD) |
| **ความสมบูรณ์ของโค้ดระบบ** | ตรวจสอบ Event ID 3033 (ไดรเวอร์ถูกบล็อก) และ 3077 (เพิกถอนสิทธิ์ไดรเวอร์) จาก Code Integrity Log |
| **ฮาร์ดแวร์และอุปกรณ์** | อุปกรณ์ PCI ที่ Windows จำไว้ พร้อม class และความเร็ว link จาก bus ตำแหน่ง PCI ที่ Windows เริ่มใช้งานในแต่ละครั้งที่ log PCI ยังเก็บไว้ bug check 0xE6 และเมาส์กับคีย์บอร์ด การสแกนแบบ Full อ่านอุปกรณ์ USB จอ และ Bluetooth เพิ่ม เก็บแค่หมายเลขรุ่น ชนิด และเวลาที่ตั้งค่า ต่อ และถอด ไม่มีหมายเลขซีเรียล ชื่อ หรือที่อยู่ สิ่งที่เห็นคือร่องรอยที่อุปกรณ์ทิ้งไว้ เช่น การ์ดที่ Windows เคยตั้งค่าแล้วตอนนี้หายไป ไม่ใช่ตัวโปร |
| **ช่วงก่อนสแกน** | ระหว่างเซสชันเกมล่าสุดจนถึงการสแกน Windows บันทึกการถอดอุปกรณ์กี่ตัว และเริ่มทำงานกี่ครั้ง เป็นจำนวนเท่านั้น |
| **Windows ที่ถูกดัดแปลง** | ตรวจจับ Windows ปรับแต่งที่ตัดระบบความปลอดภัยออก (เช่น AtlasOS, ReviOS) |
| **กรอบเวลาย้อนหลัง** | ระบุขอบเขตเวลาที่บันทึกยังหลงเหลืออยู่ชัดเจน เพื่อไม่ให้ "ไม่เจอ" ถูกเข้าใจผิดว่า "ไม่เคยเกิดขึ้น" |

## การตรวจสอบความถูกต้องของไฟล์ที่ดาวน์โหลด

ไฟล์ทางการทุก release จะถูกแนบมาพร้อมกับ `SHA256SUMS` เพื่อให้ตรวจสอบความถูกต้องได้ก่อนรันเสมอ โดยเปิด Command Prompt (`cmd`) ในโฟลเดอร์ที่ดาวน์โหลด แล้วพิมพ์:

```bat
for %f in (aeterna-rongroi-*-windows-x64.exe) do @certutil -hashfile %f SHA256
```

นำค่า hash ที่ได้ไปเทียบกับบรรทัดของไฟล์นั้นใน `SHA256SUMS` บนหน้า [GitHub Releases](https://github.com/aeterna/aeterna-rongroi/releases)

ไฟล์ที่คอมไพล์เองหรือไม่ผ่านระบบ Release ทางการ จะแสดงป้ายเตือน **UNOFFICIAL BUILD** เด่นชัดบนหัวโปรแกรม

## สถาปัตยกรรมทางนิติวิทยาศาสตร์คอมพิวเตอร์ (Forensic Architecture)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-th-dark.svg">
  <img alt="แหล่งข้อมูล 6 แหล่งใน Windows (USN Journal, Prefetch/BAM/PCA, Authenticode, LOLDrivers, Event Logs, อุปกรณ์ PCI, USB, HID, จอ และ Bluetooth) ส่งร่องรอยเข้า Rust core ที่ทำงาน offline พร้อม rule ทั้งหมด แล้วออกเป็นรายงาน 3 ชั้น ไฟล์ตัวหนึ่งหายไปแต่ร่องรอยยังไปถึงรายงาน และเส้นไป internet ถูกตัด" src="docs/assets/architecture-th-light.svg" width="960">
</picture>

<details>
<summary>ดูแผนภาพเดียวกันแบบ Mermaid</summary>

```mermaid
flowchart TD
    subgraph Sources["Windows Artifacts (อ่านเฉพาะในเครื่อง)"]
        direction TB
        USN["NTFS USN Journal (ร่องรอยการลบ & Anti-Forensics)"]
        EXEC["Execution Traces (Prefetch / BAM / PCA)"]
        AUTH["Authenticode Verification (FiveM Root DLLs)"]
        LOLD["1,847 Vulnerable Drivers (LOLDrivers Hashes)"]
        EVTX["Windows Event Logs (System / Security / CI)"]
        PERIPH["Device Store (PCI, HID, USB, Display, Bluetooth)"]
    end

    subgraph Core["Rongroi Core Engine (Offline Rust Core)"]
        COLLECT["Local Collectors (Read-only)"]
        RULES["85 Deterministic Rules Engine"]
        TIME["Trace Horizon & Session Timeline"]
    end

    subgraph Presentation["User-Controlled Presentation (ADR 0045)"]
        L1["Layer 1: Evidence Row + Strength Badges"]
        L2["Layer 2: Plain Meaning & False Positives"]
        L3["Layer 3: Raw JSON & Repository Line Links"]
    end

    Sources --> COLLECT
    COLLECT --> RULES
    COLLECT --> TIME
    RULES --> Presentation
    TIME --> Presentation

    classDef src fill:#f0f7ff,stroke:#0869b0,stroke-width:1.5px;
    classDef core fill:#f5f3ff,stroke:#6a4fe0,stroke-width:1.5px;
    classDef pres fill:#ecfdf5,stroke:#059669,stroke-width:1.5px;
    class USN,EXEC,AUTH,LOLD,EVTX,PERIPH src;
    class COLLECT,RULES,TIME core;
    class L1,L2,L3 pres;
```

</details>

## โมเดลการแสดงหลักฐาน 3 ชั้น (The 3-Layer Evidence Model, ADR 0045)

ผลการตรวจแต่ละข้อถูกออกแบบให้อ่านง่ายสำหรับผู้เล่นและแอดมินทั่วไป ขณะเดียวกันก็มีข้อมูลเชิงลึกสำหรับผู้เชี่ยวชาญทางเทคนิค:

1. **ชั้นที่ 1: หัวข้อการตรวจ (Row Head)**
   - สถานะของผล: **เจอ (Found)**, **ไม่เจอ (Not found)**, หรือ **ยังไม่ได้วัด (Not measured)** พร้อมรหัสเหตุผล
   - **ป้ายระดับหลักฐาน (Strength Badges)**: บ่งบอกลักษณะของร่องรอยตามหลักนิติวิทยาศาสตร์:
     - `TAMPER` (`ร่องรอยถูกล้าง`) — มีร่องรอยการล้าง log หรือพยายามทำลายหลักฐาน
     - `PRESENCE` (`มีไฟล์อยู่`) — พบไฟล์หรือค่าคอนฟิกตกค้างอยู่จริง
     - `EXECUTION` (`การรันโปรแกรม`) — มีหลักฐานว่าโปรแกรมนั้นเคยถูกรันบนเครื่อง
     - `POSTURE` (`สถานะเครื่อง`) — การตั้งค่าระบบความปลอดภัยของ Windows
     - `CONTEXT` (`ข้อมูลประกอบ`) — บริบทเวลาหรือการตั้งค่าทั่วไป

2. **ชั้นที่ 2: ความหมายและเรื่องปกติ (Meaning & False Positives)**
   - อธิบายว่าข้อนี้หมายถึงอะไรในภาษาที่เข้าใจง่าย
   - **เรื่องปกติที่ทำให้เกิดผลแบบนี้ได้เหมือนกัน**: ระบุโปรแกรมทั่วไปหรือพฤติกรรมปกติของ Windows ที่ทำให้เกิดร่องรอยตรงกัน เพื่อป้องกันการเข้าใจผิดและกล่าวหาผู้เล่นโดยไม่เป็นธรรม
   - แสดงกรอบเวลาที่แหล่งข้อมูลนั้นย้อนดูได้ (Look-back retention) สำหรับข้อที่ไม่เจอ

3. **ชั้นที่ 3: รายละเอียดทางเทคนิคและโค้ดต้นฉบับ (Technical & Code Links)**
   - แสดงข้อมูลดิบ (Observations) ทุก key-value พร้อมปุ่ม **คัดลอก JSON ดิบ**
   - แสดงสถานะ rule, collector ที่ใช้ตรวจ และลิงก์ไปยังไฟล์โค้ดต้นฉบับบน GitHub บรรทัดต่อบรรทัด

## จุดประสงค์การใช้งานและจริยธรรม

โครงการนี้สร้างขึ้นเพื่อสนับสนุนการตรวจสอบที่โปร่งใส เคารพสิทธิ์ และตั้งอยู่บนหลักฐานจริง การดัดแปลงหรือส่งโค้ดที่มีเจตนาช่วยให้โปรโกงหลบเลี่ยงการตรวจ, ช่วยล้างร่องรอย, หรือทำให้รายงานบิดเบือน จะถูกปฏิเสธทันที ดู [AGENTS.md](AGENTS.md)

## อยากได้ระบบเฉพาะของเซิร์ฟ?

Rongroi ฟรีและจะฟรีต่อไป ถ้าเซิร์ฟของคุณต้องการระบบของตัวเอง (ticket · launcher · เครื่องมือแอดมิน · resource ที่ทำเฉพาะ) ทีมเดียวกันรับงานเรทชัดเจนที่ [AETERNA Works](https://aeterna.github.io/works/) ส่วนสคริปต์ FiveM ฟรีที่ตรวจได้ก่อนลง อยู่ที่ [nakara-oss](https://github.com/aeterna/nakara-oss)

## สัญญาอนุญาต (License)

- โค้ด: **GPL-3.0-or-later** ภายใต้ข้อกำหนดเพิ่มเติมของ GPL Section 7 (คงการระบุแหล่งที่มา และระบุชัดเจนหากเป็นรุ่นแก้ไขที่ไม่เป็นทางการ) ดู [NOTICE](NOTICE)
- Rules, คำแปล, และ Fixture: **CC-BY-SA-4.0**
