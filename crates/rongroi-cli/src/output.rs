// SPDX-FileCopyrightText: 2026 aeterna-rongroi contributors
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of aeterna-rongroi, a cheat-detection tool. Using it to evade detection is out of scope — see AGENTS.md.

//! Text output of the CLI in English and Thai.

use std::fmt::Write as _;

use clap::ValueEnum;
use rongroi_core::bundle::Bundle;
use rongroi_core::model::{
    BootTime, EvidenceState, Mode, Observation, ScanTier, SensitiveKind, UnmeasuredReason,
};
use rongroi_core::view::{EntrySource, ReportView, RowBand, Timeline};

use crate::trace_ages::Words;

/// Output language.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Lang {
    /// English.
    En,
    /// Thai.
    Th,
}

impl Lang {
    fn code(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::Th => "th",
        }
    }
}

const UNOFFICIAL: &str = "UNOFFICIAL BUILD";

fn text(lang: Lang, key: &str) -> &'static str {
    match (lang, key) {
        (Lang::En, "unofficial") => {
            "not built by the aeterna-rongroi release workflow. Do not rely on this result."
        }
        (Lang::Th, "unofficial") => "ไม่ได้สร้างจากระบบ release ของ aeterna-rongroi อย่าเชื่อผลตรวจนี้",
        (Lang::En, "official") => "official build",
        (Lang::Th, "official") => "build ทางการ",
        (Lang::En, "found") => "FOUND",
        (Lang::Th, "found") => "เจอ",
        (Lang::En, "not_found") => "NOT FOUND",
        (Lang::Th, "not_found") => "ไม่เจอ",
        (Lang::En, "hidden") => "Hidden in SS mode",
        (Lang::Th, "hidden") => "ซ่อนในโหมด SS",
        (Lang::En, "unmeasured_expected") => "NOT MEASURED (expected here)",
        (Lang::Th, "unmeasured_expected") => "ยังไม่ได้วัด (เป็นเรื่องปกติของเครื่องนี้)",
        (Lang::En, "unmeasured_unexpected") => "NOT MEASURED (not expected)",
        (Lang::Th, "unmeasured_unexpected") => "ยังไม่ได้วัด (ไม่ได้คาดไว้)",
        // The rule's own description, beside every state: it says what the check means and what it
        // does not prove, which is the sentence that stops a single row being read as a verdict.
        (Lang::En, "description") => "About this check",
        (Lang::Th, "description") => "เกี่ยวกับการตรวจนี้",
        // NIST SP 800-86 section 3.4's alternative explanations, beside a `found` row only.
        (Lang::En, "falsepositives") => "Ordinary things that also produce this",
        (Lang::Th, "falsepositives") => "เรื่องปกติที่ทำให้เกิดผลแบบนี้ได้เหมือนกัน",
        (Lang::En, "scope_not_admin") => {
            "Scope: {n} check(s) could not be answered because this scan does not have administrator \
             rights. Running it again as administrator answers them."
        }
        (Lang::Th, "scope_not_admin") => {
            "ขอบเขตการตรวจ: มี {n} รายการที่ตอบไม่ได้เพราะการสแกนครั้งนี้ไม่มีสิทธิ์ผู้ดูแลระบบ \
             เปิดใหม่ด้วยสิทธิ์ผู้ดูแลระบบแล้วจะตอบได้"
        }
        // The same shape as the line above and for the same reason: one fact about how far the scan
        // got, said once, rather than a row per rule it stopped (ADR 0030).
        (Lang::En, "scope_not_attempted") => {
            "Scope: {n} check(s) could not be answered because this program stopped reading before \
             it reached what they ask about. That is this program's limit, not a finding about \
             this PC."
        }
        (Lang::Th, "scope_not_attempted") => {
            "ขอบเขตการตรวจ: มี {n} รายการที่ตอบไม่ได้เพราะโปรแกรมหยุดอ่านก่อนจะถึงส่วนที่รายการนั้นถาม \
             เป็นข้อจำกัดของโปรแกรมนี้เอง ไม่ใช่สิ่งที่ตรวจเจอในเครื่องนี้"
        }
        // The same shape again: one fact about which scan the player chose (ADR 0052).
        (Lang::En, "scope_not_consented") => {
            "Scope: {n} check(s) were not answered because they read only in a full scan, and the \
             standard scan was chosen. A full scan asks before it starts."
        }
        (Lang::Th, "scope_not_consented") => {
            "ขอบเขตการตรวจ: มี {n} รายการที่ไม่ได้ตอบ เพราะอ่านเฉพาะการสแกนแบบ Full และครั้งนี้เลือกการสแกนแบบมาตรฐาน \
             การสแกนแบบ Full จะถามก่อนเริ่มทุกครั้ง"
        }
        // Context for reading every time below it, never a finding: the sentence after the time is
        // what stops "started three days ago" being read as something the player did (ADR 0039).
        (Lang::En, "boot_time") => {
            "Windows start: {at}, {since} before this scan. Not reset by \"Shut down\" with Fast \
             Startup (the Windows default), sleep or hibernation; reset by a restart."
        }
        (Lang::Th, "boot_time") => {
            "Windows เริ่มทำงาน: {at} ({since} ก่อนการสแกนนี้) การกด \"Shut down\" ขณะเปิด Fast Startup \
             (ค่าเริ่มต้นของ Windows) การ sleep และการ hibernate ไม่ทำให้ค่านี้เริ่มใหม่ การ restart ทำให้เริ่มใหม่"
        }
        (Lang::En, "boot_time_unmeasured") => "Windows start: not measured — {reason}",
        (Lang::Th, "boot_time_unmeasured") => "Windows เริ่มทำงาน: ยังไม่ได้วัด — {reason}",
        (Lang::En, "own_traces") => "own traces (excluded)",
        (Lang::Th, "own_traces") => "ร่องรอยของโปรแกรมนี้เอง (แยกออกแล้ว)",
        (Lang::En, "own_traces_note") => {
            "what this program itself left in what was read; not evidence about this PC"
        }
        (Lang::Th, "own_traces_note") => "สิ่งที่โปรแกรมนี้ทิ้งไว้เองในสิ่งที่อ่านมา ไม่ใช่หลักฐานเกี่ยวกับเครื่องนี้",
        (Lang::En, "unmatched") => "unmatched observations",
        (Lang::Th, "unmatched") => "สิ่งที่เห็นแต่ไม่ตรง rule ใดเลย",
        (Lang::En, "unmatched_note") => {
            "what the collectors saw that no rule matched; these are things that were seen, not findings"
        }
        (Lang::Th, "unmatched_note") => {
            "สิ่งที่ collector เห็นแต่ไม่มี rule ไหนตรงเลย เป็นสิ่งที่เห็น ไม่ใช่สิ่งที่ตรวจเจอ"
        }
        (Lang::En, "footer") => "Evidence only. This report cannot prove that a PC is clean.",
        (Lang::Th, "footer") => "เป็นหลักฐานประกอบเท่านั้น รายงานนี้พิสูจน์ไม่ได้ว่าเครื่องสะอาด",
        // Three counts of what this view lists, never one number (ADR 0045).
        (Lang::En, "listed") => {
            "Listed: {found} found · {not_found} not found · {unmeasured} not measured"
        }
        (Lang::Th, "listed") => {
            "รายการที่แสดง: เจอ {found} · ไม่เจอ {not_found} · ยังไม่ได้วัด {unmeasured}"
        }
        (Lang::En, "code") => "Code: {url}",
        (Lang::Th, "code") => "โค้ด: {url}",
        (Lang::En, "code_unknown") => {
            "Code: {url} (the code this build was made from is not known)"
        }
        (Lang::Th, "code_unknown") => "โค้ด: {url} (ไม่รู้ว่า build นี้สร้างจากโค้ดของ commit ไหน)",
        (Lang::En, "elevated_yes") => "administrator",
        (Lang::Th, "elevated_yes") => "สิทธิ์ผู้ดูแลระบบ",
        (Lang::En, "elevated_no") => "standard user",
        (Lang::Th, "elevated_no") => "ผู้ใช้ทั่วไป",
        (_, "elevated_unknown") => "?",
        _ => text_elevate(lang, key),
    }
}

/// The word `render` prints for an evidence state's label, for the terminal view (ADR 0100).
pub(crate) fn state_label(lang: Lang, key: &str) -> &'static str {
    text(lang, key)
}

/// Text for the elevation and consent flow, kept apart from [`text`] so that function stays under
/// clippy's line limit.
fn text_elevate(lang: Lang, key: &str) -> &'static str {
    match (lang, key) {
        (Lang::En, "declined") => "Scan cancelled. Nothing was read.",
        (Lang::Th, "declined") => "ยกเลิกการสแกนแล้ว ไม่ได้อ่านอะไรเลย",
        (Lang::En, "elevate_started") => {
            "Starting again with administrator rights. The new window does the scan."
        }
        (Lang::Th, "elevate_started") => "กำลังเปิดใหม่ด้วยสิทธิ์ผู้ดูแลระบบ หน้าต่างใหม่จะเป็นตัวสแกน",
        (Lang::En, "elevate_declined") => {
            "The administrator prompt was declined. Nothing was scanned."
        }
        (Lang::Th, "elevate_declined") => "ไม่ได้อนุญาตสิทธิ์ผู้ดูแลระบบ ยังไม่ได้สแกนอะไร",
        (Lang::En, "elevate_failed") => "could not start again with administrator rights",
        (Lang::Th, "elevate_failed") => "เปิดใหม่ด้วยสิทธิ์ผู้ดูแลระบบไม่สำเร็จ",
        (Lang::En, "elevate_not_windows") => {
            "Administrator rights are a Windows idea; --elevate does nothing on this system."
        }
        // The elevated copy runs in a console window of its own, which Windows closes the moment
        // the process exits (ADR 0012, amended).
        (Lang::En, "pause_at_exit") => "Press Enter to close this window.",
        (Lang::Th, "pause_at_exit") => "กด Enter เพื่อปิดหน้าต่างนี้",
        (Lang::Th, "elevate_not_windows") => "สิทธิ์ผู้ดูแลระบบเป็นเรื่องของ Windows --elevate ไม่มีผลบนระบบนี้",
        _ => text_timeline(lang, key),
    }
}

/// Text for the timeline section (ADR 0051).
fn text_timeline(lang: Lang, key: &str) -> &'static str {
    match (lang, key) {
        // The same word in both languages, as the Thai text uses it.
        (_, "timeline") => "timeline",
        // What the section never says, said above it (ADR 0051 decision 6).
        (Lang::En, "timeline_note") => {
            "the times this report holds, oldest first. An order of recorded times is not an order of \
             events, and a record that is absent was not necessarily removed. A time a folder listing \
             reports is what the file system says, which the program that wrote the file can set."
        }
        (Lang::Th, "timeline_note") => {
            "เวลาที่รายงานนี้มี เรียงจากเก่าไปใหม่ ลำดับของเวลาที่ถูกบันทึกไม่ใช่ลำดับของเหตุการณ์ \
             และบันทึกที่ไม่มีอยู่ไม่ได้แปลว่าถูกลบ เวลาที่ได้จากการอ่านรายชื่อไฟล์ในโฟลเดอร์เป็นเวลาที่ระบบไฟล์รายงาน \
             ซึ่งโปรแกรมที่เขียนไฟล์ตั้งเองได้"
        }
        (Lang::En, "coverage") => "can show",
        (Lang::Th, "coverage") => "ครอบคลุมช่วง",
        (Lang::En, "coverage_note") => {
            "nothing can be read from a source outside the span it can show"
        }
        (Lang::Th, "coverage_note") => "นอกช่วงที่แหล่งหนึ่งครอบคลุม แหล่งนั้นไม่ได้บอกอะไรเลย",
        (Lang::En, "not_measured") => "not measured",
        (Lang::Th, "not_measured") => "ยังไม่ได้วัด",
        (Lang::En, "scan_time") => "this scan ran",
        (Lang::Th, "scan_time") => "เวลาที่สแกน",
        (Lang::En, "boot_anchor") => "Windows started",
        (Lang::Th, "boot_anchor") => "Windows เริ่มทำงานครั้งล่าสุด",
        (Lang::En, "selectors") => "What the selected times mean",
        (Lang::Th, "selectors") => "ความหมายของเวลาที่ถูกเลือกมาแสดง",
        (Lang::En, "selector_causes") => "Ordinary things behind these times",
        (Lang::Th, "selector_causes") => "เรื่องปกติที่อยู่เบื้องหลังเวลาเหล่านี้",
        // The span a row's count is for, beside the row (ADR 0047, amendment of 2026-09-30).
        (Lang::En, "row_band_found") => {
            "The source held only {from} to {to} when it was read; what is counted here is from that span."
        }
        (Lang::Th, "row_band_found") => "ตอนที่อ่าน แหล่งนี้มีข้อมูลแค่ช่วง {from} ถึง {to} สิ่งที่นับได้ที่นี่มาจากช่วงนี้",
        (Lang::En, "row_band_not_found") => {
            "Nothing within this span: {from} to {to}, what the source held when it was read. Nothing \
             before it was seen."
        }
        (Lang::Th, "row_band_not_found") => {
            "ไม่มีอะไรในช่วงนี้: {from} ถึง {to} ซึ่งเป็นช่วงที่แหล่งนี้มีข้อมูลตอนที่อ่าน ก่อนหน้านั้นมองไม่เห็นเลย"
        }
        (Lang::En, "row_band_none") => {
            "The source held no record when it was read, so there is no span in which anything could \
             be seen."
        }
        (Lang::Th, "row_band_none") => "ตอนที่อ่าน แหล่งนี้ไม่มี record เลย จึงไม่มีช่วงที่จะเห็นอะไรได้",
        _ => "",
    }
}

/// The words about which scan ran and what the player agreed to show (ADR 0052), apart from [`text`]
/// so neither table grows past what one screen can check.
fn scan_text(lang: Lang, key: &str) -> &'static str {
    match (lang, key) {
        (Lang::En, "case_code_needs_ss_json") => {
            "--case-code makes a saved record, which needs --mode ss --json (ADR 0073)."
        }
        (Lang::Th, "case_code_needs_ss_json") => {
            "--case-code ใช้ทำรายงานที่บันทึก ต้องใช้คู่กับ --mode ss --json (ADR 0073)"
        }
        (Lang::En, "case_code_refused") => "This is not a case code",
        (Lang::Th, "case_code_refused") => "นี่ไม่ใช่รหัสคดี",
        (Lang::En, "saved_case_code") => "Case code:",
        (Lang::Th, "saved_case_code") => "รหัสคดี:",
        (Lang::En, "saved_digest") => "Report SHA-256 (note the first 16):",
        (Lang::Th, "saved_digest") => "SHA-256 ของรายงาน (จด 16 ตัวแรก):",
        (Lang::En, "tier_standard") => "standard scan",
        (Lang::Th, "tier_standard") => "สแกนแบบมาตรฐาน",
        (Lang::En, "tier_full") => "full scan",
        (Lang::Th, "tier_full") => "สแกนแบบ Full",
        (Lang::En, "full_declined") => {
            "Standard scan: the sources only a full scan reads are not read."
        }
        (Lang::Th, "full_declined") => "สแกนแบบมาตรฐาน: ไม่อ่านแหล่งข้อมูลที่อ่านเฉพาะการสแกนแบบ Full",
        (Lang::En, "server_identity_question") => {
            "Show the person watching which servers these are (the names of FiveM's server cache \
             folders)? If not, each name is shown as %SERVER_IDENTITY%. [y/N] "
        }
        (Lang::Th, "server_identity_question") => {
            "ให้คนที่ดูอยู่เห็นว่าเป็นเซิร์ฟเวอร์ไหน (ชื่อโฟลเดอร์ cache ของเซิร์ฟเวอร์ใน FiveM) หรือไม่ \
             ถ้าไม่ ชื่อแต่ละชื่อจะแสดงเป็น %SERVER_IDENTITY% [y/N] "
        }
        (Lang::En, "account_identifier_question") => {
            "Show the person watching the account identifiers this scan read? If not, each is shown \
             as %ACCOUNT_IDENTIFIER%. [y/N] "
        }
        (Lang::Th, "account_identifier_question") => {
            "ให้คนที่ดูอยู่เห็นตัวระบุบัญชีที่การสแกนนี้อ่านมาหรือไม่ ถ้าไม่ แต่ละค่าจะแสดงเป็น \
             %ACCOUNT_IDENTIFIER% [y/N] "
        }
        (Lang::En, "download_host_question") => {
            "Show the person watching the name of each website a PowerShell command, or a recorded \
             program's file, was downloaded from? Only the name is read, never the rest of the address \
             or the command. If not, each name is shown as %DOWNLOAD_HOST%. [y/N] "
        }
        (Lang::Th, "download_host_question") => {
            "ให้คนที่ดูอยู่เห็นชื่อเว็บไซต์ที่คำสั่ง PowerShell หรือไฟล์ของโปรแกรมที่ถูกบันทึกไว้ ดาวน์โหลดมาหรือไม่ \
             อ่านเฉพาะชื่อ ไม่อ่านส่วนอื่นของที่อยู่หรือตัวคำสั่ง \
             ถ้าไม่ แต่ละชื่อจะแสดงเป็น %DOWNLOAD_HOST% [y/N] "
        }
        _ => "",
    }
}

/// The one line a non-expert reads beside an unmeasured result.
///
/// Two rules, both borrowed and both about not letting a state read as an accusation (ADR 0030):
/// name the thing that was not seen and never the person, and say it about the record or about this
/// program rather than about the machine's owner. The same sixteen strings are in
/// `apps/desktop/src/locales/<lang>/report.json` under `reason.*`; the CLI does not load those files,
/// so the two are kept in step by `every_reason_has_a_word_in_both_languages` here and by
/// `check-locales` there.
pub(crate) fn reason(lang: Lang, reason: UnmeasuredReason) -> &'static str {
    match (lang, reason) {
        (Lang::En, UnmeasuredReason::NotWindows) => "not running on Windows",
        (Lang::Th, UnmeasuredReason::NotWindows) => "ไม่ได้รันบน Windows",
        (Lang::En, UnmeasuredReason::NotOnThisOs) => {
            "this version of Windows does not keep this record"
        }
        (Lang::Th, UnmeasuredReason::NotOnThisOs) => "Windows รุ่นนี้ไม่ได้เก็บข้อมูลส่วนนี้",
        (Lang::En, UnmeasuredReason::NotAdmin) => {
            "Windows would not show this without administrator rights"
        }
        (Lang::Th, UnmeasuredReason::NotAdmin) => "ต้องมีสิทธิ์ผู้ดูแลระบบ Windows จึงจะให้อ่าน",
        (Lang::En, UnmeasuredReason::NotAttempted) => {
            "this was not read — the scan did not open it"
        }
        (Lang::Th, UnmeasuredReason::NotAttempted) => "ไม่ได้อ่านส่วนนี้ เพราะการสแกนหยุดก่อนจะถึง",
        (Lang::En, UnmeasuredReason::AccessDenied) => "Windows refused to open this",
        (Lang::Th, UnmeasuredReason::AccessDenied) => "Windows ไม่อนุญาตให้เปิดอ่าน",
        (Lang::En, UnmeasuredReason::ServiceDisabled) => {
            "the Windows service that writes this record is switched off"
        }
        (Lang::Th, UnmeasuredReason::ServiceDisabled) => "บริการของ Windows ที่เขียนข้อมูลนี้ถูกปิดอยู่",
        (Lang::En, UnmeasuredReason::ServiceNotRunning) => {
            "the Windows service that answers this is not running; it may still be starting, so scanning again later may read it"
        }
        (Lang::Th, UnmeasuredReason::ServiceNotRunning) => {
            "บริการของ Windows ที่ตอบเรื่องนี้ไม่ได้ทำงานอยู่ อาจกำลังเริ่มทำงาน การสแกนอีกครั้งภายหลังอาจอ่านได้"
        }
        (Lang::En, UnmeasuredReason::TooRecent) => {
            "this log was written moments before the scan and may not yet hold what Windows recorded; scanning again in a few minutes may read it"
        }
        (Lang::Th, UnmeasuredReason::TooRecent) => {
            "log นี้เพิ่งถูกเขียนก่อนการสแกนไม่นาน อาจยังไม่มีสิ่งที่ Windows บันทึกไว้ การสแกนอีกครั้งในอีกไม่กี่นาทีอาจอ่านได้"
        }
        (Lang::En, UnmeasuredReason::SourceAbsent) => "this PC has no such record to read",
        (Lang::Th, UnmeasuredReason::SourceAbsent) => "เครื่องนี้ไม่มีข้อมูลส่วนนี้ให้อ่าน",
        (Lang::En, UnmeasuredReason::SourceEmpty) => {
            "the place this is kept is there and holds nothing"
        }
        (Lang::Th, UnmeasuredReason::SourceEmpty) => "มีที่เก็บข้อมูลอยู่ แต่ว่างเปล่า",
        (Lang::En, UnmeasuredReason::Partial) => "part of this was read and part of it was not",
        (Lang::Th, UnmeasuredReason::Partial) => "อ่านได้บางส่วน ไม่ครบ",
        (Lang::En, UnmeasuredReason::BudgetSpent) => {
            "this program stopped reading before it finished"
        }
        (Lang::Th, UnmeasuredReason::BudgetSpent) => "โปรแกรมนี้หยุดอ่านก่อนจะครบ",
        (Lang::En, UnmeasuredReason::ReadFailed) => "this could not be read",
        (Lang::Th, UnmeasuredReason::ReadFailed) => "อ่านข้อมูลนี้ไม่ได้",
        (Lang::En, UnmeasuredReason::CollectorUnavailable) => "this build does not read that",
        (Lang::Th, UnmeasuredReason::CollectorUnavailable) => "build นี้ยังไม่ได้อ่านส่วนนี้",
        (Lang::En, UnmeasuredReason::NotConsented) => {
            "only a full scan reads this, and this was the standard scan"
        }
        (Lang::Th, UnmeasuredReason::NotConsented) => {
            "ส่วนนี้อ่านเฉพาะการสแกนแบบ Full และครั้งนี้เป็นการสแกนแบบมาตรฐาน"
        }
        // One drive's journal is read, by design, so nothing failed (ADR 0047, amendment of 2026-09-30).
        (Lang::En, UnmeasuredReason::OtherVolume) => {
            "this is on another drive, and this program reads only the system drive's change journal"
        }
        (Lang::Th, UnmeasuredReason::OtherVolume) => {
            "ส่วนนี้อยู่บนไดรฟ์อื่น และโปรแกรมนี้อ่าน change journal ของไดรฟ์ระบบเท่านั้น"
        }
    }
}

/// SS-mode consent question.
///
/// It names every kind of thing the scan reads, in the words `PRIVACY.md` uses. Until 0.2.0 the scan
/// read machine settings and nothing else, and the question said so; the collectors that followed
/// widened the scan and left the question describing the old one, which is consent to a different
/// check. `consent_names_every_kind_of_source` keeps the list from going stale quietly again.
pub fn consent(lang: Lang) -> String {
    match lang {
        Lang::En => "SS mode — screenshare check\n\
            This program will read, on this PC:\n\
            \x20 - security settings such as Secure Boot (as Windows and as the firmware report it), memory integrity, and the PowerShell logging policies of this PC and of the Windows account running the scan, whether the speculative-execution mitigations, SEHOP and the kernel object-namespace protection are switched off, and whether the firmware describes an IOMMU\n\
            \x20 - the programs running now and when each started, and the files in FiveM's plugin folders for GTA V Legacy and Enhanced and FiveM.exe itself, with their signatures (Authenticode)\n\
            \x20 - for FiveM's log, crash and cache folders for GTA V Legacy and Enhanced: how many files and subfolders each holds, their total size and the earliest and latest file times, and for each Enhanced server cache folder when it was created and last changed and how many entries it holds, and for Legacy's resource cache, its index folder's own times, how many files it holds and the latest of their times, never a file or folder name; these times can match two reports of this PC\n\
            \x20 - what Windows recorded about programs that ran (Prefetch, BAM, Program Compatibility Assistant), and whether Prefetch is switched on, and for a running program or one of these records whose file is below FiveM's program folder, which edition's it was (Legacy or Enhanced), never the path\n\
            \x20 - the programs this account opened through Windows' shell (UserAssist), and when it last opened each; whether the account that ran the scan is the one signed in at the keyboard\n\
            \x20 - how many events of each kind the Windows event logs hold, not what the events say, except BootType and the fields in the item below, and which file and size Windows sets for each log\n\
            \x20 - from four kinds of event in the System, Code Integrity and Security logs: when a service or driver was installed, when the clock was changed, from what time to what time, with Windows' reason number and whether a Windows program made the change, and, for a service's file and each file Code Integrity refused, a fingerprint of its path that matches only the same path — never a path or a name\n\
            \x20 - whether a Prefetch or event log file is marked read-only\n\
            \x20 - how many records the change journal of the Windows drive holds and when the oldest and newest were written, and for the Prefetch, event log and Program Compatibility Assistant folders, FiveM's plugin folders and the folder PowerShell keeps its command history in, how many records name each folder and how many of those created, deleted, renamed or changed a file, never a file name\n\
            \x20 - the drivers registered with Windows: each driver service's name and start setting, where its file is, and that file's SHA-256\n\
            \x20 - the antivirus products Windows Security Center lists: each product's name, the state it reports (on, off, snoozed or expired), and, when its path is a file on a local drive, where that file is and its SHA-256 and signature (Authenticode)\n\
            \x20 - the PCI devices Windows remembers, present or not: the maker, device and subsystem numbers and the class Windows records, class numbers from the bus, link speed and width, and the number of child devices, the driver bound to each, its problem code, and when Windows set it up, last saw it at a start of Windows and recorded it removed, never a serial number, and no child id; these times can match two reports of this PC\n\
            \x20 - the PCI positions Windows started at each start its PCI log still holds, and when a device at a position was stopped or removed: these are numbers and times, with no device name or id, and two reports from one PC can be matched through these positions\n\
            \x20 - the mice, keyboards and other input devices (HID) Windows remembers, present or not: the maker and model numbers and the driver, and when Windows set each up, last saw it at a start of Windows and recorded it removed, never a serial number or a name\n\
            \x20 - how Windows started each time its System log remembers: one number per start that says whether it followed a full shutdown or a Fast Startup one, and bug check 0xE6 with its code, first parameter and time, no dump path\n\
            \x20 - what Windows starts by itself: each program service's name and start setting, each Run and RunOnce value's name, and each scheduled task's name, whether it is on and what starts it, with the file each one starts — where it is, its SHA-256 and signature (Authenticode); never the arguments a program is given\n\
            \x20 - Microsoft Defender's exclusions: each folder, program and file type Defender is told not to scan, and how many network addresses it is told to skip, never the addresses\n\
            \x20 - the settings that decide where network traffic goes, never a record of where it went: the lines of the hosts file that give a name under cfx.re, fivem.net or rockstargames.com an address, with that address (other lines are only counted), whether a proxy is on and whether a proxy server or a setup script is set, never their addresses, and the Windows Firewall rules for programs in FiveM's folders, with how many rules there are\n\
            \x20 - what Windows says this installation is — the edition, the build, the registered organisation and the manufacturer, model and support link Settings shows, never the registered owner's name — and how each of the services Windows ships with (Defender, Windows Update, Error Reporting, Event Log, SysMain, Diagnostic Policy, Search, telemetry) is set to start, or that its key is not there\n\
            \x20 - whether six named places are on this PC: five that the Atlas and ReviOS Windows modifications install, and the folder Windows keeps Defender's engine in — whether each is there and nothing about what is inside it\n\
            \x20 - when parts of this PC were set up, as dates and never times: when this Windows installation was installed or last feature-upgraded, the earliest installation date Windows Setup kept and how many it kept, when the Windows drive's change journal, its root folder and its $Recycle.Bin were created, and when FiveM's program folders were created; these dates can match two reports of this PC\n\
            \x20 - when Windows last started, which is shown to staff as one time at the top of the report\n\
            It shows what matches a rule, and a timeline of: the times Windows recorded (Prefetch, BAM, Program Compatibility Assistant) for programs named FiveM.exe, GTA5.exe, GTA5_Enhanced.exe, PlayGTAV.exe or FiveM_b<number>_GTAProcess.exe, a name that does not show which program it was; the times of FiveM's log, crash and cache folders above; the oldest and newest record of each event log; the first and last time the Code Integrity log recorded Windows refusing to load a file and Microsoft Defender's log recorded a detection, never which file or what was detected; the first and last time Windows PowerShell's log recorded a script block PowerShell itself flagged as suspicious, never what the script said; and the oldest and newest change the journal holds for each folder above. It also shows how far back each of these records reaches — for each event log, Prefetch, BAM, Program Compatibility Assistant, the change journal and FiveM's folders, how many entries it holds and the oldest time still there, never a name — beside the dates above, and, when Prefetch or BAM reaches back further than FiveM's folders were last written and holds none of the names above, one statement that puts the two side by side with the ordinary reasons for it; and, for each FiveM edition, one statement that puts its last session — when it began and ended, from a FiveM process running now, Prefetch or BAM, never compared with the scan's time — beside how long before or after its start its own folders were written, with the ordinary reasons for that. Staff also see, for the time between the latest game session and the scan, how many devices Windows recorded as removed and how many times Windows started: counts only. Its own code sends nothing anywhere. With --case-code, the output also holds every PCI and input device above (model numbers and times, no names) and the case code. Your user name is hidden in paths. A hosts line's address is shown only as its kind: loopback, unspecified, private or public. The name of a Run value or a scheduled task is not shown. In SS mode, programs recorded near your last game session are named only when a fact about the file holds: it is no longer where it ran from, it has no signature that verifies, its name does not match what it is, it ran from Temp or Downloads, it loaded a program file from outside the usual folders, or the change journal recorded it being deleted or renamed near the session. Other programs are counted, not named. For a program it names, it also shows the file's details: its hash, signature and signer, what kind of file it is, the name in its version information, and its download zone. The website it came from is shown only if you agree to show websites.\n\
            You may refuse.\n\
            Continue? [y/N] "
            .to_owned(),
        Lang::Th => "โหมด SS — ตรวจระหว่างแชร์หน้าจอ\n\
            โปรแกรมจะอ่านข้อมูลเหล่านี้บนเครื่องนี้:\n\
            \x20 - การตั้งค่าความปลอดภัย เช่น Secure Boot (ทั้งตามที่ Windows และเฟิร์มแวร์รายงาน) memory integrity และนโยบายการบันทึกของ PowerShell ทั้งของเครื่องและของบัญชี Windows ที่ใช้รันการสแกน และการป้องกัน speculative execution, SEHOP กับ object namespace ของเคอร์เนล ถูกปิดไว้หรือไม่ และ firmware ประกาศ IOMMU หรือไม่\n\
            \x20 - โปรแกรมที่กำลังรันอยู่และเวลาที่แต่ละตัวเริ่ม ไฟล์ในโฟลเดอร์ plugin ของ FiveM ทั้ง GTA V Legacy และ Enhanced และตัว FiveM.exe พร้อมลายเซ็นของไฟล์ (Authenticode)\n\
            \x20 - โฟลเดอร์ log, crash และ cache ของ FiveM ทั้ง GTA V Legacy และ Enhanced: จำนวนไฟล์และโฟลเดอร์ย่อย ขนาดรวม และเวลาของไฟล์ที่เก่าสุดกับใหม่สุด และสำหรับโฟลเดอร์ cache ของแต่ละเซิร์ฟเวอร์ใน Enhanced เวลาที่สร้างกับเวลาที่แก้ไขล่าสุด และจำนวนรายการข้างใน และสำหรับ resource cache ของ Legacy เวลาของโฟลเดอร์ดัชนีเอง จำนวนไฟล์ในนั้น และเวลาล่าสุดของไฟล์เหล่านั้น โดยไม่เก็บชื่อไฟล์หรือชื่อโฟลเดอร์ เวลาเหล่านี้ทำให้จับคู่รายงานสองฉบับจากเครื่องเดียวกันได้\n\
            \x20 - สิ่งที่ Windows บันทึกไว้เกี่ยวกับโปรแกรมที่เคยรัน (Prefetch, BAM, Program Compatibility Assistant) และ Prefetch เปิดอยู่หรือไม่ และสำหรับโปรแกรมที่กำลังรันหรือบันทึกเหล่านี้ที่ไฟล์อยู่ใต้โฟลเดอร์โปรแกรมของ FiveM ว่าเป็นของ edition ไหน (Legacy หรือ Enhanced) โดยไม่แสดง path\n\
            \x20 - โปรแกรมที่บัญชีนี้เปิดผ่าน shell ของ Windows (UserAssist) และเวลาที่เปิดครั้งล่าสุดของแต่ละโปรแกรม รวมถึงว่าบัญชีที่รันการสแกนเป็นบัญชีเดียวกับที่ลงชื่อเข้าใช้ที่หน้าเครื่องหรือไม่\n\
            \x20 - จำนวน event แต่ละแบบใน event log ของ Windows โดยไม่อ่านว่า event นั้นเขียนว่าอะไร ยกเว้น BootType และ field ในข้อถัดไป และไฟล์กับขนาดที่ Windows ตั้งไว้ให้ log แต่ละตัว\n\
            \x20 - จาก event 4 ชนิดใน log ของ System, Code Integrity และ Security: เวลาที่มีการติดตั้ง service หรือ driver เวลาที่นาฬิกาถูกเปลี่ยน จากเวลาไหนเป็นเวลาไหน พร้อมหมายเลขเหตุผลของ Windows และว่าโปรแกรมของ Windows เป็นผู้เปลี่ยนหรือไม่ และสำหรับไฟล์ของ service และไฟล์ที่ Code Integrity ปฏิเสธ จะเก็บลายนิ้วมือ (fingerprint) ของ path ที่ตรงกับ path เดียวกันเท่านั้น — ไม่เก็บ path หรือชื่อ\n\
            \x20 - ไฟล์ Prefetch หรือไฟล์ event log ถูกตั้งเป็นอ่านอย่างเดียวหรือไม่\n\
            \x20 - จำนวน record ใน change journal ของไดรฟ์ Windows และเวลาของ record เก่าสุดกับใหม่สุด และสำหรับโฟลเดอร์ Prefetch, event log, Program Compatibility Assistant โฟลเดอร์ plugin ของ FiveM และโฟลเดอร์ที่ PowerShell เก็บประวัติคำสั่ง ว่ามี record ที่อ้างถึงแต่ละโฟลเดอร์กี่รายการ และในนั้นเป็นการสร้าง ลบ เปลี่ยนชื่อ หรือแก้ไขไฟล์กี่รายการ โดยไม่เก็บชื่อไฟล์\n\
            \x20 - ไดรเวอร์ที่ลงทะเบียนไว้กับ Windows: ชื่อและการตั้งค่าการเริ่มทำงานของ driver service แต่ละตัว ตำแหน่งไฟล์ และ SHA-256 ของไฟล์นั้น\n\
            \x20 - โปรแกรมแอนตี้ไวรัสที่ Windows Security Center ระบุ: ชื่อของแต่ละโปรแกรม สถานะที่มันรายงาน (ทำงานอยู่ ปิดอยู่ พักชั่วคราว หรือหมดอายุ) และเมื่อ path ที่มันให้มาเป็นไฟล์บนไดรฟ์ภายในเครื่อง จะอ่านว่าไฟล์นั้นอยู่ที่ไหน พร้อม SHA-256 และลายเซ็น (Authenticode) ของไฟล์นั้น\n\
            \x20 - อุปกรณ์ PCI ที่ Windows จำไว้ ทั้งที่ต่ออยู่และไม่อยู่แล้ว: หมายเลขผู้ผลิต อุปกรณ์ และ subsystem กับ class ที่ Windows บันทึก หมายเลข class จาก bus ความเร็วและความกว้างของ link และจำนวนอุปกรณ์ลูก ไดรเวอร์ที่ผูกกับแต่ละตัว problem code และเวลาที่ Windows ตั้งค่ามัน เห็นมันล่าสุดตอน Windows เริ่มทำงาน และบันทึกการถอด ไม่มีหมายเลขซีเรียล และไม่มี child id เวลาเหล่านี้ใช้จับคู่รายงานสองฉบับของเครื่องนี้ได้\n\
            \x20 - ตำแหน่ง (position) PCI ที่ Windows เริ่มใช้งานในแต่ละครั้งที่เปิดเครื่องตามที่ log PCI ยังเก็บไว้ และเวลาที่อุปกรณ์ตำแหน่งนั้นถูกหยุดหรือถอด เป็นตัวเลขและเวลา ไม่มีชื่อหรือรหัสอุปกรณ์ รายงานสองฉบับจาก PC เครื่องเดียวกันจับคู่กันได้จากตำแหน่งเหล่านี้\n\
            \x20 - เมาส์ คีย์บอร์ด และอุปกรณ์อินพุตอื่น (HID) ที่ Windows จำไว้ ทั้งที่ต่ออยู่และไม่อยู่แล้ว: หมายเลขผู้ผลิตและรุ่น ไดรเวอร์ และเวลาที่ Windows ตั้งค่ามัน เห็นมันล่าสุดตอน Windows เริ่มทำงาน และบันทึกการถอด ไม่มีหมายเลขซีเรียลหรือชื่อ\n\
            \x20 - Windows เริ่มทำงานแบบไหนในแต่ละครั้งที่ log System ยังจำไว้: ตัวเลขหนึ่งตัวต่อการเริ่มทำงาน ที่บอกว่าต่อจากการปิดเครื่องแบบเต็มหรือแบบ Fast Startup และ bug check 0xE6 พร้อม code, parameter แรก และเวลา ไม่มี dump path\n\
            \x20 - สิ่งที่ Windows เริ่มเอง: ชื่อและการตั้งค่าการเริ่มทำงานของ service แต่ละตัว ชื่อค่าใน Run และ RunOnce แต่ละค่า และชื่อ scheduled task แต่ละตัว ว่าเปิดอยู่หรือไม่และอะไรทำให้มันเริ่ม พร้อมไฟล์ที่แต่ละรายการเริ่ม — ตำแหน่ง SHA-256 และลายเซ็น (Authenticode) โดยไม่อ่าน argument ที่โปรแกรมได้รับเลย\n\
            \x20 - exclusion ของ Microsoft Defender: โฟลเดอร์ โปรแกรม และชนิดไฟล์แต่ละรายการที่ Defender ถูกสั่งไม่ให้สแกน และจำนวน address ของเครือข่ายที่ถูกยกเว้น โดยไม่อ่านตัว address\n\
            \x20 - การตั้งค่าที่กำหนดว่า traffic ของเครือข่ายไปที่ไหน โดยไม่อ่านบันทึกว่าเคยไปที่ไหน: บรรทัดในไฟล์ hosts ที่กำหนด address ให้ชื่อใต้ cfx.re, fivem.net หรือ rockstargames.com พร้อม address นั้น (บรรทัดอื่นแค่นับจำนวน) proxy เปิดอยู่หรือไม่ และตั้ง proxy server หรือสคริปต์ตั้งค่า proxy ไว้หรือไม่ โดยไม่อ่าน address ของมัน และ rule ของ Windows Firewall สำหรับโปรแกรมในโฟลเดอร์ของ FiveM พร้อมจำนวน rule ทั้งหมด\n\
            \x20 - สิ่งที่ Windows บอกว่าตัวเองเป็นอะไร — edition, build, ชื่อองค์กรที่จดทะเบียนไว้ และชื่อผู้ผลิต รุ่นเครื่อง กับลิงก์ฝ่ายสนับสนุนที่ Settings แสดง โดยไม่อ่านชื่อเจ้าของที่จดทะเบียนไว้ — และเซอร์วิสที่ Windows มีมาให้แต่ละตัว (Defender, Windows Update, Error Reporting, Event Log, SysMain, Diagnostic Policy, Search, telemetry) ถูกตั้งให้เริ่มทำงานแบบไหน หรือไม่มีคีย์ของมันอยู่\n\
            \x20 - มีที่ที่ระบุชื่อไว้ 6 แห่งอยู่บนเครื่องนี้หรือไม่: ห้าแห่งที่โปรแกรมดัดแปลง Windows อย่าง Atlas และ ReviOS ติดตั้ง กับโฟลเดอร์ที่ Windows เก็บเอนจิ้นของ Defender ไว้ — อ่านแค่ว่ามีอยู่หรือไม่ ไม่อ่านว่าข้างในมีอะไร\n\
            \x20 - ส่วนต่าง ๆ ของเครื่องนี้ถูกติดตั้งเมื่อไร เป็นวันที่ ไม่ใช่เวลา: Windows ชุดนี้ติดตั้งหรืออัปเกรด feature ครั้งล่าสุดเมื่อไร วันติดตั้งเก่าสุดที่ Windows Setup เก็บไว้และเก็บไว้กี่รายการ change journal ของไดรฟ์ Windows, root ของไดรฟ์ และ $Recycle.Bin ถูกสร้างเมื่อไร และโฟลเดอร์โปรแกรมของ FiveM ถูกสร้างเมื่อไร วันที่เหล่านี้ทำให้จับคู่รายงานสองฉบับจากเครื่องเดียวกันได้\n\
            \x20 - เวลาที่ Windows เริ่มทำงานครั้งล่าสุด ซึ่งแอดมินจะเห็นเป็นเวลาเดียวที่ด้านบนของรายงาน\n\
            แสดงสิ่งที่ตรง rule และ timeline ของ: เวลาที่ Windows บันทึกไว้ (Prefetch, BAM, Program Compatibility Assistant) สำหรับโปรแกรมที่ชื่อ FiveM.exe, GTA5.exe, GTA5_Enhanced.exe, PlayGTAV.exe หรือ FiveM_b<ตัวเลข>_GTAProcess.exe ซึ่งชื่อไม่ได้บอกว่าเป็นโปรแกรมไหน เวลาของโฟลเดอร์ log, crash และ cache ของ FiveM ข้างต้น เวลาของ record เก่าสุดกับใหม่สุดของ event log แต่ละตัว เวลาครั้งแรกและครั้งล่าสุดที่ log ของ Code Integrity บันทึกว่า Windows ปฏิเสธไม่โหลดไฟล์ และที่ log ของ Microsoft Defender บันทึกว่าตรวจพบบางอย่าง โดยไม่บอกว่าเป็นไฟล์ไหนหรือตรวจพบอะไร เวลาครั้งแรกและครั้งล่าสุดที่ log ของ Windows PowerShell บันทึก script block ที่ PowerShell เองตั้งธงว่าน่าสงสัย โดยไม่บอกว่า script เขียนว่าอะไร และเวลาของการเปลี่ยนแปลงเก่าสุดกับใหม่สุดที่ journal เก็บไว้ของแต่ละโฟลเดอร์ข้างต้น และยังแสดงว่าบันทึกเหล่านี้แต่ละแหล่งย้อนกลับไปได้ไกลแค่ไหน — สำหรับ event log แต่ละตัว, Prefetch, BAM, Program Compatibility Assistant, change journal และโฟลเดอร์ของ FiveM ว่ามีกี่รายการและเวลาเก่าสุดที่ยังอยู่ โดยไม่แสดงชื่อ — เทียบกับวันที่ข้างต้น และเมื่อ Prefetch หรือ BAM ย้อนกลับไปได้ไกลกว่าครั้งล่าสุดที่โฟลเดอร์ของ FiveM ถูกเขียนแต่ไม่มีชื่อข้างต้นเลย จะมีข้อความหนึ่งข้อที่วางสองอย่างนี้ไว้ข้างกันพร้อมเหตุผลปกติที่ทำให้เกิดผลแบบนั้น และสำหรับ FiveM แต่ละ edition จะมีข้อความหนึ่งข้อที่วางเซสชันล่าสุด — เริ่มและจบเมื่อไร จาก process ของ FiveM ที่กำลังรัน, Prefetch หรือ BAM โดยไม่เทียบกับเวลาที่สแกน — ไว้ข้างว่าโฟลเดอร์ของ FiveM เองถูกเขียนก่อนหรือหลังเซสชันเริ่มนานเท่าไร พร้อมเหตุผลปกติที่ทำให้เกิดผลแบบนั้น แอดมินยังเห็นด้วยว่า สำหรับช่วงเวลาระหว่างเซสชันเกมล่าสุดกับการสแกนนี้ Windows บันทึกการถอดอุปกรณ์ไว้กี่ตัว และ Windows เริ่มทำงานกี่ครั้ง: เป็นจำนวนเท่านั้น โค้ดของโปรแกรมไม่ส่งอะไรออกไปไหน ถ้าใช้ --case-code ผลที่ออกมาจะมีอุปกรณ์ PCI และอุปกรณ์อินพุตทุกตัวข้างต้น (หมายเลขรุ่นและเวลา ไม่มีชื่อ) และรหัสคดีด้วย ชื่อผู้ใช้ใน path จะถูกซ่อน address ในบรรทัดของไฟล์ hosts จะแสดงแค่ชนิด: loopback, unspecified, private หรือ public ชื่อค่าใน Run และชื่อ scheduled task จะไม่แสดง ในโหมด SS โปรแกรมที่ถูกบันทึกใกล้ช่วงที่คุณเล่นเกมครั้งล่าสุดจะแสดงชื่อเฉพาะเมื่อมีข้อเท็จจริงด้านตัวไฟล์เป็นจริง ได้แก่ ไฟล์ไม่อยู่ที่เดิมแล้ว ไม่มีลายเซ็นที่ตรวจผ่าน ชื่อไม่ตรงกับสิ่งที่ไฟล์เป็น รันจาก Temp หรือ Downloads หรือโหลดไฟล์โปรแกรมจากนอกโฟลเดอร์ปกติ หรือ change journal บันทึกว่าถูกลบหรือเปลี่ยนชื่อใกล้ช่วงเล่น โปรแกรมอื่นแสดงเป็นจำนวนเท่านั้น สำหรับโปรแกรมที่แสดงชื่อ จะแสดงรายละเอียดของไฟล์ด้วย ได้แก่ hash ลายเซ็นและผู้เซ็น ชนิดของไฟล์ ชื่อในข้อมูลเวอร์ชัน และโซนดาวน์โหลด ส่วนชื่อเว็บที่ดาวน์โหลดแสดงเฉพาะเมื่อคุณยินยอมให้แสดงชื่อเว็บ\n\
            คุณปฏิเสธได้\n\
            ดำเนินการต่อ? [y/N] "
            .to_owned(),
    }
}

/// What a full scan reads beyond the standard one, in the words `PRIVACY.md` uses (ADR 0052, ADR 0055,
/// ADR 0079).
fn full_reads(lang: Lang) -> [&'static str; 4] {
    match lang {
        Lang::En => [
            "the name of each server cache folder FiveM for GTA V Enhanced keeps — one per server \
             this PC joined — with when it was created and last changed. What the name is made from is \
             not known; it stays the same for that server on this PC, so it can match two reports of \
             this PC",
            "the words in PowerShell's commands, kept only as kinds — whether a command downloaded \
             something and ran it, told Microsoft Defender to look away, cleared a log or history, or \
             named FiveM — from the history of commands typed into a PowerShell window, the scripts \
             Windows PowerShell flagged as suspicious, and the command lines it was started with, with \
             how many and when. No command is kept or shown; the one thing kept is the name of a website \
             a command downloaded from, which SS mode shows only if you agree to that separately",
            "the files of programs Windows recorded running (BAM, Program Compatibility \
             Assistant, the programs running now): what kind of content each holds, its hash, \
             digital signature and version name, the download zone Windows wrote on it, and the \
             name of the website it came from — never the rest of the address — starting nearest \
             your last FiveM or GTA V session, for up to 90 seconds. It also reads the Windows drive's \
             change journal, to find when any of those files was deleted or renamed. File names in the \
             journal are compared on this PC and never kept. Reading a file can update its \
             last-access time",
            "the USB devices, displays and Bluetooth devices Windows remembers, present or not: \
             model numbers, type, driver and when Windows set each up, last saw it at a start of \
             Windows and recorded it removed, never a serial number, name, address or EDID. The type \
             shows which kinds of device were plugged in, such as a drive or a phone. These \
             first-set-up times can match two reports of this PC",
        ],
        Lang::Th => [
            "ชื่อโฟลเดอร์ cache ของแต่ละเซิร์ฟเวอร์ที่ FiveM for GTA V Enhanced เก็บไว้ \
             หนึ่งโฟลเดอร์ต่อหนึ่งเซิร์ฟเวอร์ที่เครื่องนี้เคยเข้า พร้อมเวลาที่สร้างกับเวลาที่แก้ไขล่าสุด \
             ยังไม่รู้ว่าชื่อนี้คำนวณมาจากอะไร แต่ชื่อของเซิร์ฟเวอร์เดิมบนเครื่องนี้จะเหมือนเดิม \
             จึงจับคู่รายงานสองฉบับจากเครื่องนี้ได้",
            "คำในคำสั่ง PowerShell โดยเก็บไว้แค่เป็นชนิด — คำสั่งนั้นดาวน์โหลดแล้วรันอะไรหรือไม่ สั่งให้ Microsoft Defender \
             มองข้ามบางอย่างหรือไม่ ล้าง log หรือประวัติหรือไม่ หรือพูดถึง FiveM หรือไม่ — จากประวัติคำสั่งที่พิมพ์ในหน้าต่าง \
             PowerShell, script ที่ Windows PowerShell ตั้งธงว่าน่าสงสัย และ command line ที่ใช้เปิดมัน พร้อมจำนวนและเวลา \
             ไม่เก็บและไม่แสดงคำสั่งใด ๆ สิ่งเดียวที่เก็บคือชื่อเว็บไซต์ที่คำสั่งดาวน์โหลดมา ซึ่งโหมด SS จะแสดงก็ต่อเมื่อคุณยินยอมแยกอีกข้อหนึ่ง",
            "ไฟล์ของโปรแกรมที่ Windows บันทึกว่าเคยรัน (BAM, Program Compatibility Assistant, \
             โปรแกรมที่กำลังรัน): เนื้อไฟล์เป็นชนิดไหน hash ลายเซ็นดิจิทัล และชื่อในข้อมูลเวอร์ชัน \
             โซนดาวน์โหลดที่ Windows เขียนไว้บนไฟล์ และชื่อเว็บไซต์ที่ไฟล์มาจาก โดยไม่เก็บส่วนอื่นของที่อยู่ \
             เริ่มจากไฟล์ที่ใกล้เซสชัน FiveM หรือ GTA V ล่าสุดก่อน ใช้เวลาไม่เกิน 90 วินาที \
             และอ่าน change journal ของไดรฟ์ Windows เพื่อดูว่าไฟล์เหล่านั้นเคยถูกลบหรือเปลี่ยนชื่อเมื่อไร ชื่อไฟล์ใน journal ถูกเทียบบนเครื่องนี้เท่านั้นและไม่ถูกเก็บไว้ \
             การอ่านไฟล์อาจทำให้เวลาเข้าถึงล่าสุดของไฟล์เปลี่ยน",
            "อุปกรณ์ USB จอแสดงผล และอุปกรณ์ Bluetooth ที่ Windows จำไว้ ทั้งที่ต่ออยู่และไม่อยู่แล้ว: \
             หมายเลขรุ่น ชนิด ไดรเวอร์ และเวลาที่ Windows ตั้งค่าแต่ละตัว เห็นล่าสุดตอน Windows เริ่มทำงาน \
             และบันทึกการถอด ไม่มีหมายเลขซีเรียล ชื่อ ที่อยู่ หรือ EDID ชนิดของอุปกรณ์บอกว่าเคยเสียบอุปกรณ์ประเภทใด \
             เช่น ไดรฟ์หรือโทรศัพท์ เวลาที่ตั้งค่าครั้งแรกเหล่านี้ทำให้จับคู่รายงานสองฉบับจากเครื่องนี้ได้",
        ],
    }
}

/// The question `scan --full` asks before any collector runs (ADR 0052). Only `yes` starts a full scan.
pub fn full_question(lang: Lang) -> String {
    match lang {
        Lang::En => format!(
            "Full scan — this reads more than the standard scan:\n  - {}\nNothing is sent \
             anywhere. In SS mode a server's name and a website's name are each shown only if you \
             agree to that separately.\nType yes for the full scan; anything else starts the \
             standard scan: ",
            full_reads(lang).join("\n  - ")
        ),
        Lang::Th => format!(
            "การสแกนแบบ Full — อ่านมากกว่าการสแกนแบบมาตรฐาน:\n  - {}\nไม่ส่งอะไรออกไปไหน \
             ในโหมด SS ชื่อเซิร์ฟเวอร์และชื่อเว็บไซต์จะแสดงก็ต่อเมื่อคุณยินยอมแยกทีละข้อ\n\
             พิมพ์ yes เพื่อสแกนแบบ Full พิมพ์อย่างอื่นจะเป็นการสแกนแบบมาตรฐาน: ",
            full_reads(lang).join("\n  - ")
        ),
    }
}

/// Printed when the full-scan question was not answered `yes`.
pub fn full_declined(lang: Lang) -> &'static str {
    scan_text(lang, "full_declined")
}

/// Why `--case-code` was refused: it only makes a saved record with `--mode ss --json` (ADR 0073).
pub fn case_code_needs_ss_json(lang: Lang) -> &'static str {
    scan_text(lang, "case_code_needs_ss_json")
}

/// The start of the message for a case code that is not six characters of the alphabet.
pub fn case_code_refused(lang: Lang) -> &'static str {
    scan_text(lang, "case_code_refused")
}

/// The line the person watching notes: the case code and the saved record's SHA-256, the first 16 characters
/// in four groups and then all 64 (ADR 0073 §3).
pub fn saved_digest(lang: Lang, shown_code: &str, digest: &str) -> String {
    let short = digest
        .get(..rongroi_core::view::SHOWN_DIGEST_LEN)
        .unwrap_or(digest)
        .as_bytes()
        .chunks(4)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect::<Vec<_>>()
        .join(" ");
    format!(
        "{} {shown_code}\n{} {short}\n  {digest}",
        scan_text(lang, "saved_case_code"),
        scan_text(lang, "saved_digest")
    )
}

/// The SS-mode question about one kind of sensitive value (ADR 0052). Default no.
pub fn sensitive_question(lang: Lang, kind: SensitiveKind) -> &'static str {
    match kind {
        SensitiveKind::ServerIdentity => scan_text(lang, "server_identity_question"),
        SensitiveKind::AccountIdentifier => scan_text(lang, "account_identifier_question"),
        SensitiveKind::DownloadHost => scan_text(lang, "download_host_question"),
    }
}

/// The SS-mode consent question for a scan at `tier`: the standard one, and for a full scan what
/// the full scan read as well (ADR 0052).
pub fn consent_for(lang: Lang, tier: ScanTier) -> String {
    let question = consent(lang);
    if tier == ScanTier::Standard {
        return question;
    }
    let (marker, label) = match lang {
        Lang::En => ("  - when Windows last started", "(full scan) "),
        Lang::Th => ("  - เวลาที่ Windows เริ่มทำงานครั้งล่าสุด", "(สแกนแบบ Full) "),
    };
    let items = full_reads(lang)
        .iter()
        .fold(String::new(), |mut items, item| {
            items.push_str("  - ");
            items.push_str(label);
            items.push_str(item);
            items.push('\n');
            items
        });
    question.replacen(marker, &format!("{items}{marker}"), 1)
}

/// Line shown before an elevated copy waits for Enter, so its window does not close on the report.
pub fn pause_at_exit(lang: Lang) -> &'static str {
    text(lang, "pause_at_exit")
}

/// Message printed when consent is refused.
pub fn declined(lang: Lang) -> &'static str {
    text(lang, "declined")
}

/// Message printed once the elevated restart has been requested.
#[cfg(windows)]
pub fn elevate_started(lang: Lang) -> &'static str {
    text(lang, "elevate_started")
}

/// Message printed when the Windows consent prompt was dismissed.
#[cfg(windows)]
pub fn elevate_declined(lang: Lang) -> &'static str {
    text(lang, "elevate_declined")
}

/// Context added to the error when Windows refused to start the elevated program.
#[cfg(windows)]
pub fn elevate_failed(lang: Lang) -> &'static str {
    text(lang, "elevate_failed")
}

/// Message printed when `--elevate` is used on something other than Windows.
#[cfg(not(windows))]
pub fn elevate_not_windows(lang: Lang) -> &'static str {
    text(lang, "elevate_not_windows")
}

/// Renders a view as text.
pub fn render(view: &ReportView, bundle: &Bundle, lang: Lang) -> String {
    let mut out = String::new();
    let header = &view.header;
    let provenance = &header.provenance;

    let _ = writeln!(out, "aeterna-rongroi {}", provenance.version);
    if provenance.official {
        let _ = writeln!(out, "{}", text(lang, "official"));
    } else {
        let _ = writeln!(out, "!! {UNOFFICIAL} — {}", text(lang, "unofficial"));
    }
    let elevated = match header.elevated {
        Some(true) => text(lang, "elevated_yes"),
        Some(false) => text(lang, "elevated_no"),
        None => text(lang, "elevated_unknown"),
    };
    let mode = match view.mode {
        Mode::SelfCheck => "self",
        Mode::Ss => "ss",
    };
    let platform = match &header.os_build {
        Some(build) => format!("{} {build}", header.platform),
        None => header.platform.clone(),
    };
    let tier = match header.scan_tier {
        ScanTier::Standard => scan_text(lang, "tier_standard"),
        ScanTier::Full => scan_text(lang, "tier_full"),
    };
    let _ = writeln!(
        out,
        "mode: {mode} · {tier} · {platform} · {elevated} · rules: {} ({})",
        header.rules_bundle.rule_count,
        short(&header.rules_bundle.sha256),
    );
    if let Some(sha) = &provenance.exe_sha256 {
        let _ = writeln!(out, "exe sha256: {sha}");
    }
    let _ = writeln!(out, "{}", boot_time_line(&header.boot_time, lang));
    // Above the evidence, because it is a fact about the scan and not about the machine, and
    // because a reviewer who has made up their mind by the third row never reaches a footer
    // (ADR 0027).
    for (count, key) in [
        (view.scope.not_admin, "scope_not_admin"),
        (view.scope.not_attempted, "scope_not_attempted"),
        (view.scope.not_consented, "scope_not_consented"),
    ] {
        if count > 0 {
            let _ = writeln!(
                out,
                "{}",
                text(lang, key).replace("{n}", &count.to_string())
            );
        }
    }
    let _ = writeln!(
        out,
        "{}",
        text(lang, "listed")
            .replace("{found}", &view.listed.found.to_string())
            .replace("{not_found}", &view.listed.not_found.to_string())
            .replace("{unmeasured}", &view.listed.unmeasured.to_string())
    );
    out.push('\n');

    out.push_str(&evidence_section(view, bundle, lang));

    // Above the timeline, in both modes, only when its conditions hold (ADR 0061 section 3).
    out.push_str(&crate::trace_ages::statement(&view.cross_source, lang));
    // The game-window section follows the statements, in both modes (ADR 0078).
    out.push_str(&crate::game_windows::section(
        view.game_windows.as_ref(),
        view.mode,
        lang,
    ));

    out.push_str(&timeline_section(&view.timeline, bundle, lang));

    // Beside the timeline, in both modes: how far back each source reaches (ADR 0061).
    out.push_str(&crate::trace_ages::section(&view.trace_ages, bundle, lang));

    // Both sections come after the evidence and clearly apart from it, in this order.
    out.push_str(&own_traces_section(view, lang));
    out.push_str(&unmatched_section(view, lang));

    if view.mode == Mode::Ss {
        let _ = writeln!(
            out,
            "\n{}: {} {} · {} {} · {} {} · {} {}",
            text(lang, "hidden"),
            text(lang, "not_found"),
            view.hidden.not_found,
            text(lang, "unmeasured_expected"),
            view.hidden.unmeasured_expected,
            text(lang, "unmeasured_unexpected"),
            view.hidden.unmeasured_unexpected,
            text(lang, "unmatched"),
            view.hidden.unmatched
        );
    }
    let code = if provenance.code_commit().is_some() {
        "code"
    } else {
        "code_unknown"
    };
    let _ = writeln!(
        out,
        "\n{}",
        text(lang, code).replace("{url}", &provenance.code_url())
    );
    let _ = writeln!(out, "{}", text(lang, "footer"));
    out
}

/// The one line of context that says when Windows last started counting (ADR 0039).
fn boot_time_line(boot_time: &BootTime, lang: Lang) -> String {
    match boot_time {
        BootTime::Measured {
            booted_at,
            seconds_since_boot,
        } => text(lang, "boot_time")
            .replace("{at}", booted_at)
            .replace("{since}", &elapsed(*seconds_since_boot, lang)),
        BootTime::Unmeasured { reason: why } => {
            text(lang, "boot_time_unmeasured").replace("{reason}", reason(lang, *why))
        }
    }
}

/// Whole seconds as days, hours and minutes; days only when there is at least one.
fn elapsed(seconds: u64, lang: Lang) -> String {
    let days = seconds / 86_400;
    let hours = seconds % 86_400 / 3_600;
    let minutes = seconds % 3_600 / 60;
    match (lang, days) {
        (Lang::En, 0) => format!("{hours}h {minutes}m"),
        (Lang::En, _) => format!("{days}d {hours}h {minutes}m"),
        (Lang::Th, 0) => format!("{hours} ชม. {minutes} นาที"),
        (Lang::Th, _) => format!("{days} วัน {hours} ชม. {minutes} นาที"),
    }
}

/// The evidence, one entry at a time, each with the rule's own text.
fn evidence_section(view: &ReportView, bundle: &Bundle, lang: Lang) -> String {
    let mut out = String::new();
    // A rule title states what the rule looks for, not what was seen; say so for every state.
    let check = match lang {
        Lang::En => "check",
        Lang::Th => "ตรวจ",
    };
    for evidence in &view.evidence {
        let rule_text = bundle.text(&evidence.rule_id, lang.code());
        let title = rule_text
            .as_ref()
            .map_or_else(|| evidence.rule_id.clone(), |t| t.title.clone());
        let (label, detail) = match &evidence.state {
            EvidenceState::Found { observations } => {
                let fields = observations
                    .iter()
                    .flat_map(|o| o.fields.iter().map(|(k, v)| format!("{k}={}", plain(v))))
                    .collect::<Vec<_>>()
                    .join(", ");
                (text(lang, "found"), fields)
            }
            // The report keeps the English source text; the rule text carries the translation.
            EvidenceState::NotFound { retention } => (
                text(lang, "not_found"),
                rule_text
                    .as_ref()
                    .map_or_else(|| retention.clone(), |t| t.retention.clone()),
            ),
            EvidenceState::Unmeasured {
                reason: why,
                expected,
            } => {
                // A reason the rule itself named is a different statement from one it did not, and
                // a reader cannot tell them apart from the reason alone (ADR 0027).
                let label = if *expected {
                    text(lang, "unmeasured_expected")
                } else {
                    text(lang, "unmeasured_unexpected")
                };
                (label, reason(lang, *why).to_owned())
            }
        };
        let _ = writeln!(
            out,
            "[{label}] {check}: {title}  ({}, {})",
            evidence.strength.as_str(),
            evidence.collector
        );
        if !detail.is_empty() {
            let _ = writeln!(out, "    {detail}");
        }
        if let Some(band) = view.row_bands.get(&evidence.rule_id) {
            let _ = writeln!(out, "    {}", row_band_line(band, &evidence.state, lang));
        }
        // What the rule means and what it does not prove, beside every state; what legitimately
        // produces the same evidence, beside a match only. Both are mandatory in every rule and
        // neither reached a screen before (ADR 0027).
        if let Some(rule_text) = &rule_text {
            if !rule_text.description.is_empty() {
                let _ = writeln!(
                    out,
                    "    {}: {}",
                    text(lang, "description"),
                    rule_text.description
                );
            }
            if matches!(evidence.state, EvidenceState::Found { .. })
                && !rule_text.falsepositives.is_empty()
            {
                let _ = writeln!(out, "    {}:", text(lang, "falsepositives"));
                for cause in &rule_text.falsepositives {
                    let _ = writeln!(out, "      - {cause}");
                }
            }
        }
    }
    out
}

/// The span a row's count is for, in the words its state needs (ADR 0047, amendment of 2026-09-30).
fn row_band_line(band: &RowBand, state: &EvidenceState, lang: Lang) -> String {
    match band {
        RowBand::Span { from, to } => {
            let key = if matches!(state, EvidenceState::NotFound { .. }) {
                "row_band_not_found"
            } else {
                "row_band_found"
            };
            text(lang, key).replace("{from}", from).replace("{to}", to)
        }
        RowBand::NoSpan => text(lang, "row_band_none").to_owned(),
    }
}

/// The timeline: its note, the spans the sources could show, what could not be read, the times, and
/// the text of every timeline selector that put a time there (ADR 0051).
fn timeline_section(timeline: &Timeline, bundle: &Bundle, lang: Lang) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "\n{} — {}",
        text(lang, "timeline"),
        text(lang, "timeline_note")
    );
    if !timeline.bands.is_empty() {
        let _ = writeln!(out, "    {}", text(lang, "coverage_note"));
    }
    for band in &timeline.bands {
        let _ = writeln!(
            out,
            "    [{}{}] {}: {} .. {}",
            band.collector,
            where_(band.place.as_deref(), band.subject.as_deref()),
            text(lang, "coverage"),
            band.from,
            band.to
        );
    }
    for source in &timeline.unmeasured {
        let place = source
            .place
            .as_deref()
            .map(|place| format!(" {place}"))
            .unwrap_or_default();
        let _ = writeln!(
            out,
            "    [{}{place}] {}: {}",
            source.collector,
            text(lang, "not_measured"),
            reason(lang, source.reason)
        );
    }
    let title = |id: &str| {
        bundle
            .text(id, lang.code())
            .map_or_else(|| id.to_owned(), |text| text.title)
    };
    let words = Words::new(lang);
    let mut selectors: Vec<&str> = Vec::new();
    for entry in &timeline.entries {
        let what = match (&entry.source, entry.field.as_str()) {
            (EntrySource::Anchor, "generated_at") => text(lang, "scan_time").to_owned(),
            (EntrySource::Anchor, _) => text(lang, "boot_anchor").to_owned(),
            // Its own label, in the session statement's words: the edition, then BAM's end.
            (EntrySource::SessionEnd { edition }, _) => format!(
                "{} {}: {}",
                words.get("session.session", &[]),
                words.get(&format!("session.edition.{edition}"), &[]),
                words.get("session.end.bam", &[("at", entry.at.as_str())]),
            ),
            (source, field) => {
                let from = match source {
                    EntrySource::Evidence { rule_id } => format!(" ({})", title(rule_id)),
                    EntrySource::Selector { selector_id } => {
                        if !selectors.contains(&selector_id.as_str()) {
                            selectors.push(selector_id);
                        }
                        format!(" ({})", title(selector_id))
                    }
                    // A session end is labelled above, and never reaches this arm.
                    EntrySource::Anchor
                    | EntrySource::SessionEnd { .. }
                    | EntrySource::Observation => String::new(),
                };
                format!(
                    "[{}{}] {field}{from}",
                    entry.collector.as_deref().unwrap_or_default(),
                    where_(entry.place.as_deref(), entry.subject.as_deref()),
                )
            }
        };
        let _ = writeln!(out, "    {}  {what}", entry.at);
    }
    // Each selector's meaning and ordinary causes once, rather than beside each of its times.
    if !selectors.is_empty() {
        let _ = writeln!(out, "    {}:", text(lang, "selectors"));
    }
    for id in selectors {
        let Some(selector) = bundle.text(id, lang.code()) else {
            continue;
        };
        let _ = writeln!(out, "    - {}: {}", selector.title, selector.description);
        let _ = writeln!(out, "      {}:", text(lang, "selector_causes"));
        for cause in &selector.falsepositives {
            let _ = writeln!(out, "        - {cause}");
        }
    }
    out
}

/// ` place subject`, leaving out what is not there.
fn where_(place: Option<&str>, subject: Option<&str>) -> String {
    let mut out = String::new();
    for part in [place, subject].into_iter().flatten() {
        out.push(' ');
        out.push_str(part);
    }
    out
}

/// One observation as `field=value, field=value`, the way both trailing sections list it.
fn fields_of(observation: &Observation) -> String {
    observation
        .fields
        .iter()
        .map(|(k, v)| format!("{k}={}", plain(v)))
        .collect::<Vec<_>>()
        .join(", ")
}

/// What this program itself left in what the collectors saw. Shown in both modes (ADR 0010).
fn own_traces_section(view: &ReportView, lang: Lang) -> String {
    let mut out = String::new();
    if view.own_traces.is_empty() {
        return out;
    }
    let _ = writeln!(
        out,
        "\n{} — {}",
        text(lang, "own_traces"),
        text(lang, "own_traces_note")
    );
    for entry in &view.own_traces {
        let _ = writeln!(
            out,
            "    [{}] {}",
            entry.collector,
            fields_of(&entry.observation)
        );
    }
    out
}

/// What the collectors saw that no rule matched. Self mode lists these; in SS mode the list arrives
/// empty and they appear only as a number in the hidden line (ADR 0014).
fn unmatched_section(view: &ReportView, lang: Lang) -> String {
    let mut out = String::new();
    if view.unmatched.is_empty() {
        return out;
    }
    let _ = writeln!(
        out,
        "\n{} — {}",
        text(lang, "unmatched"),
        text(lang, "unmatched_note")
    );
    for group in &view.unmatched {
        for observation in &group.observations {
            let _ = writeln!(out, "    [{}] {}", group.collector, fields_of(observation));
        }
    }
    out
}

fn plain(value: &serde_json::Value) -> String {
    value
        .as_str()
        .map_or_else(|| value.to_string(), str::to_owned)
}

fn short(sha: &str) -> &str {
    sha.get(..12).unwrap_or(sha)
}

#[cfg(test)]
mod tests {
    use rongroi_core::model::{
        Evidence, EvidenceState, Mode, Observation, OwnTraceEntry, REPORT_SCHEMA_VERSION, Report,
        ReportHeader, Strength, UnmatchedGroup,
    };
    use rongroi_core::provenance::Provenance;
    use rongroi_core::rules::Rule;
    use rongroi_core::view;

    use super::*;

    /// The rule these tests build a report around.
    ///
    /// Looked up by path, not taken as `rules()[0]`: the report below fabricates a
    /// `secure_boot=disabled` observation and asserts this rule's own Thai `retention`, so it is
    /// this rule the tests mean and not whichever one sorts first. Index 0 was that rule until
    /// `rules/evtx/` existed, which is the kind of coupling a new rule is not supposed to break.
    fn subject(bundle: &Bundle) -> &Rule {
        &bundle
            .rules()
            .iter()
            .find(|sourced| sourced.path == "posture/boot/secure-boot-disabled/rule.yaml")
            .expect("the secure-boot rule is in the embedded bundle")
            .rule
    }

    fn report(official: bool) -> (Report, Bundle) {
        let bundle = Bundle::embedded().unwrap();
        let rule = subject(&bundle);
        let header = ReportHeader {
            schema_version: REPORT_SCHEMA_VERSION,
            provenance: Provenance::from_parts(official.then_some("1"), "0.0.0-test", None, None),
            rules_bundle: bundle.info().clone(),
            platform: "windows".to_owned(),
            os_build: Some("26100".to_owned()),
            elevated: Some(false),
            generated_at: "2026-01-01T00:00:00Z".to_owned(),
            boot_time: rongroi_core::model::BootTime::Measured {
                booted_at: "2025-12-28T21:56:56Z".to_owned(),
                seconds_since_boot: 266_584,
            },
            profiles_directory: None,
            scan_tier: rongroi_core::model::ScanTier::Standard,
            anchors: Vec::new(),
        };
        let evidence = Evidence {
            rule_id: rule.id.clone(),
            collector: rule.collector.clone(),
            strength: Strength::Posture,
            state: EvidenceState::Found {
                observations: vec![Observation {
                    collector: "posture".to_owned(),
                    fields: [(
                        "secure_boot".to_owned(),
                        serde_json::Value::from("disabled"),
                    )]
                    .into(),
                }],
            },
        };
        (
            Report {
                header,
                evidence: vec![evidence],
                own_traces: Vec::new(),
                unmatched: Vec::new(),
                timeline_selections: Vec::new(),
                timestamp_fields: std::collections::BTreeMap::new(),
                discriminators: std::collections::BTreeMap::new(),
                coverage_fields: std::collections::BTreeMap::new(),
                unmeasured_sources: Vec::new(),
                sensitive_fields: std::collections::BTreeMap::new(),
                age_fields: std::collections::BTreeMap::new(),
                timeline_selectors: std::collections::BTreeMap::new(),
                defender_rules: Vec::new(),
            },
            bundle,
        )
    }

    /// ADR 0051: the timeline says what it does not show above its times, and names the scan's own.
    #[test]
    fn the_timeline_is_a_section_with_its_note_and_the_scan_time() {
        let (report, bundle) = report(true);
        for (lang, note) in [
            (Lang::En, "not an order of events"),
            (Lang::Th, "ไม่ใช่ลำดับของเหตุการณ์"),
        ] {
            let text = render(&view::for_mode(&report, Mode::Ss), &bundle, lang);
            assert!(text.contains(note), "{text}");
            assert!(
                text.contains(&format!(
                    "    {}  {}",
                    report.header.generated_at,
                    text_timeline(lang, "scan_time")
                )),
                "{text}"
            );
        }
    }

    #[test]
    fn a_timeline_entry_names_its_place_subject_field_and_selector() {
        let (_, bundle) = report(true);
        let selector = bundle
            .rules()
            .iter()
            .find(|sourced| sourced.rule.is_timeline_selector())
            .expect("the bundle ships a timeline selector");
        let timeline = Timeline {
            entries: vec![rongroi_core::view::TimelineEntry {
                at: "2026-09-15T18:02:11Z".to_owned(),
                collector: Some("prefetch".to_owned()),
                field: "last_run".to_owned(),
                place: None,
                source: EntrySource::Selector {
                    selector_id: selector.rule.id.clone(),
                },
                subject: Some("FIVEM.EXE".to_owned()),
            }],
            bands: Vec::new(),
            unmeasured: vec![rongroi_core::model::UnmeasuredSource {
                collector: "usn".to_owned(),
                place: None,
                reason: UnmeasuredReason::NotAdmin,
            }],
        };
        let text = timeline_section(&timeline, &bundle, Lang::En);
        assert!(
            text.contains(&format!(
                "    2026-09-15T18:02:11Z  [prefetch FIVEM.EXE] last_run ({})",
                selector.rule.title
            )),
            "{text}"
        );
        assert!(
            text.contains(
                "[usn] not measured: Windows would not show this without administrator rights"
            ),
            "{text}"
        );
        assert!(
            text.contains("Ordinary things behind these times"),
            "{text}"
        );
        assert!(text.contains(&selector.rule.falsepositives[0]), "{text}");
    }

    /// A session end is a time BAM recorded for an edition: it prints its own label in both languages,
    /// never the label of the scan's boot anchor (ADR 0051, ADR 0062 section 5).
    #[test]
    fn a_session_end_prints_its_own_label_and_not_windows_started() {
        let (_, bundle) = report(true);
        // Read from its serialised form: a test that names the new `EntrySource` variant would not
        // compile on the current code, and this one should fail on what it asserts.
        let timeline: Timeline = serde_json::from_value(serde_json::json!({
            "entries": [{
                "at": "2026-01-10T10:30:00Z",
                "collector": "bam",
                "field": "last_run",
                "place": null,
                "source": { "kind": "session_end", "edition": "legacy" },
                "subject": null
            }],
            "bands": [],
            "unmeasured": []
        }))
        .expect("a session end is a timeline entry");
        for (lang, label) in [(Lang::En, "ended"), (Lang::Th, "จบ")] {
            let text = timeline_section(&timeline, &bundle, lang);
            let line = text
                .lines()
                .find(|line| line.starts_with("    2026-01-10T10:30:00Z  "))
                .unwrap_or_else(|| panic!("{text}"));
            assert!(line.contains(label) && line.contains("(BAM)"), "{line}");
            assert!(!line.contains(text_timeline(lang, "boot_anchor")), "{line}");
            assert!(
                !line.contains("Windows started") && !line.contains("Windows เริ่มทำงานครั้งล่าสุด"),
                "{line}"
            );
        }
        // Two editions' session ends read differently by edition name alone.
        let enhanced: Timeline = serde_json::from_value(serde_json::json!({
            "entries": [{
                "at": "2026-01-10T10:30:00Z",
                "collector": "bam",
                "field": "last_run",
                "place": null,
                "source": { "kind": "session_end", "edition": "enhanced" },
                "subject": null
            }],
            "bands": [],
            "unmeasured": []
        }))
        .expect("a session end is a timeline entry");
        let legacy_line = timeline_section(&timeline, &bundle, Lang::En);
        let enhanced_line = timeline_section(&enhanced, &bundle, Lang::En);
        assert!(legacy_line.contains("Legacy: ended"), "{legacy_line}");
        assert!(enhanced_line.contains("Enhanced: ended"), "{enhanced_line}");
        assert_ne!(legacy_line, enhanced_line);
    }

    #[test]
    fn unofficial_build_is_announced() {
        let (report, bundle) = report(false);
        let text = render(&view::for_mode(&report, Mode::SelfCheck), &bundle, Lang::En);
        assert!(text.contains("UNOFFICIAL BUILD"), "{text}");
        let thai = render(&view::for_mode(&report, Mode::SelfCheck), &bundle, Lang::Th);
        assert!(thai.contains("UNOFFICIAL BUILD"), "{thai}");
    }

    /// One line above the evidence, in both modes and both languages, carrying the caveat that stops
    /// a start days ago being read as something the player did (ADR 0039).
    #[test]
    fn the_boot_time_is_one_line_of_context_above_the_evidence() {
        let (report, bundle) = report(false);
        for mode in [Mode::SelfCheck, Mode::Ss] {
            let text = render(&view::for_mode(&report, mode), &bundle, Lang::En);
            let (above, below) = text
                .split_once("[FOUND]")
                .expect("the evidence is rendered");
            let lines: Vec<&str> = above
                .lines()
                .filter(|line| line.starts_with("Windows start:"))
                .collect();
            assert_eq!(lines.len(), 1, "{text}");
            assert!(
                lines[0].contains("2025-12-28T21:56:56Z, 3d 2h 3m before this scan"),
                "{text}"
            );
            assert!(lines[0].contains("Fast Startup"), "{text}");
            // The line is not repeated. The timeline carries the same time as an anchor, in its own
            // words, among the other times (ADR 0051).
            assert!(!below.contains("Windows start:"), "{text}");
            assert!(
                below.contains("2025-12-28T21:56:56Z  Windows started"),
                "{text}"
            );

            let thai = render(&view::for_mode(&report, mode), &bundle, Lang::Th);
            assert!(
                thai.contains("Windows เริ่มทำงาน: 2025-12-28T21:56:56Z"),
                "{thai}"
            );
            assert!(thai.contains("3 วัน 2 ชม. 3 นาที"), "{thai}");
            assert!(thai.contains("Fast Startup"), "{thai}");
        }
    }

    /// No time is printed where none was measured, and the reason uses the words every other
    /// unmeasured result uses.
    #[test]
    fn an_unmeasured_boot_time_says_why_and_prints_no_time() {
        let (mut report, bundle) = report(false);
        report.header.boot_time = rongroi_core::model::BootTime::Unmeasured {
            reason: UnmeasuredReason::NotWindows,
        };
        let text = render(&view::for_mode(&report, Mode::SelfCheck), &bundle, Lang::En);
        assert!(
            text.contains("Windows start: not measured — not running on Windows"),
            "{text}"
        );
        assert!(!text.contains("before this scan"), "{text}");
    }

    #[test]
    fn elapsed_time_leaves_out_days_when_there_are_none() {
        assert_eq!(elapsed(0, Lang::En), "0h 0m");
        assert_eq!(elapsed(59, Lang::En), "0h 0m");
        assert_eq!(elapsed(32_571, Lang::En), "9h 2m");
        assert_eq!(elapsed(86_400, Lang::En), "1d 0h 0m");
        assert_eq!(elapsed(32_571, Lang::Th), "9 ชม. 2 นาที");
    }

    #[test]
    fn official_build_has_no_banner() {
        let (report, bundle) = report(true);
        let text = render(&view::for_mode(&report, Mode::SelfCheck), &bundle, Lang::En);
        assert!(!text.contains("UNOFFICIAL BUILD"), "{text}");
    }

    #[test]
    fn thai_uses_translated_rule_title_and_ss_shows_hidden_counts() {
        let (report, bundle) = report(false);
        let text = render(&view::for_mode(&report, Mode::Ss), &bundle, Lang::Th);
        assert!(text.contains("Secure Boot ถูกปิดอยู่"), "{text}");
        assert!(text.contains("ซ่อนในโหมด SS"), "{text}");
        assert!(text.contains("พิสูจน์ไม่ได้ว่าเครื่องสะอาด"), "{text}");
    }

    /// What the tool itself left in what the collectors saw is listed apart from the evidence and
    /// said to be excluded, so that a reader cannot mistake it for something found on the PC.
    /// Every collector in this build is named in the consent question, in both languages. The
    /// words are keyed by collector id and the ids are compared with `rongroi_collectors::all()`, so
    /// adding a collector without saying so here fails this test rather than widening what a player
    /// agreed to without telling them.
    /// What the consent question says about each collector, in both languages (see the test below).
    const CONSENT_WORDS: &[(&str, &[&str])] = &[
        ("antivirus_product", &["Security Center", "SHA-256"]),
        (
            "autostart",
            &["Run", "RunOnce", "scheduled task", "SHA-256"],
        ),
        ("bam", &["BAM"]),
        ("bluetooth_device", &["Bluetooth"]),
        ("defender_exclusion", &["Microsoft Defender", "exclusion"]),
        ("display_device", &["EDID"]),
        ("driver_service", &["driver"]),
        ("event_fields", &["fingerprint"]),
        ("evtx", &["event log"]),
        (
            "fivem_dir",
            &[
                "FiveM",
                "plugin",
                "Legacy",
                "Enhanced",
                "FiveM.exe",
                "Authenticode",
            ],
        ),
        ("fivem_servers", &["FiveM for GTA V Enhanced"]),
        ("hid_device", &["HID", "Windows"]),
        ("install_marker", &["Atlas", "ReviOS", "Defender"]),
        (
            "net_config",
            &[
                "hosts",
                "cfx.re, fivem.net",
                "rockstargames.com",
                "proxy",
                "Windows Firewall",
                "loopback, unspecified, private",
            ],
        ),
        ("os_image", &["Defender", "Windows Update", "Event Log"]),
        ("pca", &["Program Compatibility Assistant"]),
        ("pci_device", &["PCI", "Windows"]),
        ("pci_start_history", &["position"]),
        (
            "posture",
            &["Secure Boot", "memory integrity", "PowerShell"],
        ),
        (
            "powershell_text",
            &["PowerShell", "Microsoft Defender", "SS"],
        ),
        ("prefetch", &["Prefetch"]),
        ("process", &[]),
        ("recorded_files", &["BAM", "hash", "90"]),
        ("usb_device", &["USB"]),
        ("userassist", &["UserAssist"]),
        ("usn", &["change journal"]),
        ("windows_start", &["System", "Fast Startup", "bug check"]),
    ];

    #[test]
    fn consent_names_every_kind_of_source() {
        let named = CONSENT_WORDS;
        let mut ids: Vec<&str> = rongroi_collectors::all().iter().map(|c| c.id()).collect();
        ids.sort_unstable();
        let listed: Vec<&str> = named.iter().map(|(id, _)| *id).collect();
        assert_eq!(
            ids, listed,
            "a collector was added or removed; say what it reads in `consent`"
        );
        // Not a collector, so not in the list above: the report header's boot time is a new read of
        // its own, and a player agrees to it like any other (ADR 0039).
        let running = [
            (
                Lang::En,
                "programs running now",
                "when Windows last started",
                [
                    "read-only",
                    "size Windows sets",
                    "Windows account running the scan",
                ],
            ),
            (
                Lang::Th,
                "โปรแกรมที่กำลังรันอยู่",
                "เวลาที่ Windows เริ่มทำงานครั้งล่าสุด",
                [
                    "อ่านอย่างเดียว",
                    "ขนาดที่ Windows ตั้งไว้",
                    "บัญชี Windows ที่ใช้รันการสแกน",
                ],
            ),
        ];
        // ADR 0051 decision 2: the consent names the programs whose times the timeline shows, not a
        // description of them.
        let timeline = [
            "timeline",
            "FiveM.exe, GTA5.exe, GTA5_Enhanced.exe, PlayGTAV.exe",
            "_GTAProcess.exe",
        ];
        for lang in [Lang::En, Lang::Th] {
            let question = consent(lang);
            for words in timeline {
                assert!(question.contains(words), "{words} missing from {question}");
            }
        }
        for (lang, process_words, boot_time_words, later_reads) in running {
            // A full scan's question names what only a full scan reads; the standard one does not
            // (ADR 0052).
            assert!(!consent(lang).contains("FiveM for GTA V Enhanced"));
            let question = consent_for(lang, ScanTier::Full);
            assert!(question.contains(process_words), "{question}");
            assert!(question.contains(boot_time_words), "{question}");
            for words in later_reads {
                assert!(question.contains(words), "{words} missing from {question}");
            }
            for word in named.iter().flat_map(|(_, words)| words.iter()) {
                assert!(question.contains(word), "{word} missing from {question}");
            }
        }
    }

    /// ADR 0078, P6 decision 6 (2026-10-23): the consent says, after the paragraph that names what the
    /// report shows, how SS mode treats the programs recorded near a game session, in both languages.
    #[test]
    fn consent_says_how_ss_mode_treats_programs_near_a_game_session() {
        let en = consent(Lang::En);
        assert!(
            en.contains(
                "In SS mode, programs recorded near your last game session are named only when"
            ),
            "{en}"
        );
        assert!(
            en.contains(
                "The name of a Run value or a scheduled task is not shown. In SS mode, programs recorded near your last game session are named only when a fact about the file holds: it is no longer where it ran from, it has no signature that verifies, its name does not match what it is, it ran from Temp or Downloads, it loaded a program file from outside the usual folders, or the change journal recorded it being deleted or renamed near the session. Other programs are counted, not named."
            ),
            "{en}"
        );
        let th = consent(Lang::Th);
        assert!(
            th.contains("ในโหมด SS โปรแกรมที่ถูกบันทึกใกล้ช่วงที่คุณเล่นเกมครั้งล่าสุด"),
            "{th}"
        );
        assert!(
            th.contains(
                "จะไม่แสดง ในโหมด SS โปรแกรมที่ถูกบันทึกใกล้ช่วงที่คุณเล่นเกมครั้งล่าสุดจะแสดงชื่อเฉพาะเมื่อมีข้อเท็จจริงด้านตัวไฟล์เป็นจริง ได้แก่ ไฟล์ไม่อยู่ที่เดิมแล้ว ไม่มีลายเซ็นที่ตรวจผ่าน ชื่อไม่ตรงกับสิ่งที่ไฟล์เป็น รันจาก Temp หรือ Downloads หรือโหลดไฟล์โปรแกรมจากนอกโฟลเดอร์ปกติ หรือ change journal บันทึกว่าถูกลบหรือเปลี่ยนชื่อใกล้ช่วงเล่น โปรแกรมอื่นแสดงเป็นจำนวนเท่านั้น"
            ),
            "{th}"
        );
    }

    /// ADR 0078, P6b decision 4 (2026-10-23): one sentence follows the SS paragraph in both languages,
    /// so the player agrees to the file details a named program gets, and to the website only apart.
    #[test]
    fn consent_says_what_file_details_ss_mode_shows_for_a_named_program() {
        let en = consent(Lang::En);
        assert!(
            en.contains(
                "Other programs are counted, not named. For a program it names, it also shows the file's details: its hash, signature and signer, what kind of file it is, the name in its version information, and its download zone. The website it came from is shown only if you agree to show websites."
            ),
            "{en}"
        );
        let th = consent(Lang::Th);
        assert!(
            th.contains(
                "โปรแกรมอื่นแสดงเป็นจำนวนเท่านั้น สำหรับโปรแกรมที่แสดงชื่อ จะแสดงรายละเอียดของไฟล์ด้วย ได้แก่ hash ลายเซ็นและผู้เซ็น ชนิดของไฟล์ ชื่อในข้อมูลเวอร์ชัน และโซนดาวน์โหลด ส่วนชื่อเว็บที่ดาวน์โหลดแสดงเฉพาะเมื่อคุณยินยอมให้แสดงชื่อเว็บ"
            ),
            "{th}"
        );
    }

    /// ADR 0079 owner decision 4 (2026-10-23): the download-host question names a recorded program's
    /// file as well as a PowerShell command, worded as the ADR gives it, in both languages.
    #[test]
    fn the_download_host_question_names_a_recorded_programs_file() {
        assert_eq!(
            sensitive_question(Lang::En, SensitiveKind::DownloadHost),
            "Show the person watching the name of each website a PowerShell command, or a recorded program's file, was downloaded from? Only the name is read, never the rest of the address or the command. If not, each name is shown as %DOWNLOAD_HOST%. [y/N] "
        );
        let th = sensitive_question(Lang::Th, SensitiveKind::DownloadHost);
        assert!(
            th.contains("หรือไฟล์ของโปรแกรมที่ถูกบันทึกไว้"),
            "the Thai question does not name a recorded program's file: {th}"
        );
    }

    /// ADR 0080 section 5: a scan that reads `UserAssist` says so before it starts, in both languages,
    /// so a player agrees to the programs their account opened through the shell and to the times
    /// Windows keeps for them.
    #[test]
    fn consent_names_userassist_in_both_languages() {
        for lang in [Lang::En, Lang::Th] {
            let question = consent(lang);
            assert!(
                question.contains("UserAssist"),
                "UserAssist missing from {question}"
            );
        }
    }

    /// ADR 0081 section 5: the consent names the event fields that are read beyond what the event
    /// logs' item says, in both languages, worded as the ADR gives them. A player agrees to the
    /// fingerprint of a path and to nothing that shows the path itself.
    #[test]
    fn the_event_fields_are_named_in_both_languages() {
        let en_item = "from four kinds of event in the System, Code Integrity and Security logs: when a service or driver was installed, when the clock was changed, from what time to what time, with Windows' reason number and whether a Windows program made the change, and, for a service's file and each file Code Integrity refused, a fingerprint of its path that matches only the same path — never a path or a name";
        let th_item = "จาก event 4 ชนิดใน log ของ System, Code Integrity และ Security: เวลาที่มีการติดตั้ง service หรือ driver เวลาที่นาฬิกาถูกเปลี่ยน จากเวลาไหนเป็นเวลาไหน พร้อมหมายเลขเหตุผลของ Windows และว่าโปรแกรมของ Windows เป็นผู้เปลี่ยนหรือไม่ และสำหรับไฟล์ของ service และไฟล์ที่ Code Integrity ปฏิเสธ จะเก็บลายนิ้วมือ (fingerprint) ของ path ที่ตรงกับ path เดียวกันเท่านั้น — ไม่เก็บ path หรือชื่อ";
        let en = consent(Lang::En);
        assert!(en.contains("fingerprint"), "fingerprint missing from {en}");
        assert!(
            en.contains("Code Integrity"),
            "Code Integrity missing from {en}"
        );
        assert!(
            en.contains(en_item),
            "the English event-field item is not worded as given: {en}"
        );
        assert!(
            !en.contains("BootType is the one"),
            "the old single-exception claim is still in {en}"
        );
        let th = consent(Lang::Th);
        assert!(th.contains("fingerprint"), "fingerprint missing from {th}");
        assert!(
            th.contains("Code Integrity"),
            "Code Integrity missing from {th}"
        );
        assert!(
            th.contains(th_item),
            "the Thai event-field item is not worded as given: {th}"
        );
    }

    /// ADR 0081 section 5: the event-log item stops claiming that nothing but the event count is read.
    /// The sentence that says the events are not read names its exceptions, `BootType` and the
    /// fields in the item below, in both languages.
    #[test]
    fn the_event_log_item_names_its_exceptions_in_both_languages() {
        for (lang, anchor) in [
            (Lang::En, "not what the events say"),
            (Lang::Th, "โดยไม่อ่านว่า event นั้นเขียนว่าอะไร"),
        ] {
            let question = consent(lang);
            let line = question
                .lines()
                .find(|line| line.contains(anchor))
                .unwrap_or("");
            assert!(
                line.contains("BootType"),
                "the event-log item does not name `BootType` as an exception: {question}"
            );
        }
    }

    /// A full scan's two questions name what ADR 0064's collector reads, that no command is kept, and the
    /// separate answer for a website's name; the standard scan's question names none of it.
    #[test]
    fn a_full_scan_names_powershell_text_and_the_website_question() {
        for (lang, words) in [
            (
                Lang::En,
                [
                    "PowerShell's commands",
                    "No command is kept or shown",
                    "a website's name",
                ],
            ),
            (
                Lang::Th,
                ["คำในคำสั่ง PowerShell", "ไม่เก็บและไม่แสดงคำสั่งใด ๆ", "ชื่อเว็บไซต์"],
            ),
        ] {
            let full = format!(
                "{}{}",
                consent_for(lang, ScanTier::Full),
                full_question(lang)
            );
            for word in words {
                assert!(full.contains(word), "{word} missing from {full}");
            }
            assert!(!consent(lang).contains(words[0]));
            assert!(
                sensitive_question(lang, SensitiveKind::DownloadHost).contains("%DOWNLOAD_HOST%")
            );
        }
    }

    /// ADR 0079 section 6: the full scan's two questions name the files that the recorded programs
    /// point at, together with the last-access time a read can move; the standard scan's names none
    /// of it.
    #[test]
    fn a_full_scan_names_the_files_of_recorded_programs_and_the_last_access_time() {
        for (lang, words) in [
            (
                Lang::En,
                ["programs Windows recorded running", "last-access time"],
            ),
            (Lang::Th, ["โปรแกรมที่ Windows บันทึกว่าเคยรัน", "เวลาเข้าถึงล่าสุด"]),
        ] {
            let full = format!(
                "{}{}",
                consent_for(lang, ScanTier::Full),
                full_question(lang)
            );
            for word in words {
                assert!(full.contains(word), "{word} missing from {full}");
                assert!(
                    !consent(lang).contains(word),
                    "{word} is in the standard consent: {}",
                    consent(lang)
                );
            }
        }
    }

    /// ADR 0086 section 6: a full scan's list says it reads the Windows drive's change journal to find
    /// when a recorded file was deleted or renamed, and that the names in the journal are compared here
    /// and never kept. The standard scan reads no journal for that, so it does not say so.
    #[test]
    fn a_full_scan_names_the_change_journal_read_for_recorded_files() {
        for (lang, sentence) in [
            (
                Lang::En,
                "It also reads the Windows drive's change journal, to find when any of those files was deleted or renamed. File names in the journal are compared on this PC and never kept.",
            ),
            (
                Lang::Th,
                "และอ่าน change journal ของไดรฟ์ Windows เพื่อดูว่าไฟล์เหล่านั้นเคยถูกลบหรือเปลี่ยนชื่อเมื่อไร ชื่อไฟล์ใน journal ถูกเทียบบนเครื่องนี้เท่านั้นและไม่ถูกเก็บไว้",
            ),
        ] {
            assert!(
                full_reads(lang).iter().any(|item| item.contains(sentence)),
                "{sentence} is not one sentence of the full-scan list"
            );
            let full = consent_for(lang, ScanTier::Full);
            assert!(full.contains(sentence), "{sentence} missing from {full}");
            assert!(
                !consent(lang).contains(sentence),
                "{sentence} is in the standard consent: {}",
                consent(lang)
            );
        }
    }

    #[test]
    fn consent_names_the_trace_ages_the_anchors_and_the_statement() {
        // ADR 0061 decision 8: the anchor dates, the per-source counts and oldest times, and the
        // statement are named in the change that shows them.
        for (lang, words) in [
            (
                Lang::En,
                [
                    "installed or last feature-upgraded",
                    "$Recycle.Bin",
                    "how far back each of these records reaches",
                    "one statement",
                ],
            ),
            (
                Lang::Th,
                [
                    "ติดตั้งหรืออัปเกรด feature ครั้งล่าสุด",
                    "$Recycle.Bin",
                    "ย้อนกลับไปได้ไกลแค่ไหน",
                    "ข้อความหนึ่งข้อ",
                ],
            ),
        ] {
            let question = consent(lang);
            for word in words {
                assert!(question.contains(word), "{word} missing from {question}");
            }
        }
    }

    #[test]
    fn consent_names_the_session_reads_and_the_session_statement() {
        // ADR 0062 owner decision 9: process start times, the edition word and the index times are
        // named in the change that ships the session statement, and so is the statement.
        for (lang, words) in [
            (
                Lang::En,
                [
                    "when each started",
                    "which edition's it was (Legacy or Enhanced), never the path",
                    "its index folder's own times",
                    "puts its last session",
                ],
            ),
            (
                Lang::Th,
                [
                    "เวลาที่แต่ละตัวเริ่ม",
                    "ว่าเป็นของ edition ไหน (Legacy หรือ Enhanced) โดยไม่แสดง path",
                    "เวลาของโฟลเดอร์ดัชนีเอง",
                    "วางเซสชันล่าสุด",
                ],
            ),
        ] {
            let question = consent(lang);
            for word in words {
                assert!(question.contains(word), "{word} missing from {question}");
            }
        }
    }

    #[test]
    fn own_traces_are_rendered_in_their_own_section() {
        let (mut report, bundle) = report(false);
        report.own_traces = vec![OwnTraceEntry {
            collector: "process".to_owned(),
            observation: Observation {
                collector: "process".to_owned(),
                fields: [
                    (
                        "name".to_owned(),
                        serde_json::Value::from("aeterna-rongroi.exe"),
                    ),
                    (
                        "path".to_owned(),
                        serde_json::Value::from(r"C:\Users\a\aeterna-rongroi.exe"),
                    ),
                ]
                .into(),
            },
        }];
        let view = view::for_mode(&report, Mode::SelfCheck);
        let text = render(&view, &bundle, Lang::En);

        let (above, section) = text
            .split_once("own traces (excluded)")
            .expect("the own-traces section is announced");
        // Nothing about the tool's own process appears among the evidence above it.
        assert!(!above.contains("aeterna-rongroi.exe"), "{above}");
        assert!(section.contains("aeterna-rongroi.exe"), "{section}");
        assert!(
            section.contains(r"C:\Users\a\aeterna-rongroi.exe"),
            "{section}"
        );

        let thai = render(&view, &bundle, Lang::Th);
        assert!(thai.contains("ร่องรอยของโปรแกรมนี้เอง"), "{thai}");
    }

    /// A plugin file the `fivem_dir` collector saw, written here as an unmatched observation. Rules read
    /// that collector since ADR 0036; what this test needs is an entry in the bucket, not a real match.
    fn plugin_file() -> Vec<UnmatchedGroup> {
        vec![UnmatchedGroup {
            collector: "fivem_dir".to_owned(),
            observations: vec![Observation {
                collector: "fivem_dir".to_owned(),
                fields: [(
                    "path".to_owned(),
                    serde_json::Value::from(
                        r"C:\Users\a\AppData\Local\FiveM\FiveM.app\plugins\overlay.dll",
                    ),
                )]
                .into(),
            }],
        }]
    }

    /// What the collectors saw that no rule matched is listed after the evidence and after the own
    /// traces, in a section of its own that says these are not findings (ADR 0014).
    #[test]
    fn unmatched_observations_are_rendered_in_their_own_section() {
        let (mut report, bundle) = report(false);
        report.unmatched = plugin_file();
        let view = view::for_mode(&report, Mode::SelfCheck);
        let text = render(&view, &bundle, Lang::En);

        let (above, section) = text
            .split_once("unmatched observations")
            .expect("the unmatched section is announced");
        // Nothing about the file appears among the evidence above it.
        assert!(!above.contains("overlay.dll"), "{above}");
        assert!(section.contains("overlay.dll"), "{section}");
        assert!(section.contains("fivem_dir"), "{section}");

        let thai = render(&view, &bundle, Lang::Th);
        assert!(thai.contains("ไม่ตรง rule ใดเลย"), "{thai}");
    }

    /// SS mode says how many there were and names none of them: a raw listing of what a collector
    /// saw is exactly what that mode promises not to show (ADR 0014).
    #[test]
    fn ss_mode_counts_unmatched_observations_without_listing_them() {
        let (mut report, bundle) = report(false);
        report.unmatched = plugin_file();
        let text = render(&view::for_mode(&report, Mode::Ss), &bundle, Lang::En);
        assert!(!text.contains("overlay.dll"), "{text}");
        assert!(text.contains("unmatched observations 1"), "{text}");
    }

    #[test]
    fn no_unmatched_section_when_every_observation_matched_a_rule() {
        let (report, bundle) = report(false);
        let text = render(&view::for_mode(&report, Mode::SelfCheck), &bundle, Lang::En);
        assert!(!text.contains("unmatched observations"), "{text}");
    }

    /// A match shown without what else produces it is a match shown as an accusation. Both halves
    /// are mandatory in every rule, both are translated, and neither reached a screen before
    /// (NIST SP 800-86 section 3.4, ADR 0027).
    #[test]
    fn a_found_entry_shows_its_description_and_its_false_positives() {
        let (report, bundle) = report(false);
        let rule = subject(&bundle);
        let view = view::for_mode(&report, Mode::SelfCheck);

        let english = render(&view, &bundle, Lang::En);
        assert!(english.contains("About this check"), "{english}");
        assert!(english.contains(&rule.description), "{english}");
        assert!(
            english.contains("Ordinary things that also produce this"),
            "{english}"
        );
        for cause in &rule.falsepositives {
            assert!(english.contains(cause), "{english}");
        }

        let thai = render(&view, &bundle, Lang::Th);
        let translated = bundle.text(&rule.id, "th").expect("the rule is translated");
        assert!(thai.contains("เกี่ยวกับการตรวจนี้"), "{thai}");
        assert!(thai.contains(&translated.description), "{thai}");
        for cause in &translated.falsepositives {
            assert!(thai.contains(cause), "{thai}");
        }
        // The English text is not shown alongside it.
        assert!(!thai.contains(&rule.description), "{thai}");
    }

    /// `description` says what the check is, which a reader needs whatever the answer was.
    /// `falsepositives` explains a match, and nothing matched here, so there is nothing to explain.
    #[test]
    fn a_not_found_entry_shows_the_description_and_not_the_false_positives() {
        let (mut report, bundle) = report(false);
        let rule = subject(&bundle).clone();
        report.evidence[0].state = EvidenceState::NotFound {
            retention: rule.retention.clone(),
        };
        let text = render(&view::for_mode(&report, Mode::SelfCheck), &bundle, Lang::En);
        assert!(text.contains(&rule.description), "{text}");
        assert!(
            !text.contains("Ordinary things that also produce this"),
            "{text}"
        );
        for cause in &rule.falsepositives {
            assert!(!text.contains(cause), "{text}");
        }
    }

    /// A row whose count is for a span says the span beside it, in the words its state needs, in
    /// both languages; a source that held no record says there was no span (ADR 0047, amendment of
    /// 2026-09-30, decision 3).
    #[test]
    fn a_row_with_a_band_says_the_span_its_count_is_for() {
        let (mut report, bundle) = report(false);
        let rule = subject(&bundle).clone();
        let band = RowBand::Span {
            from: "2026-09-30T10:24:00Z".to_owned(),
            to: "2026-09-30T11:03:00Z".to_owned(),
        };
        let found = {
            let mut view = view::for_mode(&report, Mode::SelfCheck);
            view.row_bands.insert(rule.id.clone(), band.clone());
            render(&view, &bundle, Lang::En)
        };
        assert!(
            found.contains(
                "The source held only 2026-09-30T10:24:00Z to 2026-09-30T11:03:00Z when it was read"
            ),
            "{found}"
        );

        report.evidence[0].state = EvidenceState::NotFound {
            retention: rule.retention.clone(),
        };
        let mut view = view::for_mode(&report, Mode::SelfCheck);
        view.row_bands.insert(rule.id.clone(), band);
        let english = render(&view, &bundle, Lang::En);
        assert!(
            english
                .contains("Nothing within this span: 2026-09-30T10:24:00Z to 2026-09-30T11:03:00Z"),
            "{english}"
        );
        let thai = render(&view, &bundle, Lang::Th);
        assert!(
            thai.contains("ไม่มีอะไรในช่วงนี้: 2026-09-30T10:24:00Z"),
            "{thai}"
        );

        view.row_bands.insert(rule.id.clone(), RowBand::NoSpan);
        let none = render(&view, &bundle, Lang::En);
        assert!(none.contains("so there is no span"), "{none}");
        assert!(!none.contains("Nothing within this span"), "{none}");
    }

    /// Two rules that could not be measured for want of administrator rights are one fact about the
    /// scan. It is stated once, above the evidence, and it names the remedy (ADR 0012, ADR 0027).
    #[test]
    fn missing_administrator_rights_is_one_scope_statement_above_the_evidence() {
        let (mut report, bundle) = report(false);
        let first = report.evidence[0].clone();
        report.evidence = vec![first.clone(), first];
        for item in &mut report.evidence {
            item.state = EvidenceState::Unmeasured {
                reason: rongroi_core::model::UnmeasuredReason::NotAdmin,
                expected: false,
            };
        }
        let view = view::for_mode(&report, Mode::SelfCheck);

        let text = render(&view, &bundle, Lang::En);
        let (scope, below) = text
            .split_once("Scope: 2 check(s)")
            .expect("the scope statement is printed once, with the count");
        assert!(scope.contains("mode: self"), "{scope}");
        assert!(!below.contains("Scope: "), "{below}");
        assert!(below.contains("[NOT MEASURED (not expected)]"), "{below}");

        let thai = render(&view, &bundle, Lang::Th);
        assert!(thai.contains("ขอบเขตการตรวจ: มี 2 รายการ"), "{thai}");
    }

    /// A reason the rule named and a reason it did not are different statements, and the reason
    /// alone does not tell them apart (ADR 0027).
    #[test]
    fn an_expected_unmeasured_result_is_labelled_apart_from_an_unexpected_one() {
        let (mut report, bundle) = report(false);
        report.evidence[0].state = EvidenceState::Unmeasured {
            reason: rongroi_core::model::UnmeasuredReason::SourceAbsent,
            expected: true,
        };
        let text = render(&view::for_mode(&report, Mode::SelfCheck), &bundle, Lang::En);
        assert!(text.contains("[NOT MEASURED (expected here)]"), "{text}");
        assert!(!text.contains("(not expected)"), "{text}");
    }

    /// Three counts above the evidence, in both languages, never summed (ADR 0045).
    #[test]
    fn listed_counts_are_one_line_above_the_evidence() {
        let (report, bundle) = report(true);
        for (lang, marker, line) in [
            (
                Lang::En,
                "[FOUND]",
                "Listed: 1 found · 0 not found · 0 not measured",
            ),
            (
                Lang::Th,
                "[เจอ]",
                "รายการที่แสดง: เจอ 1 · ไม่เจอ 0 · ยังไม่ได้วัด 0",
            ),
        ] {
            let text = render(&view::for_mode(&report, Mode::SelfCheck), &bundle, lang);
            let (above, _) = text.split_once(marker).expect("the evidence is rendered");
            assert_eq!(above.lines().filter(|l| *l == line).count(), 1, "{text}");
        }
    }

    #[test]
    fn the_code_link_is_the_commit_of_an_official_build() {
        let (mut report, bundle) = report(true);
        report.header.provenance.commit =
            Some("2c673c54aeb084cd3773057efbb9ed3b98fd2dbc".to_owned());
        let text = render(&view::for_mode(&report, Mode::Ss), &bundle, Lang::En);
        let (before_footer, _) = text.split_once("Evidence only.").expect("footer");
        assert!(
            before_footer.contains(
                "\nCode: https://github.com/aeterna/aeterna-rongroi/tree/2c673c54aeb084cd3773057efbb9ed3b98fd2dbc\n"
            ),
            "{text}"
        );
    }

    #[test]
    fn an_unofficial_build_links_the_repository_and_says_its_code_is_not_known() {
        let (report, bundle) = report(false);
        let text = render(&view::for_mode(&report, Mode::SelfCheck), &bundle, Lang::En);
        assert!(
            text.contains(
                "Code: https://github.com/aeterna/aeterna-rongroi (the code this build was made from is not known)"
            ),
            "{text}"
        );
        assert!(!text.contains("/tree/"), "{text}");
        let thai = render(&view::for_mode(&report, Mode::SelfCheck), &bundle, Lang::Th);
        assert!(
            thai.contains(
                "โค้ด: https://github.com/aeterna/aeterna-rongroi (ไม่รู้ว่า build นี้สร้างจากโค้ดของ commit ไหน)"
            ),
            "{thai}"
        );
    }

    #[test]
    fn not_found_retention_is_shown_in_the_chosen_language() {
        let (mut report, bundle) = report(false);
        let english = subject(&bundle).retention.clone();
        report.evidence[0].state = EvidenceState::NotFound {
            retention: english.clone(),
        };
        let view = view::for_mode(&report, Mode::SelfCheck);

        let thai = render(&view, &bundle, Lang::Th);
        assert!(thai.contains("เป็นค่าที่ตั้งไว้ตอนนี้เท่านั้น"), "{thai}");
        assert!(!thai.contains(&english), "{thai}");

        let text = render(&view, &bundle, Lang::En);
        assert!(text.contains(&english), "{text}");
    }
}
