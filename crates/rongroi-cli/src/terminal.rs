// SPDX-FileCopyrightText: 2026 aeterna-rongroi contributors
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of aeterna-rongroi, a cheat-detection tool. Using it to evade detection is out of scope — see AGENTS.md.

//! The styled terminal view of the plain report (ADR 0100 decisions 2, 3 and 5).

use std::fmt::Write as _;
use std::io::Write;

use rongroi_collectors::scan::ScanStep;
use rongroi_core::view::{TraceAge, TraceAgeState, TraceAges};

use crate::output::{Lang, state_label};
use crate::trace_ages::{Words, not_read};

const BOLD: &str = "\x1b[1m";
const DIM: &str = "\x1b[2m";
const ORANGE: &str = "\x1b[1;38;5;208m";
const GREY: &str = "\x1b[38;5;245m";
const VIOLET: &str = "\x1b[38;5;141m";
const RESET: &str = "\x1b[0m";
const BAR_CELLS: usize = 30;
const NAME_CELLS: usize = 28;
const LISTED_ROWS: usize = 12;

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Found,
    NotFound,
    Unmeasured,
}

const LABELS: [(&str, State); 4] = [
    ("found", State::Found),
    ("not_found", State::NotFound),
    ("unmeasured_expected", State::Unmeasured),
    ("unmeasured_unexpected", State::Unmeasured),
];

/// Styles `plain` — exactly what `output::render` returned — for a terminal.
pub fn style(plain: &str, ages: &TraceAges, lang: Lang) -> String {
    let lines: Vec<&str> = plain.lines().collect();
    let last = lines.len().checked_sub(1);
    let mut out = String::new();
    let mut bars_written = false;
    let mut found_row = false;
    for (index, line) in lines.iter().enumerate() {
        if let Some((state, label)) = evidence(line, lang) {
            if !bars_written {
                out.push_str(&bars(ages, lang));
                bars_written = true;
            }
            out.push_str(&evidence_line(state, label, line));
            found_row = state == State::Found;
            continue;
        }
        if line.starts_with("!! UNOFFICIAL BUILD") {
            push_styled(&mut out, ORANGE, line);
            found_row = false;
        } else if Some(index) == last {
            // The report's last line is its evidence-only sentence. A report with no evidence row still
            // shows how far back its sources reach.
            if !bars_written {
                out.push_str(&bars(ages, lang));
                bars_written = true;
            }
            push_styled(&mut out, BOLD, line);
            found_row = false;
        } else if index == 0 {
            push_styled(&mut out, BOLD, line);
            found_row = false;
        } else if found_row || !indented(line) {
            // The first detail line under a found row keeps the normal colour.
            out.push_str(line);
            out.push('\n');
            found_row = false;
        } else {
            push_styled(&mut out, DIM, line);
        }
    }
    push_styled(&mut out, DIM, closing(lang));
    out
}

fn push_styled(out: &mut String, code: &str, line: &str) {
    out.push_str(code);
    out.push_str(line);
    out.push_str(RESET);
    out.push('\n');
}

fn indented(line: &str) -> bool {
    line.starts_with(' ') || line.starts_with('\t')
}

fn evidence(line: &str, lang: Lang) -> Option<(State, &'static str)> {
    LABELS.iter().find_map(|(key, state)| {
        let label = state_label(lang, key);
        let rest = line.strip_prefix('[')?.strip_prefix(label)?;
        rest.starts_with(']').then_some((*state, label))
    })
}

fn evidence_line(state: State, label: &str, line: &str) -> String {
    let (mark, colour) = match state {
        State::Found => ("■ ", ORANGE),
        State::NotFound => ("○ ", GREY),
        State::Unmeasured => ("◌ ", VIOLET),
    };
    let rest = line.get(1 + label.len()..).unwrap_or(line);
    format!("{colour}{mark}{RESET}[{colour}{label}{RESET}{rest}{RESET}\n")
}

fn bars(ages: &TraceAges, lang: Lang) -> String {
    let words = Words::new(lang);
    let mut out = String::new();
    let _ = writeln!(out, "{}", words.get("trace_ages.title", &[]));
    for row in ages.rows.iter().take(LISTED_ROWS) {
        out.push_str(&row_line(&words, row));
    }
    let more = ages.rows.len().saturating_sub(LISTED_ROWS);
    if more > 0 {
        let line = match lang {
            Lang::En => format!("{more} more source(s) are in the trace section below"),
            Lang::Th => format!("อีก {more} แหล่งอยู่ในส่วนร่องรอยด้านล่าง"),
        };
        let _ = writeln!(out, "{line}");
    }
    out
}

fn row_line(words: &Words, row: &TraceAge) -> String {
    let name = source_name(row);
    match &row.state {
        TraceAgeState::Measured {
            days_before: Some(days),
            ..
        } => {
            let cells = if *days <= 0 {
                1
            } else {
                usize::try_from(*days).map_or(BAR_CELLS, |days| days.min(BAR_CELLS))
            };
            let bar = format!("{}{}", "━".repeat(cells), "·".repeat(BAR_CELLS - cells));
            format!("  {name}{bar}  {}\n", words.days(*days))
        }
        // Later than the scan: the time is shown, and no day count is made up for it (ADR 0088).
        TraceAgeState::Measured {
            oldest: Some(at),
            days_before: None,
            ..
        } => format!(
            "  {name}{}  {}\n",
            "·".repeat(BAR_CELLS),
            words.get("trace_ages.oldest_after_scan", &[("at", at)])
        ),
        TraceAgeState::Measured {
            days_before: None, ..
        } => format!(
            "  {name}{}  {}\n",
            "·".repeat(BAR_CELLS),
            words.get("trace_ages.holds_nothing", &[])
        ),
        TraceAgeState::Unmeasured { reason } => format!(
            "  {name}{VIOLET}{}{RESET}  {}{RESET}\n",
            "╌".repeat(BAR_CELLS),
            not_read(words, *reason)
        ),
    }
}

fn source_name(row: &TraceAge) -> String {
    let mut name = row.collector.clone();
    for part in [row.place.as_deref(), row.subject.as_deref()]
        .into_iter()
        .flatten()
    {
        name.push(' ');
        // Most event logs share this prefix, which would leave several rows with the same cut name.
        name.push_str(part.strip_prefix("Microsoft-Windows-").unwrap_or(part));
    }
    // A place or a subject is text read from the PC, so it never reaches the terminal as a control code.
    let mut chars: Vec<char> = name
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect();
    if chars.len() > NAME_CELLS {
        // Three dots, not `…`: the older console host draws that one two cells wide in some fonts.
        chars.truncate(NAME_CELLS - 3);
        chars.extend("...".chars());
    }
    let width = chars.len();
    let mut out: String = chars.into_iter().collect();
    out.push_str(&" ".repeat(NAME_CELLS - width + 1));
    out
}

/// The one line that shows how far a scan has come, rewritten in place (ADR 0100 decision 4). It holds
/// counts and a collector's id only. A write that fails is ignored: progress never fails a scan.
pub struct Progress<W: Write> {
    out: W,
    widest: usize,
}

impl<W: Write> Progress<W> {
    const CELLS: usize = 24;

    pub fn new(out: W) -> Self {
        Self { out, widest: 0 }
    }

    pub fn step(&mut self, step: ScanStep<'_>) {
        let (finished, total, collector) = match step {
            ScanStep::Started {
                index,
                total,
                collector,
            } => (index, total, collector),
            ScanStep::Finished {
                index,
                total,
                collector,
            } => (index + 1, total, collector),
        };
        let filled = (finished * Self::CELLS)
            .checked_div(total)
            .map_or(0, |cells| cells.min(Self::CELLS));
        self.line(&format!(
            "{}{}  {finished}/{total}  {collector}",
            "━".repeat(filled),
            "─".repeat(Self::CELLS - filled)
        ));
    }

    /// Clears the line, so the report starts at the left edge of an empty one.
    pub fn finish(&mut self) {
        self.line("");
        let _ = write!(self.out, "\r");
        let _ = self.out.flush();
    }

    fn line(&mut self, text: &str) {
        self.widest = self.widest.max(text.chars().count());
        let _ = write!(self.out, "\r{text:<width$}", width = self.widest);
        let _ = self.out.flush();
    }
}

fn closing(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Compare the times with the server's own reports before deciding.",
        Lang::Th => "เทียบเวลากับรายงานจากเซิร์ฟเวอร์ก่อนตัดสิน",
    }
}

#[cfg(test)]
mod tests {
    use rongroi_core::model::{Mode, ScanTier, UnmeasuredReason};
    use rongroi_core::provenance::Provenance;
    use rongroi_core::view;

    use super::*;

    fn strip_ansi(text: &str) -> String {
        let mut out = String::new();
        let mut chars = text.chars();
        while let Some(c) = chars.next() {
            if c == '\x1b' {
                for next in chars.by_ref() {
                    if next == 'm' {
                        break;
                    }
                }
            } else {
                out.push(c);
            }
        }
        out
    }

    fn render_fixture(host: &str, mode: Mode, lang: Lang) -> (String, TraceAges) {
        use rongroi_collectors::scan::{self, ScanContext};
        use rongroi_core::bundle::Bundle;
        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/hosts")
            .join(host);
        let host = rongroi_host::FixtureHost::load(&dir).unwrap();
        let bundle = Bundle::embedded().unwrap();
        let report = scan::run(
            &host,
            &bundle,
            ScanContext {
                provenance: Provenance::from_parts(None, "0.0.0-test", None, None),
                generated_at: "2026-01-01T00:00:00Z".to_owned(),
                self_identity: rongroi_core::engine::SelfIdentity::default(),
                tier: ScanTier::Standard,
            },
        );
        let view = view::for_mode(&report, mode);
        let ages = view.trace_ages.clone();
        let plain = crate::output::render(&view, &bundle, lang);
        (plain, ages)
    }

    fn same_line(candidate: &str, line: &str) -> bool {
        candidate == line || matches!(candidate.strip_suffix(line), Some("■ " | "○ " | "◌ "))
    }

    #[test]
    fn every_plain_line_survives_in_order_for_found_not_found_and_unmeasured() {
        for host in [
            "secure-boot-off",
            "secure-boot-on",
            "secure-boot-unreported",
        ] {
            for lang in [Lang::En, Lang::Th] {
                let (plain, ages) = render_fixture(host, Mode::SelfCheck, lang);
                let styled = strip_ansi(&style(&plain, &ages, lang));
                let lines: Vec<&str> = styled.lines().collect();
                let mut at = 0;
                for line in plain.lines() {
                    let offset = lines[at..]
                        .iter()
                        .position(|candidate| same_line(candidate, line))
                        .unwrap_or_else(|| panic!("{host} {lang:?}: lost line {line:?}"));
                    at += offset + 1;
                }
            }
        }
    }

    #[test]
    fn the_three_marks_appear_beside_their_words_in_both_languages() {
        for lang in [Lang::En, Lang::Th] {
            let (plain, ages) = render_fixture("secure-boot-off", Mode::SelfCheck, lang);
            let styled = strip_ansi(&style(&plain, &ages, lang));
            for (mark, key) in [
                ("■", "found"),
                ("○", "not_found"),
                ("◌", "unmeasured_expected"),
                ("◌", "unmeasured_unexpected"),
            ] {
                let label = state_label(lang, key);
                let expected = format!("{mark} [{label}]");
                assert!(
                    styled.lines().any(|line| line.starts_with(&expected)),
                    "{lang:?}: no line starts with {expected:?}"
                );
            }
        }
    }

    fn has_green(text: &str) -> bool {
        text.split('\x1b').skip(1).any(|part| {
            let parsed = part.strip_prefix('[').and_then(|part| part.split_once('m'));
            let Some((params, _)) = parsed else {
                return false;
            };
            let codes: Vec<&str> = params.split(';').collect();
            for (index, code) in codes.iter().enumerate() {
                if matches!(*code, "32" | "92") {
                    return true;
                }
                if *code == "38" && codes.get(index + 1) == Some(&"5") {
                    let number = codes.get(index + 2).and_then(|n| n.parse::<u8>().ok());
                    if number.is_some_and(|n| matches!(n, 2 | 10 | 34..=50)) {
                        return true;
                    }
                }
            }
            false
        })
    }

    #[test]
    fn no_escape_for_green_appears() {
        let (plain, ages) = render_fixture("secure-boot-off", Mode::SelfCheck, Lang::En);
        assert!(!has_green(&style(&plain, &ages, Lang::En)), "green escape");
    }

    #[test]
    fn an_unmeasured_row_never_draws_a_filled_cell() {
        let ages = TraceAges {
            anchors: Vec::new(),
            rows: vec![TraceAge {
                collector: "usn".to_owned(),
                place: Some("journal".to_owned()),
                subject: None,
                state: TraceAgeState::Unmeasured {
                    reason: UnmeasuredReason::NotAdmin,
                },
                index_beside: Vec::new(),
            }],
            folded_logs: None,
        };
        let plain = "aeterna-rongroi 0.0.0-test\n[FOUND] check: x  (posture, posture)\n";
        let styled = style(plain, &ages, Lang::En);
        assert!(!styled.contains('━'), "{styled}");
        assert!(styled.contains(&"╌".repeat(BAR_CELLS)), "{styled}");
        assert!(styled.contains(VIOLET), "{styled}");
    }

    #[test]
    fn every_line_with_an_escape_ends_with_the_reset() {
        for lang in [Lang::En, Lang::Th] {
            let (plain, ages) = render_fixture("secure-boot-off", Mode::SelfCheck, lang);
            let styled = style(&plain, &ages, lang);
            let lines: Vec<&str> = styled.lines().collect();
            for line in &lines {
                if line.contains('\x1b') {
                    assert!(line.ends_with(RESET), "{lang:?}: {line:?}");
                }
            }
            assert!(lines[0].starts_with(BOLD), "{lang:?}: first line");
            let banner = lines
                .iter()
                .find(|line| line.contains("!! UNOFFICIAL BUILD"))
                .expect("unofficial build banner");
            assert!(
                banner.starts_with(ORANGE) && banner.ends_with(RESET),
                "{banner:?}"
            );
            assert!(styled.ends_with(&format!("{DIM}{}{RESET}\n", closing(lang))));
            let found = lines
                .iter()
                .position(|line| {
                    strip_ansi(line).starts_with(&format!("■ [{}]", state_label(lang, "found")))
                })
                .expect("found row");
            assert!(
                !lines[found + 1].contains('\x1b'),
                "first detail under found keeps normal colour: {:?}",
                lines[found + 1]
            );
            assert!(lines[found + 2].starts_with(DIM), "next detail is dim");
        }
    }

    fn measured(place: &str, oldest: Option<&str>) -> TraceAge {
        TraceAge {
            collector: "prefetch".to_owned(),
            place: Some(place.to_owned()),
            subject: None,
            state: TraceAgeState::Measured {
                oldest: oldest.map(str::to_owned),
                days_before: None,
                count: 1,
                extra: std::collections::BTreeMap::new(),
            },
            index_beside: Vec::new(),
        }
    }

    #[test]
    fn a_time_later_than_the_scan_is_not_called_holding_nothing() {
        let words = Words::new(Lang::En);
        let late = row_line(&words, &measured("a", Some("2027-01-01T00:00:00Z")));
        assert!(late.contains("2027-01-01T00:00:00Z"), "{late}");
        assert!(!late.contains("holds nothing"), "{late}");
        let empty = row_line(&words, &measured("a", None));
        assert!(empty.contains("holds nothing"), "{empty}");
    }

    #[test]
    fn a_long_log_name_keeps_the_part_that_tells_it_apart_and_its_width() {
        let name = source_name(&measured(
            "Microsoft-Windows-CodeIntegrity%4Operational.evtx",
            None,
        ));
        assert!(name.starts_with("prefetch CodeIntegrity"), "{name:?}");
        assert!(name.is_ascii() && name.contains("... "), "{name:?}");
        assert_eq!(name.len(), NAME_CELLS + 1);
    }

    #[test]
    fn a_name_read_from_the_pc_cannot_send_a_control_code() {
        let name = source_name(&measured("a\u{1b}[2J\u{7}\u{9b}b", None));
        assert!(!name.chars().any(char::is_control), "{name:?}");
        assert!(name.contains("a?[2J??b"), "{name:?}");
    }

    #[test]
    fn progress_counts_up_on_one_line_and_leaves_it_empty() {
        let mut progress = Progress::new(Vec::new());
        let ids = ["a_long_collector_id", "bam"];
        for (index, collector) in ids.into_iter().enumerate() {
            let total = ids.len();
            progress.step(ScanStep::Started {
                index,
                total,
                collector,
            });
            progress.step(ScanStep::Finished {
                index,
                total,
                collector,
            });
        }
        progress.finish();
        let text = String::from_utf8(progress.out).unwrap();
        assert!(!text.contains(['\n', '\x1b']), "{text:?}");
        let shown: Vec<&str> = text.split('\r').collect();
        let counts: Vec<&str> = shown
            .iter()
            .filter_map(|line| line.split_whitespace().nth(1))
            .collect();
        assert_eq!(counts, ["0/2", "1/2", "1/2", "2/2"]);
        // A shorter line covers every cell a longer one wrote, and the last one is only spaces.
        let widths: Vec<usize> = shown.iter().map(|line| line.chars().count()).collect();
        assert_eq!(widths, [0, 50, 50, 50, 50, 50, 0]);
        assert!(shown[5].trim().is_empty(), "{:?}", shown[5]);
    }

    #[test]
    fn fourteen_rows_list_twelve_and_say_two_more() {
        let ages = TraceAges {
            anchors: Vec::new(),
            rows: (0..14)
                .map(|_| TraceAge {
                    collector: "prefetch".to_owned(),
                    place: None,
                    subject: None,
                    state: TraceAgeState::Measured {
                        oldest: Some("2026-01-01T00:00:00Z".to_owned()),
                        days_before: Some(5),
                        count: 1,
                        extra: std::collections::BTreeMap::new(),
                    },
                    index_beside: Vec::new(),
                })
                .collect(),
            folded_logs: None,
        };
        let plain = "aeterna-rongroi 0.0.0-test\n[FOUND] check: x  (posture, posture)\n";
        for (lang, more) in [
            (Lang::En, "2 more source(s) are in the trace section below"),
            (Lang::Th, "อีก 2 แหล่งอยู่ในส่วนร่องรอยด้านล่าง"),
        ] {
            let styled = style(plain, &ages, lang);
            let listed: Vec<&str> = styled.lines().filter(|line| line.contains('━')).collect();
            assert_eq!(listed.len(), 12, "{lang:?}");
            let bar = format!("{}{}", "━".repeat(5), "·".repeat(25));
            assert!(strip_ansi(listed[0]).contains(&bar), "{listed:?}");
            assert!(
                strip_ansi(&styled).lines().any(|line| line == more),
                "{lang:?}: {styled}"
            );
        }
    }
}
