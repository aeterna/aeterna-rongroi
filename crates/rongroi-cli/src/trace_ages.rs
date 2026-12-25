// SPDX-FileCopyrightText: 2026 aeterna-rongroi contributors
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of aeterna-rongroi, a cheat-detection tool. Using it to evade detection is out of scope — see AGENTS.md.

//! The trace-ages section and the cross-source statements as text (ADR 0061, ADR 0062).
//!
//! Their words are the desktop's locale files, read here as they are compiled in, so the fixed
//! strings ADR 0061 gives exist once and `cargo xtask check-locales` checks them: the heading, the
//! line forms and the ordinary causes. The core fills in only dates, times, durations, day counts,
//! counts, the edition and the reason.

use std::fmt::Write as _;

use rongroi_core::bundle::Bundle;
use rongroi_core::model::UnmeasuredReason;
use rongroi_core::view::{
    AnchorAgeState, AnchorName, AntivirusLine, AntivirusStatement, Comparison,
    CrossSourceStatement, Duration, DurationUnit, LineState, RecordsStatement, Relation,
    SessionEnd, SessionLine, SessionStart, SessionState, SessionStatement, SourceLineKind,
    TraceAge, TraceAgeState, TraceAges,
};

use crate::output::{Lang, reason};

const EN: &str = include_str!("../../../apps/desktop/src/locales/en/report.json");
const TH: &str = include_str!("../../../apps/desktop/src/locales/th/report.json");

/// The desktop's report strings in one language, with English beneath for a key not translated.
pub(crate) struct Words {
    lang: Lang,
    own: serde_json::Value,
    english: serde_json::Value,
}

impl Words {
    /// The strings for `lang`. A file that does not parse gives no strings rather than a panic; the
    /// tests below fail on it.
    pub(crate) fn new(lang: Lang) -> Self {
        let parse = |text: &str| serde_json::from_str(text).unwrap_or(serde_json::Value::Null);
        let own = match lang {
            Lang::En => parse(EN),
            Lang::Th => parse(TH),
        };
        Self {
            lang,
            own,
            english: parse(EN),
        }
    }

    /// The string at the dotted `key`, with each `{{name}}` in it replaced.
    pub(crate) fn get(&self, key: &str, values: &[(&str, &str)]) -> String {
        let find = |root: &serde_json::Value| {
            key.split('.')
                .try_fold(root, |node, part| node.get(part))
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        };
        let mut text = find(&self.own)
            .or_else(|| find(&self.english))
            .unwrap_or_default();
        for (name, value) in values {
            text = text.replace(&format!("{{{{{name}}}}}"), value);
        }
        text
    }

    /// "3 days", "1 day", "3 วัน".
    pub(crate) fn days(&self, days: i64) -> String {
        let count = days.to_string();
        let key = if days == 1 {
            "trace_ages.days_before_one"
        } else {
            "trace_ages.days_before_other"
        };
        self.get(key, &[("count", &count)])
    }

    fn reason(&self, why: UnmeasuredReason) -> &'static str {
        reason(self.lang, why)
    }

    /// "less than a minute", "1 hour", "25 hours", "3 วัน" (ADR 0062 section 7).
    fn duration(&self, duration: Duration) -> String {
        let unit = match duration.unit {
            DurationUnit::Minutes if duration.amount == 0 => {
                return self.get("session.duration.less_than_a_minute", &[]);
            }
            DurationUnit::Minutes => "minutes",
            DurationUnit::Hours => "hours",
            DurationUnit::Days => "days",
        };
        let plural = if duration.amount == 1 { "one" } else { "other" };
        self.get(
            &format!("session.duration.{unit}_{plural}"),
            &[("count", &duration.amount.to_string())],
        )
    }
}

/// The trace-ages section: its note, the anchors, each source's row with its ordinary retention, the
/// folded logs, and the ordinary causes once (ADR 0061).
pub(crate) fn section(ages: &TraceAges, bundle: &Bundle, lang: Lang) -> String {
    let words = Words::new(lang);
    let mut out = String::new();
    let _ = writeln!(
        out,
        "\n{} — {}",
        words.get("trace_ages.title", &[]),
        words.get("trace_ages.note", &[])
    );
    let _ = writeln!(out, "    {}:", words.get("trace_ages.anchors", &[]));
    for anchor in &ages.anchors {
        let kept = match &anchor.state {
            AnchorAgeState::Measured {
                kept: Some(kept), ..
            } => kept.to_string(),
            _ => String::new(),
        };
        let label = words.get(
            &format!("trace_ages.anchor.{}", anchor.anchor),
            &[("kept", &kept)],
        );
        let value = match &anchor.state {
            AnchorAgeState::Measured {
                on,
                days_before: Some(days),
                ..
            } => words.get(
                "trace_ages.on",
                &[("date", on), ("days", &words.days(*days))],
            ),
            // Later than the scan: the date is shown, and no day count is made up for it (ADR 0088).
            AnchorAgeState::Measured {
                on,
                days_before: None,
                ..
            } => words.get("trace_ages.on_after_scan", &[("date", on)]),
            AnchorAgeState::Unmeasured { reason } => not_read(&words, *reason),
        };
        let _ = writeln!(out, "    - {label}: {value}");
        let _ = writeln!(
            out,
            "      {}",
            words.get(&format!("trace_ages.resets.{}", anchor.anchor), &[])
        );
    }
    let _ = writeln!(out, "    {}:", words.get("trace_ages.sources", &[]));
    let mut previous: Option<&str> = None;
    for (index, row) in ages.rows.iter().enumerate() {
        let _ = writeln!(out, "    - {}", row_line(&words, row));
        index_beside(&mut out, &words, row);
        let last_of_collector = ages
            .rows
            .get(index + 1)
            .is_none_or(|next| next.collector != row.collector);
        if row.collector == "evtx"
            && last_of_collector
            && let Some(folded) = &ages.folded_logs
        {
            let _ = writeln!(
                out,
                "    - [evtx] {}",
                words.get(
                    "trace_ages.folded",
                    &[
                        ("logs", &folded.logs.to_string()),
                        ("withRecords", &folded.with_records.to_string()),
                        ("notRead", &folded.not_read.to_string()),
                    ]
                )
            );
        }
        if last_of_collector && previous != Some(row.collector.as_str()) {
            previous = Some(row.collector.as_str());
            if let Some(text) = bundle.age_text(&row.collector, lang_code(lang)) {
                let documented = if text.documented {
                    "trace_ages.documented"
                } else {
                    "trace_ages.not_documented"
                };
                let _ = writeln!(
                    out,
                    "      {} ({}; {}: {})",
                    text.retention,
                    words.get(documented, &[]),
                    words.get("trace_ages.references", &[]),
                    text.references.join(", ")
                );
            }
        }
    }
    let _ = writeln!(out, "    {}", words.get("trace_ages.causes_intro", &[]));
    for cause in CAUSES {
        let _ = writeln!(
            out,
            "      - {}",
            words.get(&format!("trace_ages.causes.{cause}"), &[])
        );
    }
    out
}

/// Each launch mode's index beside its oldest cache file, under the resource cache's row and never
/// compared (ADR 0062 section 4).
fn index_beside(out: &mut String, words: &Words, row: &TraceAge) {
    for beside in &row.index_beside {
        let line = match &beside.oldest_file_created_on {
            Some(oldest) => words.get(
                "trace_ages.index_beside",
                &[
                    ("variant", &beside.variant),
                    ("index", &beside.index_created_on),
                    ("oldest", oldest),
                ],
            ),
            // The folder holds no cache file, as against files the listing gave no time for.
            None if beside.cache_files == 0 => words.get(
                "trace_ages.index_beside_empty",
                &[
                    ("variant", &beside.variant),
                    ("index", &beside.index_created_on),
                ],
            ),
            None => words.get(
                "trace_ages.index_beside_no_file",
                &[
                    ("variant", &beside.variant),
                    ("index", &beside.index_created_on),
                ],
            ),
        };
        let _ = writeln!(out, "      {line}");
    }
}

/// The ordinary causes under the trace-ages section, in ADR 0061's order, then the four ADR 0062
/// section 7 adds for the resource cache index beside its oldest file.
const CAUSES: [&str; 11] = [
    "reinstall",
    "cleanup",
    "log_size",
    "prefetch_off",
    "fivem_reinstalled",
    "moved",
    "clock",
    "index_rebuilt",
    "clear_cache",
    "copied_cache",
    "reinstall_kept_cache",
];

/// The ordinary causes under the statement, in the ADR's order.
const STATEMENT_CAUSES: [&str; 7] = [
    "reinstall",
    "cleanup",
    "prefetch_off",
    "fivem_reinstalled",
    "other_name",
    "windows_removes",
    "clock",
];

fn lang_code(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "en",
        Lang::Th => "th",
    }
}

/// `not_admin` is "not known", never "empty"; `source_absent` and `source_empty` keep their own
/// words, since the place was looked at; every other reason is "not read" and the report's word.
pub(crate) fn not_read(words: &Words, why: UnmeasuredReason) -> String {
    match why {
        UnmeasuredReason::NotAdmin => words.get("trace_ages.not_admin", &[]),
        UnmeasuredReason::SourceAbsent | UnmeasuredReason::SourceEmpty => {
            words.reason(why).to_owned()
        }
        _ => words.get("trace_ages.not_read", &[("reason", words.reason(why))]),
    }
}

fn row_line(words: &Words, row: &TraceAge) -> String {
    let mut name = format!("[{}", row.collector);
    if let Some(place) = &row.place {
        let _ = write!(
            name,
            " {}",
            words.get(&format!("trace_ages.place.{place}"), &[])
        );
    }
    if let Some(subject) = &row.subject {
        let _ = write!(name, " {subject}");
    }
    name.push(']');
    match &row.state {
        TraceAgeState::Unmeasured { reason } => format!("{name} {}", not_read(words, *reason)),
        TraceAgeState::Measured {
            oldest,
            days_before,
            count,
            extra,
        } => {
            let mut parts = Vec::new();
            match (oldest, days_before) {
                (Some(at), Some(days)) => parts.push(words.get(
                    "trace_ages.oldest",
                    &[("at", at), ("days", &words.days(*days))],
                )),
                // Later than the scan: the time is shown, and no day count is made up for it.
                (Some(at), None) => {
                    parts.push(words.get("trace_ages.oldest_after_scan", &[("at", at)]));
                }
                _ => parts.push(words.get("trace_ages.holds_nothing", &[])),
            }
            let count_key = match row.place.as_deref() {
                Some("enhanced_server_cache") => "enhanced_server_cache",
                _ => row.collector.as_str(),
            };
            parts.push(words.get(
                &format!("trace_ages.count.{count_key}"),
                &[("count", &count.to_string())],
            ));
            for (field, value) in extra {
                let value = value
                    .as_str()
                    .map_or_else(|| value.to_string(), str::to_owned);
                parts.push(words.get(&format!("trace_ages.extra.{field}"), &[("value", &value)]));
            }
            format!("{name} {}", parts.join(", "))
        }
    }
}

/// The cross-source statements: ADR 0061's, then each edition's session statement (ADR 0062).
pub(crate) fn statement(statements: &[CrossSourceStatement], lang: Lang) -> String {
    let words = Words::new(lang);
    let mut out = String::new();
    for statement in statements {
        match statement {
            CrossSourceStatement::FivemAndRecords(statement) => {
                records_statement(&mut out, &words, statement);
            }
            CrossSourceStatement::Session(statement) => {
                session_statement(&mut out, &words, statement);
            }
            CrossSourceStatement::Antivirus(statement) => {
                antivirus_statement(&mut out, &words, statement);
            }
        }
    }
    out
}

/// ADR 0061's statement: its heading, `FiveM`'s line, one line per record, and the ordinary causes,
/// always in full (ADR 0061 section 3).
fn records_statement(out: &mut String, words: &Words, statement: &RecordsStatement) {
    let _ = writeln!(out, "\n{}", words.get("cross_source.title", &[]));
    let fivem = &statement.fivem;
    let mut first = if fivem.editions.is_empty() {
        words.get("cross_source.absent", &[])
    } else {
        let editions: Vec<String> = fivem
            .editions
            .iter()
            .map(|edition| words.get(&format!("cross_source.edition.{edition}"), &[]))
            .collect();
        words.get(
            "cross_source.present",
            &[("editions", &editions.join(", "))],
        )
    };
    if let (Some(date), Some(days)) = (&fivem.folders_written, fivem.folders_days_before) {
        first.push(' ');
        first.push_str(&words.get(
            "cross_source.folders_written",
            &[("date", date), ("days", &words.days(days))],
        ));
    }
    if let (true, Some(date)) = (fivem.server_folders > 0, &fivem.servers_written) {
        first.push(' ');
        first.push_str(&words.get(
            "cross_source.servers",
            &[("count", &fivem.server_folders.to_string()), ("date", date)],
        ));
    }
    let _ = writeln!(out, "    {}: {first}", words.get("cross_source.fivem", &[]));
    let mut named = false;
    for source in &statement.sources {
        let line = match &source.line {
            SourceLineKind::Selected { entries, latest } => words.get(
                "cross_source.selected",
                &[("count", &entries.to_string()), ("date", latest)],
            ),
            SourceLineKind::NoEntry {
                entries,
                oldest,
                days_before,
            } => {
                // The names once, on the first line that needs them; "those names" after.
                let key = if named {
                    "cross_source.no_entry"
                } else {
                    "cross_source.no_entry_named"
                };
                named = true;
                words.get(
                    key,
                    &[
                        ("count", &entries.to_string()),
                        ("date", oldest),
                        ("days", &words.days(*days_before)),
                    ],
                )
            }
            SourceLineKind::CouldNotShow { .. } => words.get("cross_source.could_not_show", &[]),
            SourceLineKind::NotRead {
                reason: UnmeasuredReason::NotAdmin,
            } => words.get("cross_source.not_read_admin", &[]),
            SourceLineKind::NotRead { reason } => words.get(
                "cross_source.not_read",
                &[("reason", words.reason(*reason))],
            ),
            SourceLineKind::SwitchedOff => words.get("cross_source.switched_off", &[]),
        };
        let _ = writeln!(
            out,
            "    {}: {line}",
            words.get(&format!("cross_source.source.{}", source.collector), &[])
        );
    }
    let _ = writeln!(out, "    {}", words.get("cross_source.causes_intro", &[]));
    for cause in STATEMENT_CAUSES {
        let _ = writeln!(
            out,
            "      - {}",
            words.get(&format!("cross_source.causes.{cause}"), &[])
        );
    }
}

fn anchor_name(words: &Words, name: AnchorName) -> String {
    let key = match name {
        AnchorName::FivemExe => "fivem_exe",
        AnchorName::GtaProcess => "gta_process",
    };
    words.get(&format!("session.anchor_name.{key}"), &[])
}

/// The session's own line: where the start and the end came from, and how long ago it was.
fn session_line(
    words: &Words,
    start: &SessionStart,
    end: &SessionEnd,
    before_scan: Option<Duration>,
) -> String {
    let mut parts = Vec::new();
    match start {
        SessionStart::Process { at, name } => parts.push(words.get(
            "session.start.process",
            &[("at", at), ("name", &anchor_name(words, *name))],
        )),
        SessionStart::Prefetch { at, name } => parts.push(words.get(
            "session.start.prefetch",
            &[("at", at), ("name", &anchor_name(words, *name))],
        )),
        SessionStart::SwitchedOff => parts.push(words.get("session.start.switched_off", &[])),
        SessionStart::NotRead { reason } => parts.push(words.get(
            "session.start.not_read",
            &[("reason", words.reason(*reason))],
        )),
        SessionStart::NotRecorded => parts.push(words.get("session.start.not_recorded", &[])),
    }
    match end {
        // "Still running since T" already says it.
        SessionEnd::StillRunning if matches!(start, SessionStart::Process { .. }) => {}
        SessionEnd::StillRunning => parts.push(words.get("session.end.still_running", &[])),
        SessionEnd::Bam { at } => parts.push(words.get("session.end.bam", &[("at", at)])),
        SessionEnd::NotRecorded => parts.push(words.get("session.end.not_recorded", &[])),
        SessionEnd::NotRead { reason } => {
            parts.push(words.get("session.end.not_read", &[("reason", words.reason(*reason))]));
        }
    }
    if let Some(duration) = before_scan {
        parts.push(words.get(
            "session.before_scan",
            &[("duration", &words.duration(duration))],
        ));
    }
    parts.join("; ")
}

/// One comparison in the words of `group` (`created`, `written` or `latest_log_write`).
fn comparison(words: &Words, group: &str, comparison: Comparison) -> String {
    let relation = match comparison.relation {
        Relation::BeforeStart => "before_start",
        Relation::AfterStart => "after_start",
        Relation::BeforeEnd => "before_end",
        Relation::NearEnd => "near_end",
        Relation::AfterEnd => "after_end",
    };
    words.get(
        &format!("session.{group}.{relation}"),
        &[("duration", &words.duration(comparison.duration))],
    )
}

/// A source's label and line.
fn session_source_line(words: &Words, line: &SessionLine) -> (String, String) {
    let source = words.get(&format!("session.source.{}", line.source), &[]);
    let label = match &line.variant {
        Some(variant) => words.get(
            "session.variant",
            &[("source", &source), ("variant", variant)],
        ),
        None => source,
    };
    let text = match &line.state {
        LineState::Compared { created, written } => {
            let mut parts = Vec::new();
            if let Some(created) = created {
                parts.push(comparison(words, "created", *created));
            }
            // Enhanced's log folder names what it compares: the folder's latest log write, which a
            // reader must not take for the launcher log's alone (ADR 0062, "As built").
            let group = if line.source == "enhanced_logs" {
                "latest_log_write"
            } else {
                "written"
            };
            parts.push(comparison(words, group, *written));
            parts.join("; ")
        }
        LineState::NotThere => words.get("session.not_there", &[]),
        LineState::NoFile => words.get("session.no_file", &[]),
        LineState::NotListed => words.get("session.not_listed", &[]),
        LineState::NotRead { reason } => {
            words.get("session.not_read", &[("reason", words.reason(*reason))])
        }
    };
    (label, text)
}

/// The reason "not known" gives: one, or Prefetch's and BAM's when they differ.
fn not_known_reason(words: &Words, prefetch: UnmeasuredReason, bam: UnmeasuredReason) -> String {
    if prefetch == bam {
        words.reason(prefetch).to_owned()
    } else {
        format!("{}; {}", words.reason(prefetch), words.reason(bam))
    }
}

/// One edition's session statement: its heading, the session's line, one line per source, the margin,
/// and the ordinary causes in full (ADR 0062 section 7, as amended).
fn session_statement(out: &mut String, words: &Words, statement: &SessionStatement) {
    let edition = words.get(&format!("session.edition.{}", statement.edition), &[]);
    let _ = writeln!(
        out,
        "\n{}",
        words.get("session.title", &[("edition", &edition)])
    );
    match &statement.state {
        SessionState::NotKnown { prefetch, bam } => {
            let _ = writeln!(
                out,
                "    {}",
                words.get(
                    "session.not_known",
                    &[("reason", &not_known_reason(words, *prefetch, *bam))]
                )
            );
        }
        SessionState::Known {
            start,
            end,
            before_scan,
            lines,
            causes,
        } => {
            let _ = writeln!(
                out,
                "    {}: {}",
                words.get("session.session", &[]),
                session_line(words, start, end, *before_scan)
            );
            for line in lines {
                let (label, text) = session_source_line(words, line);
                let _ = writeln!(out, "    {label}: {text}");
            }
            // The margin is said where it was applied: against a recorded start, and against the end.
            if matches!(
                start,
                SessionStart::Process { .. } | SessionStart::Prefetch { .. }
            ) {
                let _ = writeln!(out, "    {}", words.get("session.margin", &[]));
            }
            if causes.iter().any(|cause| cause == "ended_abruptly") {
                let _ = writeln!(out, "    {}", words.get("session.margin_end", &[]));
            }
            let _ = writeln!(out, "    {}", words.get("session.causes_intro", &[]));
            for cause in causes {
                let _ = writeln!(
                    out,
                    "      - {}",
                    words.get(&format!("session.causes.{cause}"), &[])
                );
            }
        }
    }
}

/// One product's state words. A value outside the four the ADR names keeps its number and is not
/// guessed at (ADR 0090 section 2).
fn antivirus_state(words: &Words, line: &AntivirusLine) -> String {
    match line.state.as_str() {
        "on" | "off" | "snoozed" | "expired" => {
            words.get(&format!("antivirus.state.{}", line.state), &[])
        }
        _ => {
            let value = line
                .state_value
                .map_or_else(|| line.state.clone(), |value| value.to_string());
            words.get("antivirus.state.other", &[("value", &value)])
        }
    }
}

/// The words the CLI already uses for a signature, or the raw value when this build has no key for
/// it: a value it does not name is still shown, never dropped.
fn signature_text(words: &Words, signature: &str) -> String {
    let text = words.get(&format!("game.file.signature.{signature}"), &[]);
    if text.is_empty() {
        without_controls(signature)
    } else {
        text
    }
}

/// A value from a product's own name or file, with every control character replaced by U+FFFD: a
/// newline or an escape sequence there could forge a line or drive the terminal it is printed to.
fn without_controls(value: &str) -> String {
    value
        .chars()
        .map(|c| if c.is_control() { '\u{FFFD}' } else { c })
        .collect()
}

/// The antivirus statement (ADR 0090 section 5): its title, one line per product with its state and
/// what was read of its file, then "lists none" or why the list could not be read, and the caveat.
fn antivirus_statement(out: &mut String, words: &Words, statement: &AntivirusStatement) {
    let _ = writeln!(out, "\n{}", words.get("antivirus.title", &[]));
    for product in &statement.products {
        let name = without_controls(&product.display_name);
        let _ = writeln!(out, "  - {name}: {}", antivirus_state(words, product));
        if let Some(signature) = &product.signature {
            let _ = writeln!(out, "    {}", signature_text(words, signature));
        }
        if let Some(signer) = &product.signer {
            let signer = without_controls(signer);
            let _ = writeln!(
                out,
                "    {}",
                words.get("game.file.signer", &[("signer", &signer)])
            );
        }
        if let Some(reason) = &product.file_unread {
            let reason = without_controls(reason);
            let _ = writeln!(
                out,
                "    {}",
                words.get("antivirus.file_unread", &[("reason", &reason)])
            );
        }
    }
    if statement.products.is_empty() {
        match statement.not_read {
            Some(reason) => {
                let _ = writeln!(
                    out,
                    "    {}",
                    words.get("antivirus.not_read", &[("reason", words.reason(reason))])
                );
            }
            None => {
                let _ = writeln!(out, "    {}", words.get("antivirus.none", &[]));
            }
        }
    }
    let _ = writeln!(out, "    {}", words.get("antivirus.caveat", &[]));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The keys of the session statement and the index beside its oldest file (ADR 0062).
    fn session_keys() -> Vec<String> {
        let mut keys: Vec<String> = [
            "trace_ages.index_beside",
            "trace_ages.index_beside_no_file",
            "trace_ages.index_beside_empty",
            "session.title",
            "session.session",
            "session.start.process",
            "session.start.prefetch",
            "session.start.switched_off",
            "session.start.not_read",
            "session.start.not_recorded",
            "session.end.still_running",
            "session.end.bam",
            "session.end.not_recorded",
            "session.end.not_read",
            "session.before_scan",
            "session.duration.less_than_a_minute",
            "session.duration.minutes_one",
            "session.duration.minutes_other",
            "session.duration.hours_one",
            "session.duration.hours_other",
            "session.duration.days_one",
            "session.duration.days_other",
            "session.variant",
            "session.not_there",
            "session.no_file",
            "session.not_listed",
            "session.not_read",
            "session.margin",
            "session.margin_end",
            "session.not_known",
            "session.causes_intro",
            "session.edition.legacy",
            "session.edition.enhanced",
            "session.anchor_name.fivem_exe",
            "session.anchor_name.gta_process",
        ]
        .map(str::to_owned)
        .to_vec();
        for cause in [
            "standing_still",
            "ended_abruptly",
            "removes_logs",
            "other_folder",
            "other_account",
            "opened_closed",
            "launchers",
            "prefetch_off",
            "clock",
            "cleanup",
        ] {
            keys.push(format!("session.causes.{cause}"));
        }
        for source in [
            "legacy_logs",
            "legacy_cache",
            "legacy_resource_index",
            "enhanced_logs",
        ] {
            keys.push(format!("session.source.{source}"));
        }
        for relation in ["after_start", "before_start"] {
            keys.push(format!("session.created.{relation}"));
            keys.push(format!("session.written.{relation}"));
        }
        for relation in [
            "after_start",
            "before_start",
            "before_end",
            "near_end",
            "after_end",
        ] {
            keys.push(format!("session.latest_log_write.{relation}"));
        }
        keys
    }

    /// Every key this file asks for is in both locale files, so neither language prints an empty
    /// line; and the English heading and first cause are the ADR's words.
    #[test]
    fn every_key_this_text_uses_is_in_both_languages() {
        let mut keys: Vec<String> = [
            "trace_ages.title",
            "trace_ages.note",
            "trace_ages.anchors",
            "trace_ages.sources",
            "trace_ages.on",
            "trace_ages.on_after_scan",
            "trace_ages.days_before_one",
            "trace_ages.days_before_other",
            "trace_ages.oldest",
            "trace_ages.oldest_after_scan",
            "trace_ages.holds_nothing",
            "trace_ages.not_admin",
            "trace_ages.not_read",
            "trace_ages.documented",
            "trace_ages.not_documented",
            "trace_ages.references",
            "trace_ages.folded",
            "trace_ages.causes_intro",
            "cross_source.title",
            "cross_source.fivem",
            "cross_source.present",
            "cross_source.absent",
            "cross_source.folders_written",
            "cross_source.servers",
            "cross_source.selected",
            "cross_source.no_entry_named",
            "cross_source.no_entry",
            "cross_source.could_not_show",
            "cross_source.not_read_admin",
            "cross_source.not_read",
            "cross_source.switched_off",
            "cross_source.causes_intro",
            "antivirus.title",
            "antivirus.state.on",
            "antivirus.state.off",
            "antivirus.state.snoozed",
            "antivirus.state.expired",
            "antivirus.state.other",
            "antivirus.file_unread",
            "antivirus.none",
            "antivirus.not_read",
            "antivirus.caveat",
            "game.file.signature.valid",
            "game.file.signature.invalid",
            "game.file.signature.no_embedded_signature",
            "game.file.signature.unverifiable_offline",
            "game.file.signer",
        ]
        .map(str::to_owned)
        .to_vec();
        for cause in CAUSES {
            keys.push(format!("trace_ages.causes.{cause}"));
        }
        for cause in STATEMENT_CAUSES {
            keys.push(format!("cross_source.causes.{cause}"));
        }
        keys.extend(session_keys());
        for anchor in [
            "boot_time",
            "install_date",
            "setup_earliest_install",
            "usn_journal_created",
            "system_drive_root_created",
            "recycle_bin_created",
            "fivem_legacy_program_folder_created",
            "fivem_legacy_app_folder_created",
            "fivem_enhanced_program_folder_created",
        ] {
            keys.push(format!("trace_ages.anchor.{anchor}"));
            keys.push(format!("trace_ages.resets.{anchor}"));
        }
        for lang in [Lang::En, Lang::Th] {
            let words = Words::new(lang);
            for key in &keys {
                let find = key
                    .split('.')
                    .try_fold(&words.own, |node, part| node.get(part))
                    .and_then(serde_json::Value::as_str);
                assert!(find.is_some_and(|text| !text.is_empty()), "{lang:?}: {key}");
            }
        }
        let english = Words::new(Lang::En);
        assert_eq!(
            english.get("cross_source.title", &[]),
            "FiveM on this PC, beside Windows' records of programs that ran"
        );
        assert_eq!(english.days(1), "1 day");
        assert_eq!(english.days(48), "48 days");
        assert_eq!(Words::new(Lang::Th).days(48), "48 วัน");
    }

    /// A row whose oldest time is after the scan keeps that time, says it is later than the scan, and
    /// shows no day count: a negative count would read as a real number of days (ADR 0061).
    #[test]
    fn a_row_whose_oldest_time_is_after_the_scan_shows_the_time_and_no_day_count() {
        let row = TraceAge {
            collector: "prefetch".to_owned(),
            place: None,
            subject: None,
            state: TraceAgeState::Measured {
                oldest: Some("2026-01-11T06:00:00Z".to_owned()),
                days_before: None,
                count: 2,
                extra: std::collections::BTreeMap::new(),
            },
            index_beside: Vec::new(),
        };
        let line = row_line(&Words::new(Lang::En), &row);
        assert!(
            line.contains("oldest 2026-01-11T06:00:00Z, later than this scan's own time"),
            "{line}"
        );
        // The date has hyphens of its own; the rest of the line must hold no "-" then a digit.
        let without_date = line.replace("2026-01-11T06:00:00Z", "");
        assert!(
            without_date
                .as_bytes()
                .windows(2)
                .all(|pair| !(pair[0] == b'-' && pair[1].is_ascii_digit())),
            "{line}"
        );
    }

    /// An anchor dated after the scan prints its date in the later-than-the-scan words, and no day
    /// count beside it (ADR 0088).
    #[test]
    fn an_anchor_dated_after_the_scan_prints_its_date_and_no_day_count() {
        use rongroi_core::view::AnchorAge;
        let ages = TraceAges {
            anchors: vec![AnchorAge {
                anchor: "install_date".to_owned(),
                state: AnchorAgeState::Measured {
                    on: "2026-01-12".to_owned(),
                    days_before: None,
                    source: Some("HKLM".to_owned()),
                    kept: None,
                },
            }],
            rows: Vec::new(),
            folded_logs: None,
        };
        let bundle = Bundle::embedded().unwrap();
        let text = section(&ages, &bundle, Lang::En);
        let line = text
            .lines()
            .find(|line| line.contains("2026-01-12"))
            .unwrap_or_else(|| panic!("no anchor line in\n{text}"));
        assert!(
            line.ends_with(": 2026-01-12, later than this scan's own date"),
            "{line}"
        );
        assert!(!line.contains("day"), "{line}");
    }

    fn render_fixture(host: &str, mode: rongroi_core::model::Mode, lang: Lang) -> String {
        use rongroi_collectors::scan::{self, ScanContext};
        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/hosts")
            .join(host);
        let host = rongroi_host::FixtureHost::load(&dir).unwrap();
        let bundle = Bundle::embedded().unwrap();
        let report = scan::run(
            &host,
            &bundle,
            ScanContext {
                provenance: rongroi_core::provenance::Provenance::from_parts(
                    None,
                    "0.0.0-test",
                    None,
                    None,
                ),
                generated_at: "2026-01-01T00:00:00Z".to_owned(),
                self_identity: rongroi_core::engine::SelfIdentity::default(),
                tier: rongroi_core::model::ScanTier::Standard,
            },
        );
        crate::output::render(&rongroi_core::view::for_mode(&report, mode), &bundle, lang)
    }

    /// The statement and the section as a screenshare viewer reads them, in both languages: the
    /// statement's line forms and causes, an anchor with its reset, a row with its retention text.
    #[test]
    fn the_section_and_the_statement_read_as_the_adr_writes_them() {
        use rongroi_core::model::Mode;
        let text = render_fixture("trace-ages-elevated", Mode::Ss, Lang::En);
        for expected in [
            "FiveM on this PC, beside Windows' records of programs that ran",
            "    FiveM: FiveM.exe is present (Legacy). FiveM's own folders were last written 2025-12-30 (1 day before this scan).",
            "    Prefetch: no entry for FiveM.exe, GTA5.exe, GTA5_Enhanced.exe, PlayGTAV.exe or FiveM_b…_GTAProcess.exe. It holds 1 entries; the oldest is from 2016-01-12",
            "    BAM: not read — Windows refused to open this. Whether it holds an entry is not known.",
            "    PCA: 1 entries for those names; the latest is from 2025-12-20.",
            "      - a clock that was changed, so that times from different sources are not on the same clock",
            "How far back the traces reach — How far back each source reaches on this PC",
            "    - Windows installed or last feature-upgraded (InstallDate): 2025-10-21, 72 days before this scan",
            "      Reset by a feature upgrade, a reset or a reinstall",
            "    - Earliest installation date Windows Setup kept (2 kept; not documented by Microsoft): 2018-03-02",
            "(documented; Rests on: https://learn.microsoft.com/",
            "    - [bam] not read — Windows refused to open this",
        ] {
            assert!(text.contains(expected), "missing {expected:?} in\n{text}");
        }
        let limited = render_fixture("trace-ages-limited", Mode::Ss, Lang::Th);
        assert!(
            limited.contains("    - [prefetch] อ่านไม่ได้เพราะไม่มีสิทธิ์ผู้ดูแลระบบ — ไม่รู้"),
            "{limited}"
        );
        assert!(!limited.contains("FiveM ในเครื่องนี้ เทียบกับบันทึก"), "{limited}");
    }

    /// The session statement as a screenshare viewer reads it, in both languages, from the synthetic
    /// hosts (ADR 0062 section 7, as amended): each line form, the margin, the end
    /// comparison with its cause, "still running", "not known" and Prefetch switched off — and the
    /// index beside its oldest file under the trace ages row. No path, file, user or server name.
    #[test]
    fn the_session_statement_reads_as_the_adr_writes_it() {
        use rongroi_core::model::Mode;
        let elevated = render_fixture("session-elevated", Mode::Ss, Lang::En);
        for expected in [
            "FiveM for GTA V Legacy: its last session, beside its own folders",
            "    Session: began 2025-12-31T20:00:00Z (Prefetch, FiveM.exe); ended 2025-12-31T21:30:00Z (BAM); 2 hours before this scan",
            "    Logs: last created less than a minute after the session began; last written 1 hour after the session began",
            "    Cache: last written 36 hours before the session began",
            "    Resource cache index (default): last written less than a minute after the session began",
            "    Resource cache index (priv): not read: the folder could not be listed",
            "    Resource cache index (fxdk): the folder holds no file",
            "    A time more than 10 minutes before the session began is shown as before it; any later time as after it.",
            "      - a player standing still, or playing on with nothing new to write: FiveM writes its folders when something happens, not on a clock",
            "FiveM for GTA V Enhanced: its last session, beside its own folders",
            "    Logs: last created 1 minute after the session began; the folder's latest log write was 40 minutes before the session ended",
            "      - a player standing still, or playing on with nothing new to write: FiveM writes its folders when something happens, not on a clock\n      - FiveM ended by Task Manager, a crash or a shutdown",
            "      Resource cache index (default): index folder created 2025-12-20; oldest cache file created 2025-10-01",
            "      Resource cache index (fxdk): index folder created 2025-11-01; the cache holds no cache file",
            "      - FiveM rebuilding or replacing its resource cache index (whether and when it does is not established)",
        ] {
            assert!(
                elevated.contains(expected),
                "missing {expected:?} in\n{elevated}"
            );
        }
        // The per-server cache is not compared (owner decision 12 of 2026-10-02), so no statement has
        // a join line or a join cause; Legacy's has no end cause; no time carries a fraction.
        for absent in [
            "Server cache:",
            "written when a server is joined",
            "without joining a server",
        ] {
            assert!(!elevated.contains(absent), "{absent} in\n{elevated}");
        }
        let legacy = &elevated[elevated
            .find("FiveM for GTA V Legacy: its last session")
            .unwrap()
            ..elevated
                .find("FiveM for GTA V Enhanced: its last session")
                .unwrap()];
        assert!(!legacy.contains("Task Manager"), "{legacy}");
        // BAM's time carries a fraction of a second in the report (the timeline shows it); the
        // statement prints it to the second.
        assert!(!legacy.contains(".2231407"), "{legacy}");
        for withheld in [
            "fixtureuser",
            "CitizenFX_log",
            "launcher_a",
            "index_a",
            r"\Device",
        ] {
            assert!(!elevated.contains(withheld), "{withheld}");
        }

        let thai = render_fixture("session-elevated", Mode::Ss, Lang::Th);
        for expected in [
            "FiveM for GTA V Legacy: เซสชันล่าสุด เทียบกับโฟลเดอร์ของ FiveM เอง",
            "    เซสชัน: เริ่ม 2025-12-31T20:00:00Z (Prefetch, FiveM.exe); จบ 2025-12-31T21:30:00Z (BAM); 2 ชั่วโมงก่อนสแกน",
            "    Cache: เขียนล่าสุด 36 ชั่วโมง ก่อนเซสชันเริ่ม",
            "    ดัชนีของ resource cache (priv): อ่านไม่ได้: เปิดดูรายการในโฟลเดอร์ไม่ได้",
            "    Log: สร้างไฟล์ล่าสุด 1 นาที หลังเซสชันเริ่ม; log ในโฟลเดอร์ถูกเขียนล่าสุด 40 นาที ก่อนเซสชันจบ",
            "      ดัชนีของ resource cache (fxdk): โฟลเดอร์ดัชนีสร้างเมื่อ 2025-11-01 cache นี้ไม่มีไฟล์ cache",
            "เวลาที่อยู่ก่อนเซสชันเริ่มเกิน 10 นาทีแสดงเป็นก่อนเซสชันเริ่ม เวลาหลังจากนั้นแสดงเป็นหลังเซสชันเริ่ม",
            "      - ผู้เล่นยืนนิ่ง หรือเล่นต่อโดยไม่มีอะไรใหม่ให้เขียน: FiveM เขียนโฟลเดอร์ของตัวเองเมื่อมีเหตุการณ์ ไม่ได้เขียนตามเวลา",
        ] {
            assert!(thai.contains(expected), "missing {expected:?} in\n{thai}");
        }

        let running = render_fixture("session-limited-running", Mode::Ss, Lang::En);
        for expected in [
            "    Session: still running since 2025-12-31T23:40:00Z (a running process, FiveM.exe)\n",
            "    Cache: last written 17 minutes after the session began",
            "FiveM for GTA V Enhanced: its last session, beside its own folders\n    When FiveM last ran is not known: Prefetch and BAM were not read (",
        ] {
            assert!(
                running.contains(expected),
                "missing {expected:?} in\n{running}"
            );
        }

        let not_known = render_fixture("session-not-known", Mode::Ss, Lang::Th);
        assert!(
            not_known.contains("    ไม่รู้ว่า FiveM รันครั้งล่าสุดเมื่อไร เพราะอ่าน Prefetch และ BAM ไม่ได้ ("),
            "{not_known}"
        );
        assert!(!not_known.contains("Enhanced: เซสชันล่าสุด"), "{not_known}");

        let off = render_fixture("session-prefetch-off", Mode::Ss, Lang::En);
        for expected in [
            "    Session: Prefetch is switched off on this PC, so when this run began is not recorded; ended 2025-12-31T22:00:00Z (BAM); 2 hours before this scan",
            "    Logs: the folder's latest log write was 13 hours before the session ended",
            "    The folder's latest log write is also shown as before the end when it is more than 10 minutes before the session ended.",
        ] {
            assert!(off.contains(expected), "missing {expected:?} in\n{off}");
        }
        assert!(!off.contains("any later time as after it"), "{off}");
    }

    /// The antivirus statement as a reader gets it (ADR 0090 section 5): the title, each product with
    /// its state and what was read of its file, an unnamed state with its number, and the caveat.
    #[test]
    fn the_antivirus_statement_lists_each_product_with_its_state_and_file() {
        let cross = CrossSourceStatement::Antivirus(AntivirusStatement {
            products: vec![
                AntivirusLine {
                    display_name: "Antivirus Microsoft Defender".to_owned(),
                    state: "on".to_owned(),
                    state_value: None,
                    signature: Some("valid".to_owned()),
                    signer: Some("Microsoft Windows".to_owned()),
                    file_unread: Some("budget_spent".to_owned()),
                },
                AntivirusLine {
                    display_name: "Example Antivirus".to_owned(),
                    state: "other".to_owned(),
                    state_value: Some(7),
                    signature: None,
                    signer: None,
                    file_unread: None,
                },
            ],
            not_read: None,
        });
        let text = statement(std::slice::from_ref(&cross), Lang::En);
        for expected in [
            "Antivirus products Windows Security Center lists",
            "  - Antivirus Microsoft Defender: reports itself on",
            "    Embedded signature: verifies",
            "    Signer: Microsoft Windows",
            "    its file was not read (budget_spent)",
            "  - Example Antivirus: reports a state this program does not name (7)",
            "A product listed here is what is registered with Windows, not proof that it scans.",
        ] {
            assert!(text.contains(expected), "missing {expected:?} in\n{text}");
        }
        assert!(
            !text.contains("Security Center lists no antivirus product."),
            "{text}"
        );

        let thai = statement(&[cross], Lang::Th);
        for expected in [
            "โปรแกรมแอนตี้ไวรัสที่ Windows Security Center ระบุ",
            "  - Antivirus Microsoft Defender: รายงานว่าเปิดอยู่",
            "    ลายเซ็นในไฟล์: ตรวจผ่าน",
            "    ผู้เซ็น: Microsoft Windows",
            "    ไม่ได้อ่านไฟล์ของโปรแกรมนี้ (budget_spent)",
            "  - Example Antivirus: รายงานสถานะที่โปรแกรมนี้ไม่รู้จัก (7)",
            "โปรแกรมในรายการนี้คือสิ่งที่ลงทะเบียนกับ Windows ไว้ ไม่ใช่หลักฐานว่ามันสแกนอยู่จริง",
        ] {
            assert!(thai.contains(expected), "missing {expected:?} in\n{thai}");
        }
    }

    /// A list that was read and held no product says Security Center lists none, not that it could not
    /// be read.
    #[test]
    fn an_antivirus_list_with_no_product_says_security_center_lists_none() {
        let cross = CrossSourceStatement::Antivirus(AntivirusStatement {
            products: Vec::new(),
            not_read: None,
        });
        let text = statement(&[cross], Lang::En);
        assert!(
            text.contains("    Security Center lists no antivirus product."),
            "{text}"
        );
        assert!(
            text.contains(
                "A product listed here is what is registered with Windows, not proof that it scans."
            ),
            "{text}"
        );
        assert!(!text.contains("The list could not be read:"), "{text}");
    }

    /// A list that could not be read states the reason in the same words the other statements use.
    #[test]
    fn an_antivirus_list_that_could_not_be_read_states_the_reason() {
        for (reason, expected) in [
            (
                UnmeasuredReason::ReadFailed,
                "The list could not be read: this could not be read.",
            ),
            (
                UnmeasuredReason::NotAdmin,
                "The list could not be read: Windows would not show this without administrator rights.",
            ),
        ] {
            let cross = CrossSourceStatement::Antivirus(AntivirusStatement {
                products: Vec::new(),
                not_read: Some(reason),
            });
            let text = statement(&[cross], Lang::En);
            assert!(text.contains(expected), "missing {expected:?} in\n{text}");
            assert!(
                !text.contains("Security Center lists no antivirus product."),
                "{text}"
            );
            assert!(
                text.contains(
                    "A product listed here is what is registered with Windows, not proof that it scans."
                ),
                "{text}"
            );
        }
    }
}
