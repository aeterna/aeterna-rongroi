// SPDX-FileCopyrightText: 2026 aeterna-rongroi contributors
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of aeterna-rongroi, a cheat-detection tool. Using it to evade detection is out of scope — see AGENTS.md.

//! What the CLI writes to standard output and what it writes to standard error, run as a real
//! process. Standard output is the report and nothing else, so that `--json > report.json` holds JSON
//! and the questions a player has to answer still reach the player.

// The helpers below are test code; clippy.toml's `allow-expect-in-tests` reaches only `#[test]` functions.
#![allow(clippy::expect_used)]

use std::io::Write;
use std::process::{Command, Output, Stdio};

/// Runs the CLI with `args`, feeding it `input` on standard input.
fn run(args: &[&str], input: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_aeterna-rongroi-cli"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the CLI starts");
    child
        .stdin
        .take()
        .expect("stdin is piped")
        .write_all(input.as_bytes())
        .expect("input is written");
    child.wait_with_output().expect("the CLI exits")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).expect("output is UTF-8")
}

#[test]
fn the_consent_question_goes_to_standard_error_and_the_json_to_standard_output() {
    let output = run(&["scan", "--mode", "ss", "--json"], "y\n");
    assert!(output.status.success(), "{}", text(&output.stderr));
    let stderr = text(&output.stderr);
    assert!(
        stderr.contains("SS mode") && stderr.contains("[y/N]"),
        "{stderr}"
    );
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("standard output is only the JSON report");
    assert_eq!(report["mode"], "ss");
}

#[test]
fn refusing_writes_nothing_to_standard_output() {
    let output = run(&["scan", "--mode", "ss", "--json"], "n\n");
    assert!(output.status.success());
    assert!(output.stdout.is_empty(), "{}", text(&output.stdout));
    assert!(text(&output.stderr).contains("Scan cancelled. Nothing was read."));
}

/// A pipe gets the plain text alone: no colour, none of the terminal view's marks, and no progress line
/// (ADR 0100 decisions 1 and 4).
#[test]
fn a_pipe_gets_plain_text_and_no_progress() {
    for lang in ["en", "th"] {
        let output = run(&["scan", "--lang", lang], "");
        assert!(output.status.success(), "{}", text(&output.stderr));
        let stdout = text(&output.stdout);
        assert!(!stdout.contains(['\x1b', '━']), "{stdout}");
        // The game-window section has always used the square; only the styled view puts it before a state.
        assert!(!stdout.contains("■ ["), "{stdout}");
        assert!(
            !text(&output.stderr).contains('\r'),
            "{}",
            text(&output.stderr)
        );
    }
}

/// The pause the elevated copy is started with asks on standard error and ends at end of input, so a
/// copy with no keyboard behind it exits instead of hanging.
#[test]
fn pause_at_exit_asks_on_standard_error_and_ends_at_end_of_input() {
    let output = run(&["scan", "--json", "--pause-at-exit"], "");
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert!(text(&output.stderr).contains("Press Enter to close this window."));
    serde_json::from_slice::<serde_json::Value>(&output.stdout)
        .expect("the pause adds nothing to standard output");
}

/// ADR 0073: with a case code, standard output is the saved record's bytes and nothing after them, and the
/// SHA-256 on standard error is of exactly those bytes.
#[test]
fn a_case_code_prints_a_saved_record_whose_digest_is_on_standard_error() {
    let output = run(
        &[
            "scan",
            "--mode",
            "ss",
            "--json",
            "--yes",
            "--case-code",
            "k7q-2mx",
        ],
        "",
    );
    assert!(output.status.success(), "{}", text(&output.stderr));
    let record: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("standard output is only the saved record");
    assert_eq!(record["kind"], "rongroi-saved-report");
    assert_eq!(record["case_code"], "K7Q2MX");
    assert_eq!(record["view"]["mode"], "ss");
    let digest = rongroi_core::view::digest(&output.stdout);
    let stderr = text(&output.stderr);
    assert!(
        stderr.contains("K7Q-2MX") && stderr.contains(&digest),
        "{stderr}"
    );
}

/// ADR 0089 §5: a saved schema 2 file prints its `visual_hash` on the line after its digest, so staff
/// can compare it with what the screen shows.
#[test]
fn a_case_code_prints_the_visual_hash_on_the_line_after_the_digest() {
    let output = run(
        &[
            "scan",
            "--mode",
            "ss",
            "--json",
            "--yes",
            "--case-code",
            "k7q-2mx",
        ],
        "",
    );
    assert!(output.status.success(), "{}", text(&output.stderr));
    let record: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("standard output is only the saved record");
    let visual_hash = record["visual_hash"]
        .as_str()
        .expect("the saved record carries a visual_hash");
    let digest = rongroi_core::view::digest(&output.stdout);
    let stderr = text(&output.stderr);
    let expected = format!("visual_hash: {visual_hash}");
    let digest_at = stderr.find(&digest).expect("the digest is printed");
    let after = &stderr[digest_at + digest.len()..];
    assert!(
        after.starts_with(&format!("\n{expected}")),
        "the visual hash follows the digest on its own line: {stderr}"
    );
}

#[test]
fn a_case_code_is_refused_before_anything_is_read_outside_ss_json_or_when_malformed() {
    for args in [
        &["scan", "--json", "--case-code", "K7Q2MX"][..],
        &["scan", "--mode", "ss", "--yes", "--case-code", "K7Q2MX"][..],
        &[
            "scan",
            "--mode",
            "ss",
            "--json",
            "--yes",
            "--case-code",
            "K7Q2MU",
        ][..],
    ] {
        let output = run(args, "");
        assert!(!output.status.success(), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
    }
}
