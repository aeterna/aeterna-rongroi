// SPDX-FileCopyrightText: 2026 aeterna-rongroi contributors
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of aeterna-rongroi, a cheat-detection tool. Using it to evade detection is out of scope — see AGENTS.md.

//! `aeterna-rongroi-cli`: scan this PC and print evidence. Never prints a verdict.

mod game_windows;
mod output;
mod terminal;
mod trace_ages;

use std::ffi::OsStr;
use std::io::{BufRead, IsTerminal, Write};
use std::process::ExitCode;

use anyhow::Context;
use clap::{Args, Parser, Subcommand, ValueEnum};
use rongroi_collectors::scan::{self, ScanContext};
use rongroi_core::bundle::Bundle;
use rongroi_core::engine::SelfIdentity;
use rongroi_core::model::{Mode, Report, ScanTier, SensitiveKind};
use rongroi_core::provenance::Provenance;
use rongroi_core::view::{self, SsOptions};
use rongroi_host::Host;

use crate::output::Lang;

#[derive(Parser)]
#[command(
    name = "aeterna-rongroi-cli",
    version,
    about = "Offline PC check for FiveM communities. Shows evidence; never says a PC is clean."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan this PC and print the report.
    Scan(ScanArgs),
}

// Each of these is an independent command-line switch, which is what a bool is for; the lint's
// state-machine concern does not apply.
#[allow(clippy::struct_excessive_bools)]
#[derive(Args)]
struct ScanArgs {
    /// `self`: see everything. `ss`: screenshare view — asks for consent, shows only matches.
    #[arg(long, value_enum, default_value_t = ModeArg::SelfCheck)]
    mode: ModeArg,
    /// Print the report as JSON instead of text.
    #[arg(long)]
    json: bool,
    /// Language of the text output.
    #[arg(long, value_enum, default_value_t = Lang::En)]
    lang: Lang,
    /// Skip the SS-mode consent question (the player has already agreed).
    #[arg(long)]
    yes: bool,
    /// Ask for a full scan, which reads more than the standard one (ADR 0052). The question is asked
    /// every time, before anything is read; only `yes` starts it, and no flag answers it.
    #[arg(long)]
    full: bool,
    /// Restart with administrator rights before scanning (Windows only). Windows asks you to confirm.
    #[arg(long)]
    elevate: bool,
    /// Case code from the server, as `XXX-XXX` (ADR 0073). With `--mode ss --json`, prints a saved record —
    /// the SS view, every PCI and HID device and this code — instead of the view, and its SHA-256 on
    /// standard error for the person watching to note.
    #[arg(long, value_name = "CODE")]
    case_code: Option<String>,
    /// Wait for Enter before exiting. Added by `--elevate` to the copy it starts, whose console window
    /// Windows closes as soon as that copy exits (ADR 0012, amended); not meant to be typed.
    #[arg(long, hide = true)]
    pause_at_exit: bool,
}

#[derive(Clone, Copy, ValueEnum)]
enum ModeArg {
    #[value(name = "self")]
    SelfCheck,
    Ss,
}

impl From<ModeArg> for Mode {
    fn from(mode: ModeArg) -> Self {
        match mode {
            ModeArg::SelfCheck => Self::SelfCheck,
            ModeArg::Ss => Self::Ss,
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Scan(args) => {
            let outcome = scan(&args);
            // Printed here rather than by returning the error from `main`, because that would print
            // it after the pause below — into a window that has already closed.
            if let Err(error) = &outcome {
                eprintln!("Error: {error:?}");
            }
            if args.pause_at_exit {
                wait_for_enter(args.lang);
            }
            if outcome.is_ok() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
    }
}

fn scan(args: &ScanArgs) -> anyhow::Result<()> {
    let bundle = Bundle::embedded().context("the embedded rules bundle is invalid")?;
    let mode = Mode::from(args.mode);
    // Checked before anything is read: a code that cannot be used should not cost the player a scan.
    let case_code = match &args.case_code {
        None => None,
        Some(_) if mode != Mode::Ss || !args.json => {
            anyhow::bail!("{}", output::case_code_needs_ss_json(args.lang))
        }
        Some(typed) => Some(view::canonical_case_code(typed).map_err(|error| {
            anyhow::anyhow!("{}: {error}", output::case_code_refused(args.lang))
        })?),
    };
    let host = live_host();

    // Elevation is a property of a process token, so it takes a new process (ADR 0012). Asked before the
    // consent question, so nobody answers that question for a scan that will not happen here.
    if args.elevate && host.is_elevated() != Some(true) {
        return relaunch_elevated(args.lang);
    }

    // Asked by the process that reads, before any collector runs, every time: a flag in a shortcut
    // is not a player agreeing (ADR 0052). `--yes` does not answer it.
    let tier = if args.full && ask_full(args.lang)? {
        ScanTier::Full
    } else {
        if args.full {
            eprintln!("{}", output::full_declined(args.lang));
        }
        ScanTier::Standard
    };

    if mode == Mode::Ss && !args.yes && !ask_consent(args.lang, tier)? {
        eprintln!("{}", output::declined(args.lang));
        return Ok(());
    }
    // Each kind of sensitive value the scan could read is its own question, default no. `--yes`
    // answers the consent question only, so a scripted SS scan shows none of them (ADR 0052).
    let mut options = SsOptions::default();
    if mode == Mode::Ss && !args.yes {
        for kind in rongroi_collectors::sensitive_kinds(tier) {
            if ask_yes(output::sensitive_question(args.lang, kind))? {
                match kind {
                    SensitiveKind::ServerIdentity => options.server_identity = true,
                    SensitiveKind::AccountIdentifier => options.account_identifier = true,
                    SensitiveKind::DownloadHost => options.download_host = true,
                }
            }
        }
    }

    let provenance = Provenance::current();
    // Every record this program writes is produced by the offline tool itself, interactively (the
    // CLI is the Offline product's command line, ADR 0089 §1), never for one paired server, so the
    // record carries no binding and no policy (ADR 0089 §2).
    let producer = view::Producer {
        name: view::ProducerName::RongroiOffline,
        version: provenance.version.clone(),
        mode: view::ProducerMode::Interactive,
    };
    // This program is in its own process list while it scans. The engine needs to know what "this
    // program" is to separate those traces from evidence about the PC (ADR 0010); the executable's
    // digest is the one the header already carries, so it is not read twice.
    let self_identity = SelfIdentity {
        exe_path: std::env::current_exe()
            .ok()
            .map(|path| path.display().to_string()),
        exe_sha256: provenance.exe_sha256.clone(),
    };
    let context = ScanContext {
        provenance,
        generated_at: jiff::Timestamp::now().to_string(),
        self_identity,
        tier,
    };
    let report = run_scan(host.as_ref(), &bundle, context, args.json);
    let scan_finished_at = jiff::Timestamp::now().to_string();

    if let Some(code) = case_code {
        let times = view::SavedTimes {
            scan_finished_at,
            saved_at: jiff::Timestamp::now().to_string(),
        };
        // Serialised once; the digest and standard output are the same bytes, with nothing after them.
        let record = view::saved_record(
            &report,
            options,
            Some(code.clone()),
            producer,
            None,
            None,
            times,
        )?;
        // Kept from the record itself, so the line printed is the value the saved bytes carry
        // (ADR 0089 §2, §5).
        let visual_hash = record.visual_hash.clone();
        let bytes = record.to_bytes()?;
        eprintln!(
            "{}",
            output::saved_digest(
                args.lang,
                &view::shown_case_code(&code),
                &view::digest(&bytes)
            )
        );
        eprintln!("visual_hash: {visual_hash}");
        let mut stdout = std::io::stdout().lock();
        stdout.write_all(&bytes)?;
        stdout.flush()?;
        return Ok(());
    }

    let view = view::for_mode_with(&report, mode, options);
    if args.json {
        println!("{}", serde_json::to_string_pretty(&view)?);
    } else {
        print_text(&output::render(&view, &bundle, args.lang), &view, args.lang);
    }
    Ok(())
}

/// Prints the text report: styled on a terminal, and the plain text exactly as it is anywhere else.
fn print_text(plain: &str, view: &view::ReportView, lang: Lang) {
    if styled(
        std::io::stdout().is_terminal(),
        std::env::var_os("NO_COLOR").as_deref(),
    ) {
        anstream::print!("{}", terminal::style(plain, &view.trace_ages, lang));
    } else {
        print!("{plain}");
    }
}

/// Whether the text report is styled: only on a terminal, and only without `NO_COLOR`, which counts when
/// it is set to anything but an empty value (ADR 0100 decision 2).
fn styled(is_terminal: bool, no_color: Option<&OsStr>) -> bool {
    is_terminal && no_color.is_none_or(OsStr::is_empty)
}

/// Scans, with one line of progress on standard error when a person is there to see it. Never with
/// `--json`: that output is for a program (ADR 0100 decision 4).
fn run_scan(host: &dyn Host, bundle: &Bundle, context: ScanContext, json: bool) -> Report {
    let stderr = std::io::stderr();
    if json || !stderr.is_terminal() {
        return scan::run(host, bundle, context);
    }
    let mut progress = terminal::Progress::new(stderr);
    let report = scan::run_with_progress(host, bundle, context, &mut |step| progress.step(step));
    progress.finish();
    report
}

/// Asks the player on standard error, not standard output.
///
/// Standard output is the report, and with `--json` it is the file someone redirected it into.
/// Written there, the question went into that file instead of in front of the player, and the
/// program sat waiting for an answer to a question nobody could see.
fn ask_consent(lang: Lang, tier: ScanTier) -> anyhow::Result<bool> {
    ask_yes(&output::consent_for(lang, tier))
}

/// Asks `question` on standard error; `y` or `yes` is yes, anything else — end of input too — is no.
fn ask_yes(question: &str) -> anyhow::Result<bool> {
    Ok(matches!(read_answer(question)?.as_str(), "y" | "yes"))
}

/// The full-scan question. Only `yes` is yes: a stray `y` is not agreement to read more (ADR 0052).
fn ask_full(lang: Lang) -> anyhow::Result<bool> {
    Ok(is_full_answer(&read_answer(&output::full_question(lang))?))
}

fn is_full_answer(answer: &str) -> bool {
    answer == "yes"
}

/// Prints `question` on standard error and reads one line, trimmed and lower-cased.
fn read_answer(question: &str) -> anyhow::Result<String> {
    eprint!("{question}");
    std::io::stderr().flush()?;
    let mut answer = String::new();
    std::io::stdin().lock().read_line(&mut answer)?;
    Ok(answer.trim().to_ascii_lowercase())
}

/// Waits for Enter, on a window that would otherwise close with the report still unread.
///
/// End of input counts as Enter, so a copy whose input is not a keyboard exits instead of hanging.
fn wait_for_enter(lang: Lang) {
    eprint!("\n{}", output::pause_at_exit(lang));
    // Neither failure matters: the program is exiting either way, and a failed read is no reason to
    // keep a window open that nobody can answer.
    std::io::stderr().flush().ok();
    std::io::stdin().lock().read_line(&mut String::new()).ok();
}

/// The arguments the elevated copy is started with, given this process's own.
///
/// `--elevate` is dropped, so the new process cannot ask to elevate again: a token that is elevated
/// but restricted reports `is_elevated() == false` and would otherwise relaunch in a loop.
/// `--pause-at-exit` is added, because the copy runs in a console window of its own that Windows
/// closes the moment the copy exits — measured on a real Windows 11 machine (ADR 0012, amended).
#[cfg_attr(not(windows), allow(dead_code))]
fn elevated_args(args: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut forwarded: Vec<String> = args
        .into_iter()
        .filter(|arg| arg != "--elevate" && arg != "--pause-at-exit")
        .collect();
    forwarded.push("--pause-at-exit".to_owned());
    forwarded
}

/// Starts an elevated copy and returns without scanning; the new process scans from the beginning.
#[cfg(windows)]
fn relaunch_elevated(lang: Lang) -> anyhow::Result<()> {
    use rongroi_host_windows::elevate::{self, ElevateError};

    let forwarded = elevated_args(std::env::args().skip(1));

    // Both lines go to standard error for the reason `ask_consent` does: standard output is the
    // report, and this process produces none.
    match elevate::relaunch_elevated(&forwarded) {
        Ok(()) => {
            eprintln!("{}", output::elevate_started(lang));
            Ok(())
        }
        // Declining the prompt is a choice, not a failure (ADR 0012).
        Err(ElevateError::Declined) => {
            eprintln!("{}", output::elevate_declined(lang));
            Ok(())
        }
        Err(error) => Err(anyhow::Error::new(error).context(output::elevate_failed(lang))),
    }
}

// Same signature as the Windows arm, so the caller does not need to know which one it got. There is
// nothing here that can fail: saying so and exiting is the whole behaviour.
#[cfg(not(windows))]
#[allow(clippy::unnecessary_wraps)]
fn relaunch_elevated(lang: Lang) -> anyhow::Result<()> {
    eprintln!("{}", output::elevate_not_windows(lang));
    Ok(())
}

#[cfg(windows)]
fn live_host() -> Box<dyn Host> {
    Box::new(rongroi_host_windows::LiveHost)
}

#[cfg(not(windows))]
fn live_host() -> Box<dyn Host> {
    Box::new(rongroi_host::NonWindowsHost)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|arg| (*arg).to_owned()).collect()
    }

    #[test]
    fn only_a_terminal_without_no_color_is_styled() {
        for (is_terminal, no_color, expected) in [
            (true, None, true),
            (true, Some(""), true),
            (true, Some("1"), false),
            (true, Some("0"), false),
            (false, None, false),
            (false, Some(""), false),
        ] {
            assert_eq!(
                styled(is_terminal, no_color.map(OsStr::new)),
                expected,
                "{is_terminal} {no_color:?}"
            );
        }
    }

    /// `--full` reaches the elevated copy, which asks again in its own window (ADR 0052).
    #[test]
    fn the_elevated_copy_keeps_the_full_flag() {
        assert_eq!(
            elevated_args(args(&["scan", "--full", "--elevate"])),
            args(&["scan", "--full", "--pause-at-exit"]),
        );
    }

    #[test]
    fn only_yes_starts_a_full_scan() {
        assert!(is_full_answer("yes"));
        for answer in ["y", "", "no", "ye", "yes please", "ใช่"] {
            assert!(!is_full_answer(answer), "{answer}");
        }
    }

    #[test]
    fn the_elevated_copy_does_not_elevate_again_and_waits_before_closing() {
        assert_eq!(
            elevated_args(args(&["scan", "--mode", "ss", "--elevate", "--lang", "th"])),
            args(&["scan", "--mode", "ss", "--lang", "th", "--pause-at-exit"]),
        );
    }

    /// A copy started from a copy still waits once, not twice.
    #[test]
    fn pause_at_exit_is_added_once() {
        assert_eq!(
            elevated_args(args(&["scan", "--pause-at-exit", "--elevate"])),
            args(&["scan", "--pause-at-exit"]),
        );
    }
}
