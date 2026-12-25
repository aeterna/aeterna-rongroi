# ADR 0100 — A terminal view of the CLI report

- Status: accepted (owner, 2026-12-25)
- Date: 2026-12-25
- Author: Claude Code - Claude Opus 5.6
- Related: ADR 0002 (evidence, never a verdict), ADR 0045 (reading the report in layers), ADR 0052 (a full
  scan chosen before it starts), ADR 0061 (how old the traces are)

## Context

The CLI prints one plain text for every reader: a person at a console, a file, and a script. A person sees
nothing while collectors run, `evtx` alone for up to 30 seconds, and then a long page without emphasis.

What this must not do:

- change what a file, a pipe or `--json` receives;
- show a state by colour alone, or give `not found` a "good" colour (ADR 0002, ADR 0045);
- say less than the plain text says.

## Decision

1. **Plain text is the contract.** `output::render` does not change. Standard output that is not a terminal,
   and `--json` always, get exactly today's bytes.
2. **A styled view only on a terminal.** When standard output is a terminal and `NO_COLOR` is unset or empty,
   the CLI prints the same report styled: the marks `■` found, `○` not found, `◌` not measured, each beside its
   word, and a bar per source of how far back it reaches, from `trace_ages`. Orange, grey and violet follow the
   window. With `NO_COLOR` set, the plain text is printed.
3. **Everything stays.** Every line of the plain text appears in the styled view, in the same order, once its
   styling is removed. The bars are added above the evidence and one sentence is added at the end: compare
   the times with the server's reports before deciding.
4. **Progress on standard error.** While collectors run, one line shows how many of them have finished and the
   id of the one that is running. It appears only when standard error is a terminal, is erased before the
   report, and is never shown with `--json`. The scan reports each collector through a callback; the callback
   can read nothing and change nothing.
5. **Thai text ends its line.** Consoles disagree about the width of Thai marks, so nothing is aligned after it.
6. **`anstream` and `anstyle` become direct dependencies.** Both are already in the lock file through `clap`.
   `anstream` turns on Windows' escape sequences and removes styling where a console has none.

## Consequences

- Scripts that read the text or the JSON see no change; a test compares the plain text byte for byte.
- `rongroi_collectors::scan` gains an entry point with a callback. `run` keeps its signature.
- The desktop app does not use the callback: its scan ends before the window opens.
