# ADR 0098 — An empty log written moments before the scan

- Status: accepted
- Date: 2026-12-15
- Author: Claude Code - Claude Opus 5.5
- Related: ADR 0009 (a field that was never read is never `not_found`), ADR 0018 (`evtx`), ADR 0019 (the
  read cap), ADR 0024 (an unread log is evidence), ADR 0028 (logs without records), ADR 0030 (the reasons),
  ADR 0050 (file times), ADR 0090 (`service_not_running`, a read that may succeed later)

## Context

`evtx` reads each `.evtx` file's bytes as they are on disk. The Event Log service keeps those files open
and decides itself when what it has recorded reaches the file. A file read in the moments after the
service created or emptied it can therefore hold its 4 KiB header and no record, while the service has
already recorded events for it.

Before this ADR such a file was counted like any other log without records: `entries: 0`, measured, no
gap. Every rule on `evtx` then answered `not_found` for that log — "looked, and it is not there" — about
records that were never on the disk to be read. That is the statement ADR 0009 forbids: no rule may read
a field as not found because it was never read.

The bytes alone cannot tell the two cases apart. A channel that has never recorded anything, a channel
whose log was emptied long ago and a file the service has not written to yet are the same header. What
differs is when the file was last written.

## Decision

### 1. An empty log whose last write is recent is a log that was not read

After a log parses to **zero records**, `evtx` asks the file system for that file's last-write time
(`Host::times`, ADR 0061) and compares it with its own clock, read after the bytes. The log is treated as
not read when any of these holds:

- the last-write time is less than [`SETTLE_WINDOW`] before the clock, or later than the clock;
- the file system gives no last-write time for it, or the time is outside the range a timestamp holds;
- the file is gone when its time is asked for (it was being replaced while it was read).

Such a log is **refused** like a log the budget did not reach: it is named in the report with `read:
too_recent`, counted in `refused` and not in `examined` or `logs_without_records`, and it gaps every field
of the run with the new reason `too_recent`. A failure to ask for the time is that failure's own reason
(`access_denied`, `read_failed`, …), as for any other read.

Nothing else changes. A log with records is read as before, and its records are evidence whatever its
time. An empty log whose last write is older than the window is still read as a log without records, and
still counts towards ADR 0028's `logs_without_records`.

### 2. The window

`SETTLE_WINDOW` is **five minutes**. It is a bound chosen, not a measurement: how long the service may
hold a record before the file shows it was not measured for this ADR. Five minutes is wide against any
flush delay one would expect, and cheap where it is wrong: only a log that is both empty and written in
those five minutes is affected, which on an ordinary machine is a scan run in the first minutes after the
logs were emptied or created. A measured delay, if one is taken, may narrow it in an amendment.

### 3. The reason `too_recent`

`UnmeasuredReason::TooRecent`, serialised `too_recent`: *the log was written moments before the scan and
may not yet hold on disk what Windows recorded; scanning again in a few minutes may read it.* Like
`service_not_running` (ADR 0090) it describes a read that may succeed later, not a property of the
machine, so it is always a row in the views, whether or not a rule declares it, as `partial`,
`budget_spent`, `read_failed` and `service_not_running` are. Only `evtx` gives it.

It is a gap, not a finding. Clearing a log, creating a channel and starting Windows all leave an empty,
recently written log; this reason says only that the log could not yet be read, and names no cause.

## Tests and fixtures

- An empty log whose last write is inside the window — the fresh file — is refused with `too_recent`,
  gaps every field, and is not counted as a log without records.
- The same bytes with a last write older than the window are read exactly as before: measured, no gap.
- An empty log whose last write is later than the clock, or has no last-write time, is refused the same
  way.
- A log with records whose last write is inside the window is read as before.
- The collector's clock is injected in tests, so the window is tested at its edge and not against the
  wall clock.

## What is unverified

- **The service's real flush delay** was not measured. The window is a bound (section 2).
- **A log that holds records and lags behind the service** — records reached the file and later ones
  have not yet — is not covered. Its records are evidence as they stand; whether a rule's record can be
  among the ones still pending was not measured, and a per-log gap for that case would need `evtx` to
  declare a discriminator (ADR 0044 names `channel` as the candidate), which is a larger change.
- **`event_fields`** reads three of the same files for its own fields (ADR 0081) and does not apply this
  check.

## Consequences

- `UnmeasuredReason` gains `TooRecent`; the reason is listed in `docs/architecture.md`, `rules/AGENTS.md`,
  the CLI's text, the desktop app's types and its English and Thai report strings, and
  `cargo xtask check-rules` maps it to `evtx` alone.
- `evtx` gains a clock it reads once per empty log, and `SETTLE_WINDOW`.
- A scan in the first minutes after a log was emptied shows that log, and every `evtx` rule, as not
  read, with a reason that says to scan again — instead of `not_found`.
