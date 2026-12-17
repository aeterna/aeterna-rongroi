# ADR 0098 — An empty log written moments before the scan

- Status: accepted — the owner chose the per-channel scope of section 4 on 2026-12-15, after the first
  form of this decision (a gap for the whole run) failed the live Windows smoke
- Date: 2026-12-15
- Author: Claude Code - Claude Opus 5.5
- Related: ADR 0009 (a field that was never read is never `not_found`), ADR 0018 (`evtx`), ADR 0019 (the
  read cap), ADR 0024 (an unread log is evidence), ADR 0028 (logs without records), ADR 0030 (the reasons),
  ADR 0042 (what the service says a channel writes), ADR 0044 (discriminators), ADR 0050 (file times),
  ADR 0090 (`service_not_running`, a read that may succeed later)
- Amends: ADR 0044 section 1, for `evtx` only (section 5 below)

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

Such a log is **refused**: it is named in the report with `read: too_recent`, counted in `refused` and
not in `examined` or `logs_without_records`, and its status observation keeps `read_only` as any refused
log's does. A failure to ask for the time is that failure's own reason (`access_denied`, `read_failed`,
…) and is handled as any other failed read is.

Nothing else changes. A log with records is read as before, and its records are evidence whatever its
time. An empty log whose last write is older than the window is still read as a log without records, and
still counts towards ADR 0028's `logs_without_records`.

### 2. The window

`SETTLE_WINDOW` is **five minutes**. It is a bound chosen, not a measurement: how long the service may
hold a record before the file shows it was not measured for this ADR. A measured delay, if one is taken,
may narrow it in an amendment.

### 3. The reason `too_recent`

`UnmeasuredReason::TooRecent`, serialised `too_recent`: *the log was written moments before the scan and
may not yet hold on disk what Windows recorded; scanning again in a few minutes may read it.* Like
`service_not_running` (ADR 0090) it describes a read that may succeed later, not a property of the
machine, so it is always a row in the views, whether or not a rule declares it, as `partial`,
`budget_spent`, `read_failed` and `service_not_running` are. Only `evtx` gives it.

It is a gap, not a finding. Clearing a log, creating a channel and starting Windows all leave an empty,
recently written log; this reason says only that the log could not yet be read, and names no cause.

### 4. The gap is the log's channel's, not the run's

**What the first form got wrong.** The first form of this decision refused such a log the way an
unreadable log is refused: a gap in every field for the whole run. It was argued to be cheap because an
empty, freshly written log was expected to be rare. The live Windows smoke disproved that on its first
run: on a machine started minutes earlier, some empty log had been written inside the window, and every
`evtx` rule — the Security log's clearing record, the System log's, Defender's, and the log-file rules —
became `too_recent`. A machine just started, or one where a program has just registered a channel, would
show the same. A gap that silences every rule about the Event Log on such ordinary machines is the
"reason that fires on an ordinary machine" ADR 0030 calls worse than none.

**The scope.** `evtx` declares `channel` as its discriminator (ADR 0044). The rules that read records name
the channel they are about (`channel: Security`, `channel: System`, …), so a gap scoped to one channel
reaches exactly the rules about that channel, and a rule about another channel keeps the answer the logs
that were read give it.

A refused fresh log whose channel is known (section 4.1) produces one `DiscriminatorGaps`
`{ discriminator: channel, value: <channel>, gaps }`, whose `gaps` are the **record fields** —
`channel`, `count`, `entries`, `event_id`, `first_seen`, `last_seen`, `level`, `newest_record_id`,
`newest_record_time`, `oldest_record_id`, `oldest_record_time`, `provider` — each `too_recent`. The
file-level fields (`read_only`, `size_bytes`, `intact`, `rejected`, the configuration fields) are not in
it: the file itself was read, and only what it holds may lag. Its status observation carries
`channel: <channel>`. It sets no run-wide gap.

#### 4.1 Which channel an empty log is

An empty log names no channel in its records, so the channel comes from its file name, as Windows names a
channel's file: the name without `.evtx`, with `%4` read as `/` (`Microsoft-Windows-Windows
Defender%4Operational.evtx` → `Microsoft-Windows-Windows Defender/Operational`). The Event Log service is
then asked about that channel, through the same bounded question ADR 0042 asks:

| The service says | The log's channel is | Gap |
|---|---|---|
| the channel writes to **this** file | the derived name, confirmed | that channel's record fields |
| the channel writes elsewhere, or there is no such channel | not known | the record fields for the whole run |
| nothing — it could not be asked, refused, or did not answer in its budget | the derived name, unconfirmed | that channel's record fields |

The second row is a file that is not where any channel of that name is written (ADR 0042 lists how that
happens). Which channel it belongs to cannot be said, so the gap is the run's, in the record fields only:
the rules on `read_only` and `at_configured_path` keep their answers. The third row takes the name as
Windows writes it, because the service being unavailable is itself common at the moments this matters
(ADR 0090) and the name is what the service would have confirmed for every channel Windows creates; the
configuration fields are already gapped for the run in that case (ADR 0042). In no row is a fresh empty
log counted as a log without records.

### 5. Amendment of ADR 0044 section 1, for `evtx`

ADR 0044 asks every observation of a collector that declares a discriminator to carry it, and binds that
with `every_observation_carries_its_collectors_discriminator`. Its purpose is that an observation about a
place that could not be read cannot escape that place's gaps. Many of `evtx`'s observations are about no
single channel — the folder's counts, a status of a listing that failed, a log whose records name several
channels or none, and records that carry no channel — and giving them a made-up value would claim a
channel they do not have.

So a collector may declare that its discriminator is carried **by every observation about one place**
rather than by every observation (`Collector::discriminator_on_every_observation`, `true` unless it says
otherwise). The shared test skips such a collector, and the collector binds the narrower promise with its
own tests. For `evtx` the only observation about a channel it gaps is the refused log's status, which
carries `channel`, and a test checks it. Every other collector keeps ADR 0044's promise unchanged.

## Tests and fixtures

- An empty log whose last write is inside the window — the fresh file — is refused with `too_recent`, is
  not counted as a log without records, and gaps its channel's record fields; the run-wide gaps stay empty.
- **A fresh log about one channel leaves another channel's rule measured:** with a fresh empty log of one
  channel and a readable log of another, a rule about the other channel is `found` or `not_found` as
  before, and a rule about the fresh log's channel is `unmeasured` with `too_recent`.
- The same bytes with a last write older than the window are read exactly as before: measured, no gap.
- An empty log whose last write is later than the clock, or has no last-write time, is refused the same
  way.
- A log with records whose last write is inside the window is read as before.
- Each row of the table in section 4.1: confirmed, not where its channel is written (run-wide record
  fields), service unavailable (derived name).
- The rules on `read_only` and `at_configured_path` are never reached by these gaps.
- The collector's clock is injected in tests, so the window is tested at its edge and not against the
  wall clock.

## What is unverified

- **The service's real flush delay** was not measured. The window is a bound (section 2).
- **A log that holds records and lags behind the service** — records reached the file and later ones
  have not yet — is not covered. Its records are evidence as they stand; whether a rule's record can be
  among the ones still pending was not measured.
- **A rule that reads records and names no channel** is reached by every channel's gap. None of the
  bundle's rules is such a rule today, except the timeline selector on each log's oldest record, which is
  found on any machine with a readable log.
- **`event_fields`** reads three of the same files for its own fields (ADR 0081) and does not apply this
  check.

## Consequences

- `UnmeasuredReason` gains `TooRecent`; the reason is listed in `docs/architecture.md`, `rules/AGENTS.md`,
  the CLI's text, the desktop app's types and its English and Thai report strings, and
  `cargo xtask check-rules` maps it to `evtx` alone.
- `evtx` declares `channel` as its discriminator, gains a clock it reads once per empty log, and
  `SETTLE_WINDOW`. `cargo xtask check-baseline` no longer counts a baseline observation that differs from
  an `evtx` rule only in its channel as confronting that rule (ADR 0044).
- `Collector` gains `discriminator_on_every_observation`.
- The timeline labels each `evtx` row with its channel, as it labels any collector's rows with its
  discriminator (ADR 0051); the Self-view snapshots changed in that field alone.
- No rule changes.
