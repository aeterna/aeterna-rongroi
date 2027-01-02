# Changelog

All notable changes are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- The report says above its counts, in both views and both modes, that only FiveM's game files were checked, so "not found" is not read as covering another game. A closed note says SixM and GTA VI are in our lab, for study only (ADR 0045 amendment of 2026-12-26).
- The site says which games Rongroi works with, and what the SixM lab is and is not.
- The screenshare guide says that private executable memory seen in another tool is ordinary and is no ground for a ban on its own (ADR 0101).

### Changed
- The landing pages are about half as long. The comparison with a score, the data-flow figure and four questions are gone; the section about the server's own reports is now one card.

### Fixed
- A PowerShell command hidden in a base64 literal as UTF-8 text is now decoded and read. Before, the report said it was decoded, and a line that downloads and runs something was not found (ADR 0064 amendment of 2027-01-01).

## [0.20.0] - 2026-12-25

### Added
- A page of test results in Thai and English (`docs/test-results.md`): the lab scenarios that pass, the problems that were found, fixed and released, the commit for each, and what the lab does not show. Community reports have a table of their own.
- An "I tested it" issue form in both languages, and a "Help test" section in `CONTRIBUTING.md`.
- `rules/measured.csv` names the commit of the tested build, and `cargo xtask lab-check --evidence` asks for it with `--commit` (ADR 0074 amendment of 2026-12-22).
- "Time slabs", one picture on the site, in the window and in the README: each Windows source is a slab as long as the days it still reaches back, with what was found standing at its date (ADR 0045 amendment of 2026-12-25). The same facts are always written beside it.
- In a terminal the CLI marks found, not found and not measured by shape and colour, shows how far back each source reaches, and counts the sources while it scans. A pipe, a file, `--json` and `NO_COLOR` get the plain text as before (ADR 0100).
- The site and the README say to read a report beside the server's own reports.

### Changed
- The overview's four-step timeline is replaced by the time slabs. Install date, last start and the last FiveM session stay in the detailed report.
- The site's sample card and scan scene are replaced by the time slabs.

### Fixed
- The overview said "This scan ran with standard user rights" for a scan that had administrator rights, when more than five checks were unmeasured for other reasons. It now counts only the checks that missing rights left unanswered.
- In the overview, keyboard focus on a row follows the row's shape, and the list's heading and search field are laid out.

### Security
- Dependencies: `serde` 1.0.230 in place of a yanked release. The lockfile changes only.

## [0.19.0] - 2026-12-18

### Added
- Self Check ends with a place to ask about a row: the address of GitHub Discussions, with Copy and a QR code (ADR 0099). The address is the same for every report and holds nothing from the scan; SS mode does not show it.
- A guide in Thai and English for a player who is called for a screenshare check: what to do before and during it, what staff can see, refusing, and what to do if they disagree with the result.
- A ready-made set of screenshare rules for server owners and a badge for a server's site or Discord, in both languages (`docs/server-rules-template.md`).

### Changed
- The FAQ on the site shows the two steps of the SmartScreen warning with illustrations.

## [0.18.0] - 2026-12-17

### Added
- A `LICENSE` file at the repository root (GPL-3.0-or-later, the same text as `LICENSES/GPL-3.0-or-later.txt`), so GitHub shows the project's licence.
- A page in Thai and English, `pc-check-vs-anticheat/` and `en/pc-check-vs-anticheat/`, on how a PC check differs from a runtime anticheat and how a server's anticheat can ask for a PC check before a ban through the `nakara_rongroi` Server Kit and Rongroi Connect. No product is named. Both home pages link to it; it is in the sitemap and `llms.txt`.

### Changed
- From 0.18.0, a final release is no longer a GitHub pre-release, so GitHub marks the newest one Latest. Only `-rc.N` rehearsals are pre-releases. The product is still pre-alpha while the major version is 0: `release.json` keeps `"channel": "pre-alpha"` for every 0.x version, and the README and release notes keep the warning (ADR 0008 amendment of 2026-12-17).
- The first screen of the README (both languages) shows the site card and a download button for the desktop app instead of a CLI command.
- Every page footer on the site links to AETERNA Works and to nakara-oss, which holds the `nakara_rongroi` server kit.
- The landing page leads with what the tool is, in one line per language ("โปรแกรมเช็คเครื่อง FiveM ฟรี — แสดงหลักฐาน ไม่ตัดสินแทนคน" / "Free FiveM PC check that shows evidence, not verdicts"), with two buttons, Download and the screenshare guide. A new Thai page, `fivem-pc-check/`, answers what a FiveM PC check is, how to check your own PC, how to run a screenshare and how to read the result without concluding more than it shows; it is in the sitemap and `llms.txt`.

### Fixed
- An Event Log file that holds no records and was written less than five minutes before the scan is no longer read as a log without records: `evtx` names it with `read: too_recent`, and the rules about its channel show the new reason `too_recent` ("written moments before the scan; scanning again in a few minutes may read it") instead of not found. Rules about other channels, and the log-file rules, keep their answers. `evtx` now declares `channel` as its discriminator, so its timeline rows name their channel (ADR 0098).

### Security
- Dependencies: `serde_json` 1.0.157 (RUSTSEC-2026-0649).
- Dependencies: `cookie` 0.18.3 (RUSTSEC-2026-0594) and `url` 2.5.9 (RUSTSEC-2026-0592), and `pin-project-lite` 0.2.19 in place of a yanked release. The lockfile changes only; `cargo deny check` passes again.

## [0.17.0] - 2026-11-19

### Added
- A full scan reads the USB devices, displays and Bluetooth devices Windows remembers (`usb_device`, `display_device`, `bluetooth_device`): model numbers kept only in fixed shapes, a USB device's class, the driver, presence and times, never a serial number, name, address or EDID. The experimental context rules `usb_device/absent/not-present` and `display_device/absent/not-present` show a USB device or display that is not present now (ADR 0096).
- The game-window section counts, between the latest session's end and the scan, the devices Windows recorded as removed and the starts of Windows, in both modes (ADR 0096).

## [0.16.0] - 2026-11-19

### Added
- `pci_device` reports class numbers from the bus, current and maximum link speed and width, and the number of child devices for present PCI devices.
- `windows_start` reports bug check 0xE6 with its first parameter and time, and the experimental context rule `windows_start/dma/bug-check-e6` shows it.
- `pci_start_history` reads which PCI positions Windows started at each start its PCI log holds, with stop and removal times, when the scan is elevated. The experimental context rule `pci_start_history/partial/not-every-start` shows a position not started at every start (ADR 0095).

## [0.15.0] - 2026-11-13

### Added
- The landing page shows one example scan end in three kinds of evidence and no verdict, with a slider that shows what "not found" can and cannot say. With JavaScript off or reduced motion the finished picture stands.
- The `antivirus_product` collector lists the antivirus products Windows Security Center reports, each product's self-reported state, and, when its path is a local file, that file's SHA-256 and signature (ADR 0090).
- Each release also carries `rongroi-scan-<version>-windows-x64.exe`, the sidecar Rongroi Connect starts. It is built in the same official build, checked for the build marker of the tagged commit, listed in `SHA256SUMS`, attested, and has its own SBOM.
- `rongroi-scan`, the sidecar Rongroi Connect starts: it scans only the Standard-tier collectors a server's policy names and writes a schema 2 record back over a named pipe; a full-tier collector in a policy is refused (ADR 0089).
- Process, BAM and Prefetch entries say when a program carries the name of a Windows program but ran from outside Windows' own folders (ADR 0094).
- Self mode shows an antivirus statement that lists what Windows Security Center lists, and the experimental posture rule `antivirus_product/registered/no-product-reports-on` reports when no registered product says it is on (ADR 0090).
- The timeline shows one session-end entry per FiveM edition, at the time Windows recorded in BAM, so device times can be read beside the session (ADR 0072; ADR 0051 amended).

### Changed
- The landing page's sample leans with the scroll and the pointer instead of floating on a loop, and the promise cards take a soft light under the pointer; both are off when the visitor asks for less motion.

## [0.14.0] - 2026-11-03

### Added
- The header has an Animations on/off switch that stops every decoration animation in the app and remembers the choice; it adds to, and never replaces, the system reduced-motion setting, and no result changes.
- The landing page gets the same press, focus-glow and count-pulse micro-interactions as the app.
- The Horizon timeline draws its line and steps in once when it appears.
- The report shows a loading skeleton with a shimmer while its data arrives.
- Translucent panels get a light inner edge and a softer shadow; the header stays the only backdrop blur.
- Each evidence row has a Source button that opens a side drawer with the row's rule id, collector, look-back and code links; it shows nothing the row does not already show (ADR 0093).
- SS mode report: a Presenter toggle moves through the result groups with the arrow keys and dims the others by position only; nothing is hidden (ADR 0093).
- The desktop app changes screen with a soft cross-fade (View Transitions API) while the header stays in place; without the API, or with reduced motion, the change is instant.
- `recorded_files` (full scan) reads the system drive's NTFS change journal once and, for each recorded file,
  says whether the journal holds its deletion or a rename (ADR 0086): `journal_match` (`matched`, `other_volume`,
  `folder_unknown`), the newest eight times of each kind in `journal_deleted`, `journal_renamed_from` and
  `journal_renamed_to`, `journal_more` when a list was cut, and `journal_from`, the oldest record the read held.
  Names in the journal are compared inside the parser and never kept; no name, USN or file number is reported.
  The read has its own 30-second budget, and a journal that could not be read gaps only these six fields. The
  game-window view does not show this yet (ADR 0086 step J3).
- The game-window view's identity fact I5 (ADR 0086): after a full scan, whether the change journal recorded a
  program's file being deleted or renamed in a window of the latest session, with its ordinary causes (updates, the
  Recycle Bin, antivirus quarantine); otherwise why it is not known (the journal could not be read, the file is on
  another drive or its folder could not be identified, or the journal does not reach back to the window). It counts
  in the ordering and names a program in SS mode, like I1 to I4. A program's file details list the journal's times.
  The full-scan consent says the journal is read for these files, and that names in it are compared on the PC and
  never kept.
- `bam` now reports a program's path when Windows recorded it as a device path (`\Device\HarddiskVolumeN\…`)
  on a fixed drive: the scan maps the device to today's drive letter and marks the path `path_from_device`,
  because the letter is the one the drive has now (ADR 0087). On a removable drive, or for a device no letter
  names, the path stays withheld as before. No device name or volume serial is reported. A mapped path is
  redacted in SS mode like every other path; it lets `recorded_files` read the program's file, lets the
  game-window view join BAM to other sources by path (so a program run and then deleted can show I1), and can
  make `executed-program-missing-on-disk` match on more machines.
- Saved reports are schema 2 (producer, `visual_hash`; `binding` and `policy` reserved for Connect).
- The landing page's example card ("What this scan lists") answers to the visitor: the search box and the three count
  boxes filter its rows, and each row has a button that copies its raw JSON. It shows one example of each result,
  from real rules (a found Secure Boot row, a not-found test-signing row and a not-measured row that needs
  administrator rights). A small script of the page's own does this; with scripts off the card reads as before, and the
  page still loads nothing from another site.
- The saved record's 16-character digest decodes into place once when it is shown, and an opened evidence row gets one line of its rule, collector and state typed out. Both are decoration: the real digest and the whole line are in the page as text from the start, nothing is animated under reduced motion, and the record, its digest and every collector are unchanged.
- The report summary's three counts roll into place once when it opens, its top note gets four corner marks and one light sweep, and each of the three cards under it follows a mouse with a soft light and a tilt of at most 6 degrees (Self mode only; SS mode keeps the cards still). These are decoration: every number and word stays in the page as text, nothing moves under reduced motion, and no count, colour meaning or collector changes.
- The desktop window's header stays in view while a long report scrolls, and outside the start screen it has a
  home button and a trail (`aeterna-rongroi / Self check`) beside it; a button appears after the first 200 px to
  go back to the top (instant under reduced motion), and the "Scan as administrator" and "Full scan" buttons are
  disabled while their request is being answered. The report, its privacy filtering and every collector are unchanged.
- The desktop app shows a small native Windows window while the scan runs, on every start, so the program no longer
  looks like it has hung: it says a scan is running, and on a full scan that reading the files of recorded programs
  takes at most 90 seconds (the figure the full-scan question states). It is drawn by Windows with no WebView, opens
  after the full-scan question and closes before the report window is created, and shows no progress figure because
  the scan reports none (ADR 0092).
- Ctrl K (Cmd K on a Mac) opens a search over the report's own checks, by rule name, rule id or collector; Enter or a click on a result switches the report to its technical view with that rule searched. It reads only what the report already lists, so SS mode shows nothing more, and it has no order or ranking of its own. It is a keyboard-reachable dialog with a combobox and a list, and it has no animation when reduced motion is asked for.
- The landing page has a new section, "Data stays on this PC" (Thai and English): a drawing of Windows' files, the scan and the report on screen, with dots moving along the wires and the wire to the internet blocked. The dots stop when the drawing is off screen or when the visitor asks for reduced motion, and the section says what PRIVACY.md says, including the WebView2 note. A small script of the page's own does the pausing; the page still loads nothing from another site.
- The desktop window gets small touches of motion: buttons press in, keyboard focus gets a soft ring beside its outline, the count boxes spring back when pressed, an opened evidence row folds open and shut, the copy button shows a check for a moment, the technical view's groups rise in once when it first opens, and its three counts roll like the summary's. All of it is decoration: every word and number is in the window from the start, nothing moves when reduced motion is asked for, and no result, colour meaning or collector changes.

### Fixed
- A time later than the scan's own time no longer shows a negative day count. In trace ages, a source's oldest time,
  FiveM's folders and the cross-source line show the time without a count (or "could not show"), and an anchor dated
  after the scan shows its date with "later than this scan's own date" and the horizon tag shows `-` (ADR 0088).

## [0.13.0] - 2026-10-27

### Added
- The landing page's footer and the README link the AETERNA Game Discord (https://discord.gg/eZ8CNrGe2b), a plain link; questions
  and false-positive reports still belong in GitHub Discussions.
- The landing page's link previews carry an image (`og:image`, `twitter:card`), so a link pasted into Discord or
  another chat shows a card with a picture.
- The landing page's FAQ is also in its JSON-LD as a `FAQPage`; a test fails when the eight questions on the page
  and in the JSON-LD differ.
- `file_unread` on an `autostart` row: why a file under the Windows folder was not hashed or checked (ADR 0084).
- `llms.txt` on the landing page's site (llmstxt.org): what the tool does and does not do, and links to the README,
  guides and the key ADRs. `cargo xtask site` fills its version, date and rule and selector counts from the
  published release, as it does for the pages.
- A game-window view, marked experimental, in the desktop app and the CLI (ADR 0078): after the latest-session
  statement, it lists the programs Windows recorded running in the 30 minutes before a FiveM session, during
  it, in the 30 minutes after it, and between its end and the scan, with the facts about each (recorded in
  which window, near how many sessions, its file no longer where it ran from, no verifiable signature, a name
  that contradicts its content, a path under a folder the account can write, loaded files outside the expected
  folders) and the ordinary causes of each. The facts are labels, never a score, a colour or a verdict; the list is
  ordered by how many identity facts hold, and its heading says that is a count, not a judgement. A fact that
  is not known says why, so it never looks like one that does not hold; an earlier session shows only its start.
  In SS mode the view names only the programs with an identity fact and counts the rest per window; Self mode
  shows all of them. A candidate's file details fold under its card: SHA-256 and signer certificate in full,
  content kind, the name in its version information, the download zone and website, and which collectors
  recorded it. Both consent screens say what the view reads, and the desktop's full-scan list now carries the
  CLI's recorded-files item.
- `recorded_files`, a new `full` collector (ADR 0079, ADR 0080): for each drive-rooted path that BAM, the Program
  Compatibility Assistant, UserAssist or the process list recorded, it reads the file for its content kind (whether
  its bytes match its name, whether data trails its end, whether a program is inside), SHA-256, signature,
  the original file name in its version information, and its `Zone.Identifier` stream (the download zone and
  the website's name; the rest of the address and the page that linked to it are dropped). Files are read
  nearest the last FiveM or GTA V time first, for up to 90 seconds. A file that cannot be read says why on its
  own row instead of making a gap for the whole run. Reading a file, including that stream, can move its
  last-access time on a PC that keeps one; this was measured and `PRIVACY.md` says so.
- `userassist`, a new `standard` collector (ADR 0080): which programs the account the scan runs as opened through
  Windows' shell, and when it last opened each. Paths are reported as BAM's are; an app name is reported as
  that name; shortcuts are counted, never listed; whether that account is the one signed in at the keyboard is
  said as `same` or `other`.
- `event_fields`, a new `standard` collector (ADR 0081): from four kinds of event it reads named fields only.
  A service or driver install (System 7045): when, whether it is a driver, and a SHA-256 fingerprint of its
  path (not the path, name or account). A clock change (Kernel-General 1, Security 4616): the times before and
  after, the reason number and whether a program in Windows' own folder made it; changes under a minute are
  only counted. A file Code Integrity refused (3033): a fingerprint of its path after the drive, how many times
  and when. A fingerprint matches only the same path, and SS mode shows it.
- `prefetch` emits `run_times` (every run time the file holds, at most eight, newest first) and, for the game,
  `rundll32.exe` and `regsvr32.exe` only, `loaded_outside` (ADR 0078, ADR 0082): how many files with a program's
  extension its loaded-file list names outside Windows, Program Files and FiveM's program folders. Only the
  number is reported, in both modes, never a path or a name. With no system volume to compare with it says
  `loaded_outside_unknown`.
- Parsers for a file's content kind, the original file name in a PE version resource, the `Zone.Identifier` text
  and UserAssist entries, each with fuzz targets; `fuzz_evtx` also covers the three event readers.
- `cargo xtask coverage` writes `docs/coverage.md`, a table of what is known about each rule (checks, baseline,
  trace ages, measurements), and `rules/measured.csv` is the ledger of where each was seen on which machine
  (ADR 0074). CI runs `cargo xtask coverage --check`; a gap never fails it. `docs/rules-authoring.md` says what
  `stable` needs.
- Lab replay (ADR 0076): `lab/replay.sh` boots a throwaway copy of the maintainer's Windows virtual machine with no
  network, runs one scenario from `lab/scenarios/`, scans and checks the scan, and `cargo xtask lab-check`
  compares a scan with a scenario's `expect.yaml` and prints the ledger rows. Seven scenarios are in, with
  their ledger rows.
- Lab replay also checks the game-window view (ADR 0076, amendment of 2026-10-27): a scenario's `expect.yaml`
  can list a candidate's facts and a clock change, a scenario can ask for a full scan on the lab machine only
  (ADR 0052, amendment of 2026-10-27), and three scenarios under `lab/scenarios/game_windows/` show a renamed
  program run before a session, a downloaded program with its zone, and a clock change.
- A weekly workflow, `windows watch` (ADR 0075), scans each GitHub Windows image and compares only the shape of the
  report (build, rule states, collector field names; no values, paths or counts) with `fixtures/watch/`. It is
  never a required check.
- An advisory `provenance` job on pull requests reports commits that lack the project's attribution lines; it
  never fails a pull request.

### Changed
- Nothing in the report vouches for a program, a file or a PC (hard rule 9, ADR 0084):
  - The overview no longer says "benign", "No Wiping Found", "Continuous History" or "Offline Sealed". With
    no tamper evidence it says "Evidence only. This report cannot prove that a PC is clean." and that no log
    clearing was found in what was read. The tamper texts say that evidence of strength tamper was found,
    not that a log was cleared, because only some of the eleven tamper rules are about a cleared log.
  - "Copy for AI Analysis" asks for each observation's ordinary and other causes and what the unmeasured
    checks leave unknown, and tells the AI not to conclude that the PC is clean or was used to cheat.
  - A program named `FiveM.exe`, `GTA5.exe`, `GTA5_Enhanced.exe`, `PlayGTAV.exe` or `FiveM_b…_GTAProcess.exe`
    is a game-window candidate like any other, wherever it is; before, the name alone kept it out.
  - `autostart` hashes and signature-checks files under the Windows folder too, after the others and under a
    second 30-second budget. The consent text says so. Many Windows files read "No embedded signature",
    because Windows signs them through catalogs, which this program does not read.
  - The rules reference labels an `allow` block "What the rule expects", not "Legitimate software excluded".
- The first three rules are `stable`: a PCI device no longer present, a PCI device with no driver (problem
  code 28), and an input device no longer present. Each was seen `found` on the lab virtual machine (ADR 0070,
  ADR 0072), is measured on a client Windows build and is confronted by a baseline — the three conditions of
  ADR 0074 §5. What a rule says it shows and does not show is unchanged.
- The rules reference describes `stable` by those three conditions instead of "proven on real traffic".
- Three more rules are `stable`: Windows PowerShell's and PowerShell 7's script block logging turned off by a
  machine policy, and an event log file set read-only. Each was seen `found` in a lab replay (ADR 0076,
  `lab/scenarios/`), is measured on a client Windows build and is confronted by a baseline.
- A pull request that changes only documentation, the site or text skips the Rust compile and tests, and one
  that does not touch parsers, fixtures, fuzz or the lockfile skips the fuzz smoke run; a promotion from `dev` to
  `main` passes at once.

## [0.12.0] - 2026-10-17

Human-First Summary View and AI Export capability (ADR 0045).
Users can now switch effortlessly between an approachable, friendly Overview Summary and the complete forensic Detailed Report. Includes a 4-node horizon timeline (History Origin, Last Boot, FiveM Play, and Current Scan), 3 quick-glance focus cards with reassuring explanations, category filters, and an AI Export button that packages a sanitized, privacy-safe forensic prompt with Windows usernames and SIDs masked for pasting into AI assistants.

### Added
- **Human-First Overview Summary View** (`apps/desktop`, ADR 0045): Seamless tab switching between "Overview Summary" and "Detailed Report" with glider animation.
- **Horizon Timeline**: 4 interactive milestone cards detailing machine history continuity, last boot time, FiveM session status, and current scan integrity.
- **Quick Glance & Reassurance Cards**: 3 focus cards highlighting FiveM activity, history continuity (USN/Event Log clearing detection), and findings breakdown with plain-language explanations of benign causes.
- **AI Export Button**: Instant one-click clipboard export formatting report facts and observations into a neutral AI analysis prompt, automatically sanitizing user account directories (`C:\Users\<user>\`) and Windows security identifiers (SIDs).
- **Strict Vector Icons**: All emojis replaced with crisp inline SVG vector icons complying with Aeterna design standards.

## [0.11.0] - 2026-10-17

Detection rules expand to 77 across 12 collectors. New capabilities detect NTFS change journal (USN) truncation
and identity store deletion (Rockstar / FiveM token wiping), ephemeral executions from temporary paths whose
binary is missing on disk, unsigned FiveM root proxy DLLs, and driver block events from Code Integrity telemetry.
The desktop UI is upgraded with forensic strength badges, false-positive reassurance cards, raw JSON clipboard
copying, and responsive log filtering.

### Added
- **Ephemeral execution anomaly detection** (`bam`, ADR 0034): An entry in BAM whose target binary was
  executed from user temporary directories (`%TEMP%`, `Downloads`, removable media) but no longer exists
  on disk (`executed-program-missing-on-disk`, `context`).
- **FiveM root proxy DLL Authenticode verification** (`fivem_dir`): Looks for proxy DLL targets directly in
  `FiveM.app` root (`version.dll`, `dxgi.dll`, `d3d11.dll`, `winmm.dll`, `winhttp.dll`) lacking a valid embedded
  digital signature (`unsigned-root-proxy-dll`, `presence`).
- **NTFS USN Journal reset and truncation detection** (`usn`): Compares oldest USN record and journal creation
  against OS installation age to detect journal deletion/reset anti-forensics (`journal-truncated-or-recreated`, `tamper`).
- **Rockstar / FiveM entitlement deletion watcher** (`usn`): Watches `%LOCALAPPDATA%\DigitalEntitlements` for
  file deletion records indicative of identity wiping / spoofer token cleaners (`digitalentitlements-file-deleted`, `tamper`).
- **Kernel Code Integrity driver block timeline** (`evtx`, ADR 0059): Timeline integration contract for
  `Microsoft-Windows-CodeIntegrity/Operational` events 3033 and 3077.
- **Desktop UI and UX enhancements**: Added visual badges for rule strength categories (`TAMPER`, `PRESENCE`,
  `EXECUTION`, `POSTURE`, `CONTEXT`), false-positive reassurance cards explaining environmental anomalies,
  quick search input filter for findings, and one-click raw JSON copy to clipboard.

## [0.10.0] - 2026-10-16

A report can be kept. In SS mode the window takes a case code from the server, shows the SHA-256 of the report for
staff to note, and saves exactly that report where the player chooses; a file whose SHA-256 starts the same is the
report that was on screen. Every scan also reads the mice, keyboards and other input devices Windows remembers, for
their times: when one was taken out and another plugged in. Nothing is signed and nothing is sent.

### Added
- **Save this report**, in SS mode only (ADR 0073). The consent screen takes an optional **case code** from the
  server (six Crockford base32 characters, shown `XXX-XXX`); the SS screen shows the code and the SHA-256 of the
  saved record, its first 16 characters large for staff to note, and Save writes exactly those bytes through
  Windows' own Save dialog: the SS view, every PCI and HID device, the code and when the scan ran. The CLI does
  the same with `scan --mode ss --json --case-code CODE`, printing the SHA-256 on standard error. Nothing is
  signed and nothing is sent; a matching digest shows only that a file is what was on screen (ADR 0040).
- The mice, keyboards and other input devices Windows remembers are read on every scan (`hid_device`, ADR 0072),
  present or not: the maker and model numbers, the driver (`mouhid`, `kbdhid`) and the times Windows stores; never a
  serial number or a name. One `experimental` `context` rule, **an input device Windows set up earlier is not present
  now**, and a timeline selector that puts every input device's times on the timeline, so a mouse taken out and
  another plugged in can be read beside the session. It cannot tell a box between the mouse and the PC from a mouse.

## [0.9.0] - 2026-10-15

The first checks about DMA cards, and what they cannot show. Every scan now lists the PCI devices Windows remembers,
present or not, with a rule for a present one that has no driver and one for a device that is gone; how Windows started
each time, so a missing removal time can be read; and whether the firmware describes an IOMMU. A DMA card that
imitates an ordinary device, a cheat on a second PC and a box between the mouse and the PC still leave nothing here.

### Added
- A `windows_start` collector: for each start of Windows its System log remembers, the time and `BootType` of
  Kernel-Boot event 27 — one number, nothing else of that event — and two timeline selectors that mark a start
  as after a full shutdown (0) or after a Fast Startup shutdown (1). Beside `pci_device`'s times it tells the
  two cases apart: a device removed before a full shutdown has no removal time (ADR 0071, amending ADR 0018 and
  ADR 0024).
- The PCI devices Windows remembers are read on every scan (`pci_device`, ADR 0070), present or not, as model ids
  with their class code, driver, problem code and the times Windows stores; never a serial number. Two
  `experimental` rules: **a PCI device has no driver installed** (`presence`, problem code 28 — on an ordinary PC
  the host bridges have no driver service but no problem code) and **a PCI device Windows set up earlier is not
  present now** (`context`, with the last start of Windows it was present at, and a removal time only when Windows
  recorded one). A timeline selector puts the absent devices' times on the timeline. The consent text, PRIVACY.md
  and the screenshare guides say what is read and what it cannot show: a DMA card that imitates an ordinary device,
  and a mouse box.
- `posture` reports `iommu_table`: whether the firmware gives Windows an ACPI table describing an IOMMU — `dmar`
  (Intel VT-d), `ivrs` (AMD-Vi) or `none` — read from the table names alone, with no administrator rights. Not read
  on Arm PCs, where the field is a gap. A new `experimental` posture rule, "The firmware describes no IOMMU to
  Windows". It says nothing about whether Kernel DMA Protection is on, and nothing about any device (ADR 0038,
  amendment of 2026-10-15).
- Hosts can list the devices Windows remembers: `DeviceSource::devices(bus)` reads the `PCI` or `HID` enumerator
  through CfgMgr32, present devices and absent ones, each as a model id with no instance part (no serial number or
  board position), its PCI class code, driver service, problem code and the three times Windows stores, in whole
  seconds. A property that cannot be read is named as unreadable rather than read as "no value". No administrator
  rights are needed. `pci_device` reads the PCI half; no collector reads HID yet (ADR 0069, ADR 0070).

### Changed
- ADR 0070 accepted (2026-10-15, all four questions as recommended): a `pci_device` collector over ADR 0069's
  source, with two rules — a present PCI device with no driver installed (problem code 28, `presence`) and a PCI
  device set up earlier that is not present now (`context`, saying "removed at" only beside a time Windows
  recorded) — and a timeline selector for absent devices. No HID collector yet.
- ADR 0069 amended with measurements in a virtual machine: a device removed while the PC was off is absent with
  `LastArrivalDate` = the last start it was present at and no `LastRemovalDate`; one removed during a Fast Startup
  shutdown gets `LastRemovalDate` = the resume, and the kernel's start time does not move then.
- ADR 0069 accepted (2026-10-15, all five questions as recommended): a read-only `DeviceSource` that lists the PCI
  and HID devices Windows remembers, present or not, with a model id (never an instance or serial), class code,
  driver service, problem code and the times Windows stores beside each. Measured first on one PC: no administrator
  rights needed, `LastArrivalDate` is re-written at each start, and `LastRemovalDate` is not written at shutdown. It
  does not detect a DMA card, and no rule may say a device was removed until what a card taken out while the PC is
  off leaves behind is measured.

## [0.8.2] - 2026-10-10

The checks are those of 0.8.1; two rules' text says what was measured. The hash check is one Command Prompt line
for every version, and the landing page and `release.json` take the version, files and rule count from the
published release, so other sites can show them without copying a number.

### Added
- `release.json` on the landing page's site: the latest published release (version, tag, date, links, and each
  executable's name, size and SHA-256), for other sites to read instead of copying the version by hand.
  `cargo xtask site` builds it, and the landing page's version and download links, from the release list; it
  refuses when GitHub's digest of an executable differs from `SHA256SUMS`. Publishing a release redeploys the page,
  so a release no longer edits `site/`.
- `release.json` counts the release's rule set as `stats` (rules, timeline selectors, and rules by status), read
  from `rules/` at the release tag rather than from `dev`, so a page can say how many rules a release ships without
  anyone typing the number; `{{rongroi.rules}}` gives it to the landing page.
- `cargo xtask check-versions` (CI): the README Status sections, the screenshare guides, the desktop manifests and
  every release file name in those pages name `Cargo.toml`'s version, so a release pull request cannot miss one.

### Changed
- README and screenshare guides: the hash check is one Command Prompt line that is the same for every version,
  `for %f in (aeterna-rongroi-*-windows-x64.exe) do @certutil -hashfile %f SHA256`, which prints each downloaded
  file's name above its hash (checked on Windows 11 build 26220); the release file names are written
  `X.Y.Z`.
- The two Windows PowerShell script block logging rules say what was measured instead of "not measured": on a
  GitHub-hosted runner, a machine policy set to 0 stopped every 4104 record, flagged ones included, and left 400
  written (ADR 0063, amendment). The command history rests on PSReadLine's source, which does not read the policy.
  ADR 0064 records that a Microsoft account was measured for the history's `account` comparison.
- The per-user script block logging rule says its policy was measured too: at 0 it silences the flagged blocks and
  leaves 400 written, and a machine policy decides when both are set (runner run 37925318316, ADR 0063).

## [0.8.1] - 2026-10-09

The checks are those of 0.8.0. A rule's text now says what a policy that switches Windows PowerShell's script
block logging off empties in this program's reading, and two sentences of the screenshare guides read right again.

### Changed
- ADR 0065 accepted: websites known to hand out loaders, as SHA-256 hashes of hosts in a data file with no host,
  seller or link, matched through `match_lists` against a new `download_host_sha256` that SS mode hides like the
  host; three per-source `presence` rules. Shared platforms are never listed, a row needs evidence a maintainer
  checks privately, and nothing ships until the first row exists.
- When a policy turns Windows PowerShell's script block logging off, the report now says what that empties
  (ADR 0063, amended 2026-10-09): the two Windows PowerShell posture rules' descriptions say the timeline then holds
  no flagged-block time and a full scan finds no kind of word in a flagged block, whatever ran, while the history
  and engine starts are not expected to be affected (not measured); the two selectors that read flagged blocks name
  the policy in their `falsepositives`; both screenshare guides say how a found row changes the reading of the
  PowerShell rows after it. Text only: a posture row is already listed in SS mode whatever its state.
- Screenshare guides: two release-history sentences that the 0.8.0 version bump had changed by mistake ("0.6.0 and
  0.8.0 add no rules", "0.6.0, 0.8.0 and 0.8.0") read 0.7.0 again.

## [0.8.0] - 2026-10-09

PowerShell. A standard scan puts on the timeline when PowerShell itself flagged a script, and counts deletions in
the folder where it keeps the history of typed commands. A full scan, which the player agrees to before it starts,
also reads which kinds of words PowerShell's commands held — a download that was run, a change to Microsoft
Defender, a cleared log — and keeps no command. Eight rules are new, all `experimental`.

### Added
- `powershell_text`'s history observations say whose history it is (ADR 0064, amended 2026-10-09): `account` is
  `same` or `other` as the scanning account equals the one Windows' sign-in screen last signed in
  (`LastLoggedOnUserSID`), or `unknown`; neither SID is reported. Measured on a runner with a second local
  administrator in the runner's session. The three history rules' `falsepositives` and both screenshare guides
  say what `other` means.
- **A full scan reads which kinds of words PowerShell's commands held, never the commands** (ADR 0064, third of
  three changes): a `full` collector, `powershell_text`, reads the account's PSReadLine history, the script blocks
  Windows PowerShell flagged and the command lines it was started with, hands each text to the parsers and keeps
  kinds, counts and times — how many commands ago for the history, which has no times. Six `experimental` rules,
  per source (history, Windows PowerShell start): downloaded something and ran it (`presence`), told Microsoft
  Defender to look away and cleared a log, the history or Prefetch (`tamper`); a timeline selector for the logs'
  download-then-execute times. A download's host is the one text kept: a new sensitive kind, `download_host`, shown
  in SS mode as `%DOWNLOAD_HOST%` unless the player agrees to its own question (CLI and desktop, both languages);
  an address is kept as its kind only. The full-scan question names PowerShell. Amended: the collectors'
  `AGENTS.md`, ADR 0052 §5 and §6, ADR 0060 §4 and PRIVACY.md, each naming this collector as the one exception;
  `docs/architecture.md`, the glossary and both screenshare guides describe it.
- `rongroi-parsers::evtx::powershell_text` (ADR 0064, second of three changes; ADR 0018 amended): reads the payload
  of exactly two kinds of record — a script block Windows PowerShell flagged (4104 level 3, its parts joined by
  `ScriptBlockId`) and the command line Windows PowerShell started with (400 `HostApplication`) — and classifies
  each where it is read, returning kinds, a time and at most a download host, never the text. `records` is
  unchanged. Tested on rendered records (parts out of order, a word split across parts, a missing part, the
  collisions, three renderings of a 400, a leak test) and, by an ignored test that prints counts only, on the
  development PC's two logs: 135 blocks and 1 546 starts in under a quarter of a second each. `fuzz_evtx` calls it.
- `rongroi-parsers::powershell_text` (ADR 0064, first of three changes): classifies a PowerShell history file, a
  script block's text or a command line into the fixed list of kinds as booleans — after undoing escapes, joined
  literals and up to two levels of encoded command — plus the host of the first download URL, reduced to a plain name
  or an address's kind. It keeps no other text; its tests assert that a password, a token, a path, a port and a query
  do not survive. A fuzz target, `fuzz_powershell_text`, seeded from four synthetic fixtures in
  `fixtures/parsers/powershell-text/`, joins the CI smoke run. Nothing calls it yet.
- **PowerShell, without reading what it says** (ADR 0063):
  - a timeline selector puts on the timeline the first and last time Windows PowerShell's operational log holds a
    script block PowerShell itself flagged as suspicious (event 4104, level 3) — never the script's text. Not a rule:
    the one PC measured held 369 such blocks in a day and a half, and a Windows Forms dialog is flagged;
  - the change journal counts a sixth folder, `psreadline` (`%APPDATA%\Microsoft\Windows\PowerShell\PSReadLine`,
    where PowerShell keeps the history of commands typed into its window), the first that no other collector reads
    (ADR 0047, amendment for ADR 0063); two `context`, `experimental` rules read its deletions and renames, since
    PowerShell itself never deletes or renames the file. The folder's times join the journal's timeline selector;
  - consent text (CLI and desktop, both languages), PRIVACY.md, both screenshare guides and `docs/architecture.md`
    name them; three `rules/unconfronted.csv` rows, because no baseline carries a PowerShell log or the folder.

### Changed
- ADR 0064 accepted: which kinds of words PowerShell's commands held, never the commands — a `full` collector
  that classifies PowerShell's history, its flagged script blocks and its start command lines into a fixed list of
  kinds and keeps no text but a download host behind its own question. It asks the owner first whether this
  project reads what a person typed at all, which three standing texts forbid today; the owner answered yes, under
  its conditions. Counts of each kind are recorded on the development PC and on a GitHub-hosted runner (run
  37764960415), whose PowerShell 7 log exists, unlike the PC's MSIX install.
- ADR 0063 accepted: what PowerShell already records, without reading what it says — a timeline selector for the
  script blocks PowerShell itself flags (event 4104, level 3) and a sixth folder for the change journal, the one
  PowerShell keeps its command history in, with two `context` rules; nothing for PowerShell 7 or event 400 yet.
  Measured on a Windows 11 PC; the owner decided its six questions as recommended on 2026-10-08.
- Screenshare guides (Thai and English), README and the landing page: the download check uses Command Prompt and
  `certutil -hashfile <file> SHA256` instead of PowerShell's `Get-FileHash`, the CLI is run from an administrator
  Command Prompt, and the "downloaded from the internet" mark is removed from the file's Properties instead of with
  `Unblock-File`. PowerShell keeps its own records on the PC and Windows records when it last ran, so a check typed
  into it during a screenshare puts the call's own time over what was there. `certutil`'s output and `.\` in
  Command Prompt were checked on a Windows 11 PC (build 26220), and the 0.7.0 CLI was run from Command Prompt
  there: hash, version, SS scan in Thai and `--json > report.json` (UTF-8, the consent question on standard error).
- Screenshare guides: a section on comparing the report with what a server recorded — one clock (the report is
  UTC), a row near a server's flag is a question and not proof, whether the session statement fits the time the
  player connected, and which rows to read first for what a server saw. The program still reads nothing from a
  server and sends nothing to one.

## [0.7.0] - 2026-10-03

The checks are those of 0.6.0: no collector, rule, report field or text changed. This release changes how the
window looks, and adds a landing page.

### Changed
- **The desktop window's look** (ADR 0045, amendment of 2026-10-02, owner decision): a bright sky — a light blue
  ground with soft clouds, translucent white panels, rounded corners and pill buttons — in place of dark and gold.
  Styles only; no markup, text or behaviour changed. What section 7 fixed still holds: every state is shown by
  shape as well as colour (found a filled square, not found a grey open circle, never green, not measured a
  dashed circle), and the start-screen choices and the consent text are unchanged. Every text colour measures
  WCAG AA or better against its panel.
- Two typefaces are bundled with the program, so the window no longer depends on the fonts a PC has and still
  loads nothing from another host: Mali for headings, buttons and counts, Anuphan for running text, both by
  Cadson Demak under OFL-1.1 (`LICENSES/OFL-1.1.txt`, `REUSE.toml`, `NOTICE`).
- Consent: the agree and refuse buttons stay at the bottom of the window while the list is read, side by side
  and the same width. The scan's facts are a two-column table headed by the mode; found rows carry an edge as
  well as their square; the full-scan and administrator buttons are sized to their text.
- Checked in WebView2 155 on a Windows 11 PC (build 26220) without administrator rights; recorded in the
  ADR 0045 amendment.
- README: the Status section shows the latest release only, in plain words beside the technical detail, and
  names the tool the way people search for it, in English and Thai. Both screenshare guides cover this release.
- CI: the Windows job runs the script block logging measurement on a pull request only when a crate,
  `rules/posture/`, the toolchain, `Cargo.toml`/`Cargo.lock` or the workflow changed; every push to `dev` and
  `main` still runs it. The required check `rust (windows)` keeps its name.

### Added
- A landing page in `site/`, Thai at the root and English under `en/`, published to GitHub Pages by
  `.github/workflows/pages.yml` from `dev`. Static HTML and CSS only: no script, no tracker, no cookie, nothing
  loaded from another host. It carries a Google Search Console ownership tag, a token that loads and sends
  nothing. GOVERNANCE "How to release" step 1 now names the versions shown on the page, in the README's Status
  section and in the screenshare guides.

## [0.6.0] - 2026-10-02

### Added
- The **session statement** (ADR 0062, as amended on 2026-10-02): for each FiveM edition, its last session
  beside its own folders, in both modes, above the timeline, in the CLI and the desktop, English and Thai.
  The start is the earliest `started_at` of a running `FiveM.exe` (or Legacy's `FiveM_b…_GTAProcess.exe`) of
  that edition, else Prefetch's latest run of those names; the end is "still running" or BAM's latest, when not
  earlier than the start. Each source is compared with the start only — "before" beyond ten minutes, "after"
  otherwise, as minutes, hours or days: Legacy's logs, its `data\cache` and its resource cache index per launch
  mode (a launch source), Enhanced's whole log folder (a launch source, and its latest log write also against
  the end, owner decision 9 of 2026-10-02). Enhanced's per-server cache is not compared (owner decision 12):
  the server folder times the report holds change only when an entry is added or removed. Anchor times are
  printed to the second.
  A place not read keeps its reason; a `db` that could not be listed reads "not read: the folder could not be
  listed" (decision 2ก). Without Prefetch and BAM and with nothing running, it says when FiveM last ran is not
  known — never a comparison with the scan's time. Its ordinary causes are always printed, first a player
  standing still. Not evidence, never counted, nothing stored between scans. `CrossSourceStatement` gains
  `kind` (`fivem_and_records`, `session`), amending ADR 0061 section 3; `REPORT_SCHEMA_VERSION` stays 1.
- The trace ages row of Legacy's resource cache shows each launch mode's index folder creation date beside its
  oldest cache file's, never compared — or that the cache holds no cache file — and the section's causes gain
  four (ADR 0062 section 4).
- Synthetic fixture hosts `session-elevated`, `session-limited-running`, `session-not-known` and
  `session-prefetch-off`, with two Prefetch and three BAM synthetic files in `fixtures/parsers/`.
- `fivem_dir`: each Legacy resource cache observation (`legacy_server_cache`, per launch mode) carries its
  index, the fixed `db` subfolder — `index_created_at` and `index_modified_at`, the folder's own times from the
  listing the collector already made, and `index_files`, `index_latest_created_at` and
  `index_latest_modified_at` from one listing of `db`, never a file name (ADR 0062 section 6, amending ADR 0053
  section 1). An index that is not there carries no index field; one that cannot be listed keeps its own times
  and carries no count, without a gap, as an unreadable Enhanced server folder does; an empty one has
  `index_files: 0`. `unconfirmed` is not read. New fields only; no rule reads them; the session statement and
  the trace ages row show them (above).
- `fivem_edition` (`legacy` or `enhanced`) on `process`, `bam` and `prefetch` observations (ADR 0062,
  section 6): which of FiveM's two program folders — `%LOCALAPPDATA%\FiveM\` or
  `%LOCALAPPDATA%\FiveM for GTAV Enhanced\`, below a profile — the path each collector already reads is
  below. `process` reads it from the image path, `bam` from the value name in any spelling, device paths
  included, and `prefetch` from the executable's own entry in the `.pf` file's string table. One shared
  match, `rongroi_collectors::fivem_edition`; the field is omitted for a path below neither folder, and no
  collector emits a path it did not emit before — BAM's device paths and Prefetch's string table stay
  withheld. New field only: no new reason, and `REPORT_SCHEMA_VERSION` stays 1. Three synthetic,
  uncompressed SCCA version 31 files in `fixtures/parsers/prefetch/` seed `fuzz_prefetch` as well.
- `process` emits `started_at`, each running process's creation time in whole seconds, read through
  `GetProcessTimes` on the handle it already opens for the path with `PROCESS_QUERY_LIMITED_INFORMATION`
  (ADR 0062, owner decision 2). A time that cannot be read omits the field, as an unread path does
  (ADR 0010). Under the limited token, the ADR 0062 amendment measured the time and the path read for all
  six of FiveM's processes of the same account. It is read for ADR 0062's session statement only: it is
  not a timeline time in either mode (owner decision 8, 2026-10-02; `Field::off_timeline`), and no rule
  reads it. Fixture hosts gain an optional `started_at` per process.

### Changed
- The SS consent question (CLI and desktop, both languages) and `PRIVACY.md` name process start times, the
  edition word on processes, Prefetch and BAM, Legacy's resource cache index times and the session statement
  (ADR 0062 owner decision 9 of 2026-10-01). `docs/architecture.md`, both screenshare guides ("what not to
  conclude") and the glossary (**session**, **session statement**) follow; ADR 0062 records "As built" and
  the owner decisions taken while building it, and ADR 0061 its amendment.
- ADR 0062 (accepted 2026-10-01, implemented by the entries above): FiveM's own folders beside its last session.
  A second kind of cross-source statement, one per edition, puts FiveM's log, cache and resource-cache index
  places beside the session they belong to — its start from a running FiveM process or Prefetch, its end from
  BAM — never beside the scan's own time, with the ordinary causes always printed and a record that was not
  read stated as "not known". The ADR records a read-only measurement on a Windows 11 PC and the owner's
  decisions.
- ADR 0062 amendment (accepted 2026-10-02): nine further sessions over two days on the same PC showed that
  FiveM writes its folders when something happens, not on a clock — standing still in game left Legacy's logs
  3.7 minutes and Enhanced's game logs 69 minutes older than the session's end, while every source was written
  at or after the session's start. Every source is therefore compared with the start only, and `prefetch`
  gained the edition word. Decisions taken while building it (ADR 0062 "As built"): Enhanced's logs are one
  source, the whole folder, with one end comparison on its latest write; Enhanced's per-server cache is not
  compared, because a server folder's own times do not move when its files are rewritten; process start times
  are not timeline times.

## [0.5.0] - 2026-10-01

### Added
- **How far back the traces reach** (ADR 0061), in both modes and in both front ends. A new view section
  lists, for each event log, Prefetch, BAM, PCA, the change journal and each of FiveM's log, crash and cache
  folders, the oldest time the source still holds, its whole days before the scan, how much it holds, what
  the source ordinarily keeps — reviewed text in the new `rules/ages/<collector>.yaml`, with its references
  and whether Microsoft documents it, translated in `rules/i18n/th.yaml` — and, for a source that was not
  read, the reason: `not_admin` reads "not read without administrator rights — not known", never empty. The
  event logs the bundle's rules and selectors read are listed first, each with its size beside its maximum;
  the rest fold into one line. Collectors declare this with `Collector::age`, copied into the additive
  `Report.age_fields`. Above the rows are **anchors**, UTC dates in the new `ReportHeader.anchors`, where no
  rule reads them, each shown with what ordinarily resets it: `boot_time`; `InstallDate`, as "installed or
  last feature-upgraded"; the earliest installation date Windows Setup kept and how many it kept (not
  documented by Microsoft, no subkey name emitted); the change journal's creation date; the system drive
  root's and `$Recycle.Bin`'s creation dates through a new `FilesystemSource::times`; and FiveM's program
  folders. `fivem_dir`'s `FiveM.exe` observations gain `program_folder_created_at` and, for Legacy,
  `app_folder_created_at`. `usn`'s journal observation gains `journal_created_on`, the date the journal
  identifier gives when read as a time — undocumented, computed inside the host, never the identifier —
  amending ADR 0047. One **cross-source statement**, computed in the view and never a rule or evidence, puts
  FiveM's side beside Prefetch, BAM and PCA only when Prefetch or BAM was read, holds no entry for the names
  the FiveM timeline selectors list, and reaches back before FiveM's folders were last written; a record not
  read is "not known", PCA alone never makes it, and the ordinary causes are always printed with it. The
  report records which timeline selectors the bundle held (`Report.timeline_selectors`). No verdict, score,
  ranking or colour. The consent question (CLI and desktop, both languages), `PRIVACY.md`, ADR 0034's note,
  `docs/architecture.md`, the glossary and both screenshare guides say what is read and shown; the CLI takes
  the section's and the statement's fixed words from the desktop's locale files. Two synthetic fixture hosts
  cover a PC read with and without administrator rights.
- What Code Integrity and Microsoft Defender already record, read through the existing `evtx` collector
  with no new read, field or reason (ADR 0059, accepted by the owner on 2026-09-30). One `context`,
  `experimental` rule: **Microsoft Defender recorded that its real-time protection was switched off**
  (event 5001), whose ordinary causes lead with the PC's maker, because both GitHub-hosted runner images
  measured carried one. Two timeline selectors, not rules, because both were measured on ordinary machines
  and the program does not read which file or what threat: the first and last time Code Integrity recorded
  Windows refusing to load a file (3033, 3077), and Defender's detections (1116, 1117). SS mode now shows
  those times on its timeline, and the consent screen, the app's consent text and `PRIVACY.md` say so.
  Each pins provider, channel and event id; the negative fixtures are the neighbouring ids (3089, 5000,
  5007) and the same id from another provider. No baseline holds either log, so the three have
  `rules/unconfronted.csv` rows. A Windows 11 PC recorded 476 3033 events on 15 days, 17 driver refusals by a
  Microsoft driver policy, and no 5001; a timed scan of the official 0.4.0 CLI there read all 414 logs,
  the Defender log 375th, inside the 30-second budget (20.9 s for the whole scan, on a warm file cache).
- The `autostart` collector: what Windows starts by itself (ADR 0060). Program services (`Type` `0x10` or
  `0x20`), `Run` and `RunOnce` values under `HKLM`, its `WOW6432Node` view and `HKCU`, and every `Exec`
  action of the scheduled tasks read from their XML files under `%SystemRoot%\System32\Tasks`, parsed by a
  new `rongroi_parsers::task` (`quick-xml`, already in the lockfile) with a fuzz target. Each entry reports
  where it is registered, whether it starts by itself, and the file it starts — its path, the kind of folder
  it is in and, outside the Windows folder, its SHA-256 and embedded signature under a 30-second budget of
  its own. **No argument is ever read into a report.** Without administrator rights the task files are
  refused, which is `not_admin` for tasks alone; one file refused to an elevated read is an `access_denied`
  gap for tasks alone. SS mode never shows a `Run` value's or a task's name (`view::SS_WITHHELD_FIELDS`).
  One `posture` rule, `experimental`: a program that starts by itself has no valid embedded signature and is
  outside the Windows and Program Files folders. The resolver's refusals are shared with `driver_service`,
  whose behaviour is unchanged. A host reads this account's SID, compared with a task's principal and
  never reported. The consent question, PRIVACY.md, both READMEs and both screenshare guides say what is
  read.
- The `defender_exclusion` collector: what Microsoft Defender is told not to scan (ADR 0060, section 9).
  The value names of `Exclusions\Paths`, `Processes` and `Extensions` under Defender's own key and its
  policy key, each with its kind, which key set it and, for a path or a process, whether it covers one of
  FiveM's three folders (a drive root included; never for a wildcard); of `IpAddresses` only the count,
  never an address. Refused without administrator rights (`not_admin`), as measured on a runner and a
  Windows 11 PC. One `posture` rule, `experimental`: a Defender exclusion covers a FiveM folder. The consent
  question, PRIVACY.md, both READMEs and both screenshare guides say what is read.
- The first rules that read the change journal's counts: four `context`, `experimental` rules for a
  deletion and for a rename in FiveM for GTA V Legacy's plugin folder and in FiveM for GTA V Enhanced's asi
  folder, each with a positive and a negative fixture (ADR 0047, amendment of 2026-09-30). Each row says
  the journal does not record which program changed a file. `baseline-elevated-win11` confronts the
  Legacy pair; no baseline describes Enhanced, so its pair has `rules/unconfronted.csv` rows. No rule reads
  the Prefetch, event log or Program Compatibility Assistant counts.
- Every `found` and `not_found` row of the change journal now shows the span the journal held when it was
  read — on one Windows 11 PC, 39 minutes, in two readings — or says it held no record, in both modes, so
  "not found" reads as "nothing within this span". The pairing is made in `rongroi-core::view`
  (`ReportView::row_bands`), so the CLI and the desktop app cannot disagree.

### Changed
- ADR 0058, parked by the owner on 2026-09-30: reading FiveM's own logs for the servers a PC joined, as a
  second `full`-tier collector, is not built. Two read-only measurements on a Windows 11 PC found no server
  endpoint in either edition's logs — join lines carry no address, name or port. The ADR records the log
  files' names, sizes, line formats and times, keeps the collector's design (a tolerant parser reporting
  `partial`, endpoints as server identities hidden in SS mode, no plugin names) as undecided
  recommendations, and states the measurement that would reopen it. ADR 0052's row for this source says it
  is parked.
- ADR 0060 (accepted 2026-09-30) records the design of the two collectors shipped above: an `autostart` collector for what Windows starts by itself —
  program services, `Run`/`RunOnce` under `HKLM`, its 32-bit view and `HKCU`, and scheduled tasks read from
  their files — with each file's path, SHA-256 and embedded signature, never a command line's arguments; and a
  `defender_exclusion` collector for Microsoft Defender's exclusions, readable with administrator rights only.
  Two `experimental` `posture` rules: a program that starts by itself with no valid embedded signature outside
  the Windows and Program Files folders, and an exclusion that covers a FiveM folder. The ADR records a
  GitHub-hosted runner's measurement under an elevated and a standard account, and a Windows 11 PC's under an
  elevated and a limited token, and the owner's nine decisions of 2026-09-30.
- ADR 0061 (accepted 2026-09-30, the owner deciding its eight questions) records the design shipped above: how old
  each trace source is, beside when parts of the PC were set up. A "trace ages" section lists, per source
  (each Event Log, Prefetch, BAM, PCA, the USN journal and FiveM's own folders), the oldest time it still
  holds, how much it holds, its ordinary retention with a reference or an "undocumented" mark, and the reason
  when it was not read — `not_admin` reads "not known", never empty. Anchors in the header are dates with their
  ordinary resets, never one "machine age": `InstallDate` is shown as "installed or last feature-upgraded".
  One cross-source statement, computed in the view and never a rule, puts FiveM's presence beside Windows'
  records of programs that ran, with the causes that produce the same result. No verdict, score or ranking;
  a reinstall and a new PC stay indistinguishable. A read-only probe on a Windows 11 PC found that a feature
  upgrade reset `InstallDate`, the Windows and profile folders, key write times and every Event Log's oldest
  record, while Windows Setup's record of earlier installations, the system drive root and the USN journal
  identifier read as a time all reached back more than seven years and agreed to the day; BAM held entries
  47 days old, and full Security and PowerShell logs reached back 2.3 and 0.2 days.
- A FiveM plugin folder on another drive than the Windows drive, whose change journal is the one read, is
  now reported with a new reason, `other_volume` — "this is on another drive, and this program reads only
  the system drive's change journal" — instead of `read_failed`, which SS mode always lists and no rule can
  declare. Nothing failed, so rules may declare it. It is the fourteenth reason, `usn`'s alone, in English
  and Thai in the CLI and the desktop app, and ADR 0030's table has its row. No second drive's journal is
  read (ADR 0047, amendment of 2026-09-30).

### Fixed
- A desktop app stopped before it could close — ended from Task Manager, for example — left its WebView
  profile folder, `%TEMP%\aeterna-rongroi-<process id>`, behind for good, because the folder is deleted
  only when the app exits normally. The app now deletes such folders when it starts: only
  folders named exactly as it names its own, never its own, never one whose process id is running, and
  none at all when the process list cannot be read. It runs after the scan, so it cannot change what that
  scan measured.
- Desktop app polish. About & code no longer stays a blank page when the program cannot answer
  it: it says the details could not be read and keeps its Back button. It no longer asks for the
  report header a second time. A count of 0 in the report summary, when chosen as a filter, says that
  no row is in that state instead of showing nothing. Each count's button is read as "7 found — …", not
  "7found — …". "Copied" goes back to "Copy link" after two seconds. Two identical observations, such as
  two copies of one program running, no longer share a React key. New strings are in English and Thai.

## [0.4.0] - 2026-09-21

### Added
- The `install_marker` collector and three rules for the named places a Windows modification installs
  (ADR 0057): Atlas' module and desktop folders and its registry key, ReviOS' own tool and wallpaper
  folders, and — read for its absence — the folder Windows keeps Defender's engine in. It answers every
  place on every machine, `present: true` or `present: false`, so a rule for them is confronted by a
  baseline. A folder is read for one bit and **what is inside it never reaches a report**.
- Three more settings on `posture` and a rule for each (ADR 0057): the speculative-execution
  mitigations, SEHOP and the kernel object-namespace protection — the switches a gaming tweak script
  flips, whoever wrote it. `not_configured` stays a different answer from `enabled`.
- The `os_image` collector and seven rules for what Windows says this installation is (ADR 0056): the
  edition and build values `winver` shows, the registered organisation, and the manufacturer, model and
  support link Settings shows — where the Atlas and ReviOS playbooks write their own name — and how each
  of eight services Windows ships with is set to start, or that its key is not there at all, which is
  what a pre-modified image that removed the component looks like. `RegisteredOwner`, a person's name, is
  not read. Every rule is `posture` and says in its own text that a person may run whatever operating
  system they like on their own PC.
- Listed counts: every report view carries how many of the evidence it lists are found, not found and
  not measured, and the text report prints them on one line above the evidence. Three numbers, never
  one (ADR 0045).
- The code link: the text report prints, above its closing footer line, where to read this binary's
  code — the commit of an official build, or the repository with a note that the code of an unofficial
  build is not known. Rule text now carries each rule's status and where its rule, fixtures and
  collector are in the repository, checked to exist by a test (ADR 0045).
- The desktop report reads in layers (ADR 0045). Three counts of what the view lists — found, not found,
  not measured — each a filter, sit above the rows with the sentence that no report proves a PC clean.
  Rows are grouped by collector under plain names; a match starts open with its ordinary causes, other
  rows start closed with the description cut to two lines, and the not-found rows of a group fold into
  one line. Each row opens technical details: the observation as a table, the rule id, status,
  collector, strength and reason code, and where the rule, its fixtures and its collector are in the
  repository. A new About & code screen shows the repository and this build's commit as copyable text and
  QR codes drawn in Rust, how to check a downloaded file, and why no button opens a web page. No plugin,
  no JavaScript dependency and no network code were added.
- The `usn` collector: the Windows drive's NTFS change journal, read on a volume handle that cannot write
  and through the two read control codes only, counted per folder other collectors read — records, and
  how many created, deleted, renamed or changed a file, with the first and last time. No file name,
  journal identifier or file number reaches the report. No rule reads it yet. `DeviceIoControl` and
  `CreateFileW` are each banned in `clippy.toml` outside one read-only wrapper, and `fuzz_usn` joins the
  fuzz smoke run (ADR 0047).
- `match_lists` in the rule format: a rule can keep a long list of values for one field in a CSV file
  beside `rule.yaml`, carried in the rules bundle and expanded into `match` when it loads. The reference
  pages name the file and its row count. Rule format version 3 (ADR 0048).
- The `driver_service` collector: every driver service registered with Windows, with its start setting,
  the path its `ImagePath` resolves to and the SHA-256 of that file. Every relative `ImagePath` is read
  under `%SystemRoot%`; a refused, unreadable or unresolved file leaves the hash a gap, and hashing stops
  after 30 seconds. No administrator rights are needed (ADR 0048).
- A vulnerable-driver rule (`posture`, status `test`): a driver service registered on the PC whose file's
  SHA-256 is one of 1,847 verified vulnerable-driver hashes from LOLDrivers at commit `1c60ea1`, vendored
  under Apache-2.0 beside the rule with how to rebuild it (`cargo xtask loldrivers`). A `found` row shows
  the hash; the data file gives the LOLDrivers entry. Hardware utilities install such drivers, and the rule
  says so (ADR 0046, ADR 0048).

### Changed
- The `os_image` rules no longer declare `access_denied`: a limited-token measurement on 2026-09-21
  read every value they need, so a machine that refuses one is shown to a reviewer as a row rather
  than counted in the scope line (ADR 0057, amending ADR 0056).
- SS-mode redaction knows more profile folders (ADR 0049). Besides `X:\Users\<name>`, it replaces
  `Documents and Settings\<name>` and its 8.3 short name, the same folders reached through a drive's
  administrative share, and the machine's own `ProfilesDirectory` when it has been moved. It reads `\` and
  `/` in any mix and run, applies `.` and `..`, and finds a second path
  written straight after a name. The scan reads `ProfilesDirectory` into the report header
  (`profiles_directory`, additive, schema stays at 1); an SS view and the header the app reads outside a view
  drop it. `redact_user_paths` is now `redact_profile_paths`. What is still not reached — a profile moved for
  one account on its own, paths without a drive letter, some 8.3 short names — is listed in `PRIVACY.md`.
- The desktop report header no longer shows the executable's SHA-256. It is on About & code, with the
  commit, the rules bundle SHA-256 and how to check a downloaded file (ADR 0045).
- The vulnerable-driver list is designed (ADR 0046, accepted): LOLDrivers' vulnerable drivers by SHA-256,
  matched against registered driver services as `posture`, vendored as a data file under its own licence.
  No collector code until its rights, `ImagePath` forms and cost are measured. Loaded modules, the
  Authenticode hash and Microsoft's blocklist switch are not read.
- The USN change journal is designed (ADR 0047, accepted): counts of records per folder other collectors
  already read, with file names dropped in the parser and no journal identifier in the report. The
  measurement on a GitHub-hosted runner found the journal readable on a handle without write access, and
  the collector is under Added.
- ADR 0046 and ADR 0047 carry measurements from a GitHub-hosted Windows Server 2025 runner under an
  elevated token, a restricted token and a standard account. Driver services and their files were readable
  without Administrators there, and hashing them took 15.5 seconds cold. The USN journal read on a volume
  handle opened without write access, returned only version 3 records, and matched folders by their 128-bit
  identifier; without Administrators the volume could not be opened.
- ADR 0046 carries measurements from a Windows 11 PC and the LOLDrivers count. Under the limited token all
  464 driver services were read and all 463 driver files hashed, including those in `DriverStore` and
  `Program Files`, and a relative `SysWOW64\` `ImagePath` the runner did not have was found. LOLDrivers at
  commit `1c60ea1` holds 1,865 distinct SHA-256 values for vulnerable drivers; 97 samples carry no file
  SHA-256.
- The `driver_service` collector is designed (ADR 0048, accepted): registered driver services with each file's
  SHA-256 and `Start`, a resolver that reads relative `ImagePath` values under `%SystemRoot%`, a 30-second
  budget, and a vulnerable-driver rule whose `match_lists` names a vendored file of 1,847 verified LOLDrivers
  hashes. Rule format version 3.
- A directory listing returns each entry's size and its creation and last-write times, read from the
  listing without opening the entry and kept in whole seconds, as a basis for showing when FiveM's cache,
  log and crash folders changed. The last-access time stays unread. Fixture hosts can describe the three
  values, and refuse a directory with a size or a time with a fraction of a second. No collector emits the
  values yet, so reports are unchanged (ADR 0050, accepted).
- The timeline (ADR 0051, accepted): both front ends list the times a report holds, oldest first, with
  when the scan ran and when Windows started as anchors, the span each event log and the change journal
  could see, and the sources whose times could not be read — including the change journal's `not_admin`,
  which reached no output before. Self mode's timeline holds every time the scan read. SS mode's holds the
  times of the evidence it lists and what **timeline selectors** select: rule files with `role: timeline`
  (rule format version 4) that make no evidence and no count. Nine ship: FiveM and GTA V executables by
  name in Prefetch, BAM and PCA (`experimental`), each watched folder's journal times, each event log's
  oldest and newest record, and FiveM's folder activity. The consent question and PRIVACY.md name what the
  SS timeline shows, program by program. The desktop groups rows in an order the core now decides. A rule
  on Prefetch, BAM or PCA that matches `name` or `path` is now refused when the bundle loads (ADR 0034).
- Two scan tiers (ADR 0052). A **full scan** reads more than the standard one, and only when the player
  says yes before it starts, in the process that reads: `scan --full` asks on standard error and only
  `yes` starts it; the desktop app's "Full scan" button starts a new copy with the same token, which asks
  in a Windows dialog before any collector runs and before any WebView exists. No flag answers for the
  player. In a standard scan a `full` collector is not called: its rules are unmeasured with the new
  reason `not_consented`, a scope statement said once above the evidence. The header carries `scan_tier`.
  A field a `full` collector declares sensitive is shown in SS mode as `%SERVER_IDENTITY%` or
  `%ACCOUNT_IDENTIFIER%` unless the player agreed to show that kind, a separate question, default no.
- The first `full` collector, `fivem_servers`: the name of each server cache folder FiveM for GTA V
  Enhanced keeps, with its creation and last-write times, and one `context` rule that lists them
  (ADR 0055). What the name is made from is not known.
- ADR 0052 records a Windows 11 measurement: under UAC's default settings, a process started with
  `CreateProcessW` from an elevated copy is elevated, and from a standard copy is standard, with no consent
  prompt in between. A desktop copy started for a full scan neither gains nor loses administrator rights.
- `fivem_dir` reports FiveM's log, crash and cache folders in both editions as folder activity — how many
  files and subfolders, their total size, the earliest and latest file times, and the folder's own times —
  and each Enhanced server cache folder's creation and last-change times and entry count, with no file or
  folder name. No rule reads them: Self mode lists them and SS mode counts them. The consent question and
  PRIVACY.md say so (ADR 0053, accepted).
- The `net_config` collector: the settings that decide where network traffic goes, never a record of
  where it went (ADR 0054). Of the hosts file, found through `DataBasePath`, it counts the lines in effect
  and reports only the lines that give a name under `cfx.re`, `fivem.net` or `rockstargames.com` an
  address, with the address and its kind; of the current user's proxy, whether it is on and whether a
  server or a setup script is set, never their addresses; of the Windows Firewall rules, how many there
  are and, for each rule for a program in a FiveM folder, its action, state, direction, protocol,
  profiles and program path, never its name or description. SS mode never shows a hosts line's address,
  only its kind (`view::SS_WITHHELD_FIELDS`). One `posture` rule, `experimental`: the hosts file gives a
  FiveM or Rockstar name an address. The consent question, PRIVACY.md and both screenshare guides say what
  is read. The owner decided that no record of where traffic went is read: not SRUM, the DNS cache, the
  live TCP table, the firewall log or a packet capture.
- ADR 0054 records a second Windows 11 measurement: the hosts file's folder (`DataBasePath`), the proxy
  values and the firewall rules key all read the same with and without administrator rights; FiveM's four
  firewall rules include two for GTA V Enhanced's executable inside FiveM's folder, so the collector finds
  FiveM's rules by folder rather than by file name.
- ADR 0052 and ADR 0055 record the measurement of the shipped full scan on that PC: the dialog a copy
  started with `--full` shows appeared 266 ms after the process started, as the foreground window and
  topmost, and closing it gave the standard scan; `scan --full` answered `yes` read the Enhanced server
  cache folder the same with an elevated and with a limited token, so that read needs no administrator
  rights. Driving the desktop start screen's "Full scan" button was not measured: from the window handle,
  UI Automation lists only the `WebView2` control's own button, not the page's.

### Fixed
- A `SYSTEMTIME` value in an Event Log record whose milliseconds were above 4294 overflowed a `u32` in the
  vendored `evtx` crate: a panic in a test or fuzz build, and in a release build a silently wrapped value.
  It is now refused like every other value above 999, the record is rejected and the rest of the chunk is
  read. Found by `fuzz_evtx` in CI; the fourth patch in `third_party/evtx` (PROVENANCE.md).

## [0.3.0] - 2026-09-14

### Added
- Two negative fixtures for the log-clearing rules, each the shape an ordinary log holds from the Event Log
  service without anyone clearing it: `1100` and `1101` on Security, and `30` plus the classic `EventLog`
  provider's start and stop records on System, both measured on ordinary Windows 11 machines. Widening either
  rule to one of those event ids now fails `cargo xtask check-rules`. The owner decided not to build a machine
  to capture a publishable log for a baseline; `rules/unconfronted.csv` records that.
- The pinned `FiveM.exe` signing certificate can no longer go stale silently (ADR 0036, amendment of
  2026-09-14). `rules/certificate-pins.csv` records each certificate an `allow` names with its subject,
  validity and measurement date; `cargo xtask check-rules` requires a row for every such entry and none
  for a certificate no rule allows, without reading a clock. A new monthly workflow, `certificate pins`,
  runs `cargo xtask check-pin-expiry`, which fails 90 days before a rule's newest pinned certificate
  expires — for the certificate pinned today, from 2027-06-07. It is not a required check and does not
  run on pull requests. It watches the last date the certificate can sign, not the day the publisher
  actually switches, which nothing here can see.
- Two `posture` readings and two rules (ADR 0038). `secure_boot_firmware` is Secure Boot as the firmware's
  own UEFI `SecureBoot` variable reports it, beside the registry's `secure_boot`; reading it enables
  `SeSystemEnvironmentPrivilege` in this program's own token for the read and puts it back, and without
  administrator rights it is `unmeasured / not_admin` — measured on one Windows 11 machine, elevated and
  under a limited token. The rule `secure-boot-firmware-disagrees` (`experimental`) is the registry saying
  on while the firmware says off. `script_block_logging` is the Windows PowerShell machine policy as
  `enabled`, `disabled` or `not_configured`, which are three different statements; the rule
  `script-block-logging-disabled-by-policy` (`experimental`) matches only a policy written to off. Kernel
  DMA Protection was considered and is **not** read: Microsoft documents no programmatic interface for
  its state, and the ADR declines to ship a guessed structure. The Windows CI job checks that the firmware
  read leaves the privilege as it found it and agrees with `Get-SecureBootUEFI`.
- **Script block logging policy, per engine and per hive** (ADR 0038, amended 2026-09-14). `posture` now
  also reports `script_block_logging_user` (Windows PowerShell's per-user policy), `script_block_logging_pwsh`
  and `script_block_logging_pwsh_user` (PowerShell 7's, following its `UseWindowsPowerShellPolicySetting`),
  and three `experimental` rules match each set to off. A per-user field is `machine_takes_precedence` when
  that PowerShell takes its policy from the machine hive and never reads the user's. The per-user reads are of
  the Windows account the scan runs as — after a restart with another administrator's password, that
  administrator's — so a live host now opens `HKCU` besides `HKLM`, and nothing else; the consent question,
  `PRIVACY.md` and the screenshare guide say so. Every mapping follows what Windows PowerShell 5.1 and
  PowerShell 7.6 were measured to do on the Windows CI runner, where a new step writes each case, runs both
  engines and counts event 4104, and the CLI's reading is printed beside it.
- The Windows CI job records Microsoft Defender's state and what its Operational log recorded while this
  program enabled `SeSystemEnvironmentPrivilege` for the firmware read (ADR 0038). With real-time protection,
  behaviour monitoring and download scanning switched on, 38 such processes in 15 minutes left no detection
  and no event naming them. One Defender configuration on one runner; nothing about other security products.
- The report header says when Windows last started counting, so the times on other rows can be read
  against it (ADR 0039): `boot_time`, the scan's clock minus `GetTickCount64`, or `unmeasured` with a
  reason — never a guessed time. It is context, not evidence, and no rule can read it. It is shown in both
  modes and named in the consent question. The CLI and the app print it as one line with its caveat on
  the same line: a "Shut down" with Fast Startup (the Windows default), sleep and hibernation do not
  reset it, so a start days before the scan is ordinary. On a real Windows 11 machine it agreed to the
  second with `Win32_OperatingSystem.LastBootUpTime`, with and without administrator rights, while the
  System log's own start record was 7 hours away because the clock had been changed since; the
  screenshare guide now says both.
- **The first rules on `fivem_dir`** (ADR 0036), all `experimental`. For Legacy's plugins folder and,
  separately, Enhanced's `asi` folder: a file with no embedded signature that verifies here, and a file
  with a valid one, each naming what Windows said. A file whose signature could not be checked at all is
  its own row, so a failed check is shown rather than falling to "not found" under the others. Every rule
  says in `falsepositives` that these folders ordinarily hold ReShade, ENB, overlays and their text files;
  the Enhanced rules say that the folder is not known to be loaded. No `allow` entry for any plugin: none
  was measured from a published file. In SS mode the files in these folders are now shown, redacted,
  where they were only counted.
- **`fivem_dir` reads `FiveM.exe`** in each edition's program folder under `%LOCALAPPDATA%`, with the same
  hash and signature check, and two rules pin it: `FiveM.exe` with no embedded signature that verifies,
  and `FiveM.exe` validly signed with a certificate other than the one both editions carried when
  measured on 2026-09-13 ("Rockstar Games, Inc.", valid 2026-07-21 to 2027-09-05). That certificate will
  be renewed, and the rule's text tells a reviewer what the row then means and what to do. Measured on
  one real Windows 11 machine, elevated and under a limited token, and every rule was made to fire there
  on copies of real files in a scratch folder. The consumer and elevated baselines describe `FiveM.exe`
  as measured; the two unsigned-plugin rules are recorded in `rules/unconfronted.csv`.
- Signature checking, without the network (ADR 0035). `fivem_dir` reports, for each file in FiveM's plugin
  folders, what Windows says about the Authenticode signature embedded in it: `valid` with the signer's
  name and the SHA-256 of the signing certificate, `no_embedded_signature`, `invalid`, or
  `unverifiable_offline`. `WinVerifyTrust` runs with no revocation checking and URL retrieval from the
  local cache only. Checking a signature is the one read in this program that Windows could take to the
  network by itself, where `cargo deny` and every lint are blind, so the Windows CI job switches the
  CAPI2 log on and fails if the offline tests leave a network retrieval (event 53) behind — beside a
  positive twin that must leave one. On a real Windows 11 machine the check agreed with PowerShell on
  the signing certificate of an embedded-signed executable, called a copy with one changed byte
  `invalid`, and found nothing embedded in a catalog-only Windows file. It also showed that PowerShell's
  `Catalog` does not mean "nothing embedded": `explorer.exe` has both.
- `fivem_dir` reads FiveM for GTA V **Enhanced**, which installs separately and keeps its user data under
  `%APPDATA%` rather than `%LOCALAPPDATA%`. On a machine with only Enhanced, the collector used to report
  that Legacy's plugin folder was absent and nothing about the one it never looked in. It now reads
  Enhanced's `gta5enhanced\asi` folder under `location: enhanced_asi`, and reports each folder of both
  editions — listed, absent or unreadable — by name. That the Enhanced client loads from that folder is
  **not established**; the ADR says what was and was not found. `gta5enhanced\mods` is not read.
- A screenshare guide, in English and Thai (`docs/screenshare-guide.md`, `docs/screenshare-guide.th.md`),
  for staff checking a PC over a screenshare and for the player being checked. It covers getting and
  verifying the real file, administrator rights, running SS mode, reading each row, what each of the six
  rules' ordinary causes are, what SS mode withholds and why, and what a report does not mean. It is the
  M3 item README listed as planned, and the one `CONVENTIONS.md` §8 once said existed when it did not.
  Two things the guide found are written into it rather than papered over: the CLI writes its SS-mode
  consent question to the same output as `--json`, so `--json > report.json` hides the question from
  the player; and `--elevate` scans in a new console window this project has not checked stays open.
- A rule reference, in English and Thai (`docs/rules-reference.md`, `docs/rules-reference.th.md`), so
  that a reviewer or a player can read what every rule looks at without opening its YAML: title, id,
  collector, strength, status, each `match` condition in words with its operator and whether case
  matters, `retention`, `unmeasured_when`, `falsepositives`, `allow` and references, grouped by
  collector and category. The pages are generated by `cargo xtask rules-reference` from the bundle the
  program embeds, loaded by the same code, with the Thai text from `rules/i18n/th.yaml` and the words for
  a strength or a reason from the desktop app's `report.json`. The `rust (ubuntu)` job runs
  `cargo xtask rules-reference --check`, so a pull request that changes a rule without regenerating the
  pages fails, with an error naming the command to run.
- ADR 0040: reports are not signed. A key inside an executable anyone can build is readable by the
  person whose report it signs, a verifier that is the same executable checks itself, and a Windows
  modified to lie would have a real key sign the lie. The official-build marker (ADR 0007) and the
  release attestation (ADR 0008) say where a binary came from, not whether a report reflects the
  machine; watching the scan run is the control. Both screenshare guides gain §11, "What a report does
  not prove about itself", PRIVACY.md says a report file is not signed, and the ADR lists what would make
  the question worth asking again without promising it.
- Three rules about the state of a Prefetch or event log **file** rather than a record in it, all
  `experimental` and `tamper` (ADR 0037, ADR 0042): a `.pf` file marked read-only, an `.evtx` file marked
  read-only, and a log file whose records belong to a channel that the Windows Event Log service writes
  to a different file. Reading them needed two new reads, both disclosed in the consent question:
  **one attribute bit** of each `.pf` and `.evtx` file, amending ADR 0009's "no attributes", and **what
  the Event Log service states about a channel** — its file and its maximum size — through
  `EvtOpenChannelConfig`, a new host source. That question is asked on a thread of its own and charged
  to the `evtx` 30-second budget, so an Event Log service that never answers ends the collection with
  the configuration `unmeasured / budget_spent` instead of stalling the scan. The registry was measured first and rejected: on one Windows
  11 machine no `WINEVT\Channels` key named a file, and the registry's `MaxSize` disagreed with the size
  Windows uses on 18 of the 94 keys carrying one. On that machine, elevated, all three rules were
  `not_found`: 243 `.pf` and 413 `.evtx` files none read-only, and 148 of 148 logs with records at the
  path their channel is written to. `max_size_bytes` is reported and **no rule reads it**: Windows'
  documented minimum, 1 MiB, is the size 1 166 of that machine's 1 243 channels had, so there is no
  "unusually small" to write down.
- `prefetch` reports its own configuration as an observation — whether the folder is `listed`, `absent`
  or `unreadable`, and the `EnablePrefetcher` value, left out when the registry holds none (ADR 0037).
  Both used to reach the report only as the reason a rule could not be answered. No rule reads either:
  a Windows 11 PC had the value at 3 and GitHub's Windows CI image has no value at all.

- The Windows CI job suspends the Event Log service and runs a scan, which must finish and report the
  configured-path rule as `unmeasured / budget_spent` (ADR 0042 §5). The bound on the channel-configuration
  reads had been shown only against a fixture reader that never answers.
- Amcache is decided against for now (ADR 0041, accepted): no collector and no hash rules until a hive
  reader meets this repository's parser bar, and then only hashes already published elsewhere, each
  with its source.
- `clippy.toml` bans the four calls that write UEFI firmware variables. Reading the Secure Boot variable
  enables `SeSystemEnvironmentPrivilege` in this program's own token, and that privilege permits writes too
  (ADR 0038, now accepted). `AGENTS.md` hard rule 2 names the token as the one thing a collector may change.

### Changed
- `script_block_logging` follows what Windows PowerShell 5.1 was measured to do with the value rather than
  its type alone (ADR 0038, amended 2026-09-14): a `REG_SZ` holding 1 or 0 is `enabled` or `disabled`, as a
  `REG_DWORD` or `REG_QWORD` is, where it was a `read_failed` gap before; a value holding any other number or
  string, or of another type, is `not_configured`, where it was `read_failed`. The rule's text now says what
  was measured: with the policy off, 5.1 also stops recording the script blocks it otherwise logs by itself.
- No rule declares `access_denied` any more (ADR 0032, amended). Eleven rules did, in lines never checked
  against their collectors. Each was: on `evtx` and `prefetch` the reason means a refusal **with**
  administrator rights, which two elevated scans never met; the `posture` registry keys grant every
  account read access and a limited-token scan read them; and the test-signing and TPM queries never
  report a refusal at all. A refusal on any of these rules is now a row SS mode lists instead of a number
  it counts. A scan without administrator rights still reads as `not_admin`, which stays declared where it
  was. No rule's matching or text changed.
- `cargo xtask check-baseline` no longer counts a rule as confronted by an observation that differs from it
  only in the collector's discriminator, `fivem_dir`'s `location` (ADR 0033, amended; ADR 0044). The two
  valid-signature plugin rules were "confronted" only by the baselines' `FiveM.exe`, which is about
  another place: with `location: plugni` written into the Legacy rule and its fixtures every gate still
  passed. Both rules now carry an honest `rules/unconfronted.csv` row, which ends when a baseline holds a
  plugin file measured from a published release. **The gate measures two fewer rules than it said it
  did**; no fixture was invented to change that.
- **A signature whose chain ends at a root this PC does not trust is `unverifiable_offline`, no longer
  `invalid`** (ADR 0035, amendment of 2026-09-14). Measured on the Windows CI runner with a root deleted
  from every certificate store it was in: a genuine signature that does not carry its root answers
  `CERT_E_CHAINING`, and one that carries it answers `CERT_E_UNTRUSTEDROOT` — the same code a self-signed
  signature gives — with no network retrieval in either case. Offline the two cannot be told apart, so a
  genuine `FiveM.exe` on a PC that has not fetched its publisher's root no longer reads as a signature
  that does not verify. No rule outcome changes: every rule that reads `signature` matches both values;
  a self-signed signature is now shown as `unverifiable_offline`. The CI step and its live test assert the
  measured codes; the three "no embedded signature that verifies" rules say what that value covers.
- **Rule format 2.** `allow.signer`, a certificate subject's name, is replaced by
  `allow.signer_cert_sha256`, the SHA-256 of the signing certificate (ADR 0035). Code-signing certificates
  stolen from NVIDIA in 2022 signed malware under NVIDIA's own name, so a name-based exclusion would have
  exempted it. No rule used the old field; one that did would no longer parse, which is why
  `RULES_SCHEMA_VERSION` is now 2.
- M2 is complete as scoped, and no Prefetch, BAM or PCA rule is planned (ADR 0034). The three
  collector ADRs each deferred that rule as "a separate decision" and nobody made it. What those
  collectors emit names a program only by file name or path, `allow` compares only `sha256` and
  `signer`, so such a rule cannot exclude a legitimate program of the same name and a rename defeats
  it. **No gate refuses it**: a throwaway `prefetch` rule naming one executable passed both
  `check-rules` and `check-baseline`, while a `pca` rule on `\Downloads\` failed `check-baseline` as
  the baseline intends. `CONVENTIONS.md` §6 records the rule as enforced by review. README's milestone
  table now lists M1 and M2 as released in 0.2.0 instead of "merged, not released" and "0.1.0 is the
  only release so far".
- A PC with no Prefetch folder is now a `prefetch` run that was **measured**, with every field about a
  record gapped by the reason it used to be `Unmeasured` for (`source_absent`, or `service_disabled`),
  instead of an `Unmeasured` run with nothing in it (ADR 0037). A rule on a Prefetch record comes out
  exactly as before; the difference is the new configuration observation, listed in Self mode.

### Fixed
- Every ordinary PC reported BAM `intact: false`, with two `read: failed` rows per account in Self mode.
  Each account key under `bam\State\UserSettings` holds, beside its program records, two `REG_DWORD`
  values named `Version` and `SequenceNumber` that Microsoft does not document, and `bam` counted them as
  records it could not read. They are now counted in a new account field, `metadata_values`, and no
  longer in `values` or `rejected`; a value with one of those names that is not a number is still
  refused and shown. Measured on every account key of one Windows 11 machine (build 26220), and the same
  two refusals per account were in a 0.2.0 report from another (build 26200) (ADR 0023, amended). No
  rule reads BAM, so no evidence changed.
- One FiveM folder that could not be listed made **every** `fivem_dir` rule `unmeasured`, including the
  rules about folders that were read (ADR 0036 recorded it). A gap can now be confined to one place a
  collector reads, keyed by the field that says which place — `fivem_dir`'s `location` (ADR 0044). The
  rules that could match in the unreadable place stay `unmeasured`, the rule for a file whose signature
  could not be checked among them; the others answer from the places that were read. On the fixture
  where Legacy's program folder is denied, four of the seven rules that SS mode used to list as "could not
  check" are now `not_found` about folders that were checked. When no place at all could be read, every
  rule is `unmeasured` as before. No other collector declares such a field, and no report snapshot
  changed.
- The SS-mode consent question named the wrong scan. In the CLI and in the window app it said the
  check reads "machine security settings"; since 0.2.0 it also reads the programs running, FiveM's
  plugins folder, what Prefetch, BAM and the Program Compatibility Assistant recorded about programs
  that ran, and how many events of each kind the event logs hold. A player agreed to a narrower check
  than the one that ran. Both now list every kind of source, in the words `PRIVACY.md` uses. The window
  app's version says the reading already happened, which is true: it scans before its window opens. A
  test keyed by collector id fails when a collector is added without the question saying so.
- The CLI asked its SS-mode consent question on standard output, the stream `--json` writes the report
  to. `scan --mode ss --json > report.json` put the question into the file and left the program waiting
  for an answer to a question the player could not see. The question, the refusal line and the
  `--elevate` status lines now go to standard error, and a test runs the binary and parses standard
  output as JSON.
- `scan --elevate` in the CLI lost its report. The copy it starts runs in a console window of its own,
  and on a real Windows 11 machine that window closed less than a second after the scan finished. The
  copy now waits for Enter before it exits, and prints an error before waiting rather than after. The
  same measurement showed the window open with the report in it 5 seconds after the prompt appeared,
  and closed after Enter (ADR 0012, amended). The path through the UAC prompt itself was not run,
  because a program cannot answer the prompt.
- `PRIVACY.md` told the reader that nothing is stored "unless you click **Export**". No export or save
  button exists in the window version; the only file is one a person redirects CLI output into.
- An Event Log service that did not answer took the other `evtx` rules down with it. With the service
  suspended on the Windows CI runner, the question about a channel's configuration waited out the whole
  30-second `evtx` budget, and `event-log-file-cleared` and `event-log-file-read-only` — which read only
  the logs — came out `unmeasured / budget_spent` beside the configured-path rule. The questions now have a
  5-second bound of their own that is not taken from the 30 seconds; once it is spent the service is not
  asked again, only `configured_path`, `at_configured_path` and `max_size_bytes` are gapped
  `budget_spent`, and every log is still read (ADR 0042, amended). The bound was set against a
  measurement: on one Windows 11 machine the same two properties of all 1 243 channels took 237 ms in
  total. The CI step now also requires the other `evtx` rules not to be `budget_spent`.

## [0.2.0] - 2026-09-13

### Changed
- Every CI job has a `timeout-minutes`, and `cargo nextest` fails a test that stops making progress
  instead of running out the job's clock. Only the fuzz job was bounded. The vendored `evtx` parser's
  cycle-guard regression test says in its own doc comment that a regression there is a **hung** test
  rather than a red one, and removing the guard confirmed it — the test was still running after 100
  seconds. Without a bound the answer to that regression was the runner's six-hour default, on a job
  that then reports only that it timed out.
- The Windows live smoke prints the `rule_id` and collector of every evidence row, not the state of the
  posture rows alone. Four lines reading "found / found / unmeasured / found" said a machine had been
  measured and not which rule saw what.
- Documentation caught up with what the gates and one real Windows machine now say. "Needs admin" in
  `docs/architecture.md` is a measurement for PCA, BAM and Prefetch instead of "unverified" or "not
  measured"; the README milestone table no longer says no collector reads the four parsers; and
  `docs/rules-authoring.md`, `CONVENTIONS.md` and `AGENTS.md` describe the baseline gate's second
  question — was this rule ever put one — rather than only its first.

### Fixed
- `cargo xtask check-baseline` was green for two rules it had never compared to anything (ADR 0033).
  The gate fails only on a rule that *matches* a baseline, which a rule that was never put a question
  to satisfies for free: the only Event Log sample in this repository is a LanguagePackSetup log, so
  the two log-clearing rules — which name the `Security` and `System` channels — agreed with none of
  their three conditions on every baseline and would have passed however they were written.
  A transposed letter in that `channel:` value passes every gate too, as long as the rule's own fixtures carry the same transposition — which is what happens when one person writes both. Each rule must now also be **confronted**: some baseline
  observation has to carry the fields the rule's `match` names and come within one unsatisfied
  condition of firing it. A rule nothing confronts fails unless `rules/unconfronted.csv` carries a row
  giving a reason and what would end it, and the row itself fails once a baseline does confront the
  rule — so the fixture that closes a hole also deletes the note that recorded it. The two
  log-clearing rules have rows today: the hole is not closed, it is now reported on every run instead
  of only in an ADR.
- A failed read was counted instead of shown, if a rule happened to declare it (ADR 0032). All four
  rules that ship today named `read_failed` in `unmeasured_when`, in lines written before anything
  read that field; once ADR 0027 gave those lines teeth, a registry value this program genuinely
  could not read became a number in SS mode rather than a row. `read_failed` now joins `partial` and
  `budget_spent` as a reason a view lists whatever the rule said — all three say the artifact was
  reachable and the read of it did not finish, which is a fault rather than a kind of machine — and
  `cargo xtask check-rules` refuses a rule that names any of them, so the line cannot come back. On a
  fixture host whose registry cannot be read, an SS view that showed nothing now shows the two rules
  that could not be measured. `access_denied` stays declarable: a scan without administrator rights
  is an ordinary machine, not a fault.
- Twelve words for what could not be measured, where there were eight (ADR 0030). `source_missing` made
  two opposite statements and is now `source_absent` ("this PC has no such record to read") and
  `source_empty` ("the place this is kept is there and holds nothing"); `partial`, `not_attempted` and
  `budget_spent` are new; `not_on_this_os` and `service_disabled` existed as words with no producer and
  now have one each — PCA on a Windows older than 22H2, and Prefetch with `EnablePrefetcher` switched
  off. A Prefetch folder that was half read reported `not_found` — "looked for and not there" — and now
  reports `partial`. Every reason has a one-line wording a non-expert reads, in English and Thai, and
  none of `source_empty`, `service_disabled` or `not_on_this_os` is a finding: Windows empties BAM of
  entries older than seven days at every boot, and a Prefetch folder is routinely emptied by an
  optimiser the player ran. SS mode always lists `partial` and `budget_spent`, whatever a rule
  declared, and states `not_attempted` once above the evidence as it already did `not_admin`.
- Two gates that could not fail (ADR 0026). `cargo xtask check-rules` now rejects a rule whose
  `collector` is not a collector in this build, or whose `match` names a field that collector cannot
  emit — a misspelling used to ship as a rule that is `not_found` on every machine, which this program
  shows a player as evidence that something was looked for and was not there. The vocabulary comes from
  a new required `Collector::fields`, bound to what each collector really emits by a test over every
  fixture host. And `cargo xtask check-baseline` gains `fixtures/hosts/baseline-elevated-win11`, the
  first baseline on which `pca`, `prefetch`, `bam` and `evtx` are `Measured` rather than `Unmeasured`:
  until now a rule for any of those four passed that gate whatever it said. The four rules that ship
  today pass both unchanged.
- A rule's `match` compared strings byte for byte, so a rule naming `C:\Windows\Temp\x.exe` did not match
  an observation carrying `C:\WINDOWS\Temp\x.exe` and reported `not_found` — a silent miss shown as a
  thing looked for and not there. Strings now compare without regard to ASCII case; a rule names in
  `cased` any field it wants compared exactly, and a rule that says nothing gets the safe comparison.
  Numbers, booleans and null are unchanged and are still never coerced. No shipped rule's behaviour
  changes (ADR 0025).
- Vendored `evtx`: a `u16` multiplication in `binxml/name.rs` that overflows on a name length above
  32767. Under overflow checks it panics; in an ordinary release build it wraps silently, leaving
  `data_size` short and the cursor in the wrong place with nothing reporting it. The patch widens
  before multiplying, so an implausible length becomes an out-of-range seek and the chunk is refused
  like any other damaged chunk. `fuzz_evtx` found it on `dev` minutes after the pull request that
  introduced the parser had merged with that same job green — the fuzzer takes a random seed, so the
  regression test added for it is deterministic rather than a saved crash input.
- Vendored `evtx`: a crafted `.evtx` input made the Event Log parser **not return** — past 300 s under
  the sanitizer, past 600 s without. A chunk's string table is a set of linked chains, and the walk of
  them guarded only against an entry pointing at itself, so a chain closed into a cycle of two or more
  was walked forever, overwriting the same cache keys each time round — which is why memory never grew
  and no allocator alarm fired. The walk now stops at a position it has already cached, and that loses
  no string. This defect was recorded here as open with its location not found; both saved reproducing
  inputs now parse, and `docs/testing.md` records the exception as closed rather than open. One fixed
  defect is not a proof that this parser cannot hang, and neither document claims it is.

### Removed
- The `application-no-crc32.evtx` Event Log fixture, on finding that it carried a real machine SID
  (`S-1-5-21-…-1000`, the first user account of a real computer) in its chunk string table. It had been
  vendored and committed on the strength of a byte scan that missed it, under a provenance document
  asserting no such SID was present — an assertion that was wrong in both directions, since the
  well-known `S-1-5-18` it did claim was not there either. `fixtures/evtx/PROVENANCE.md` records the
  correction rather than quietly dropping the file. The `EventID`-as-object case it covered is now a
  unit test over `scalar`/`number`, and two tests that asserted the absence of strings only that file
  contained were trimmed, since such an assertion passes whether or not the parser works.

### Added
- The first two rules that read the Event Log, both `strength: tamper` and both `status: experimental`
  (ADR 0031): the Security log's own record that it was cleared (event 1102), and the System log's record
  that some log file was (event 104). Each pins `provider` and `channel` beside the id, because an event
  id is unique only per provider and 1102 is also an Exchange engine update and an RDP client event; each
  says in its own text that the two rows can be one action, since clearing the Security log can be
  recorded in both logs and the engine has no way to de-duplicate them. `falsepositives` leads with the
  gaming "optimiser" that clears every log on the PC in one click, which is the dominant innocent cause in
  this population, and `retention` says that a later clearing removes the record of an earlier one, so
  finding nothing means very little. A third rule — "the Security log is empty" — is **deliberately not
  written**: cleared, rotated at the size cap and never enabled are not separable from an `.evtx` file.
  `cargo xtask check-baseline` cannot measure either rule, because the one Event Log sample in this
  repository is a LanguagePackSetup log; `docs/testing.md` records that as an open false green.
- Four operators for a rule's `match`, written `field|operator` (ADR 0029): a value list meaning **or**,
  `gt`/`gte`/`lt`/`lte` on numbers and on timestamps, `startswith`/`endswith`/`contains` on text, and
  `exists`, which tells a field that was withheld from one that is absent from one nobody could read.
  Text operators fold ASCII case and `cased` still turns that off per field; timestamps are parsed rather
  than compared as text, because the collectors emit two shapes and the text order puts the later instant
  first. **A field in the run's `gaps` makes the rule `unmeasured` under every operator** — `exists: false`
  checks it before matching, since a field nobody could read is also a field that is not there.
  `check-rules` rejects an operator that is not one of these, an empty value list, a `cased` entry `match`
  compares no text of, and an operator the field's declared kind cannot take; `Collector::fields` now
  declares that kind. The four shipped rules are unaffected.
- Reports now show what the rules already said (ADR 0027). Every row carries the rule's `description`,
  and a `found` row the `falsepositives` list of what legitimately produces the same evidence — both
  were mandatory in every rule, translated into Thai, rejected by CI when empty, and rendered nowhere.
  `unmeasured_when` now does something: a reason the rule named is counted in SS mode, one it did not
  name is listed, `hidden.unmeasured` splits into expected and unexpected, and missing administrator
  rights is one scope statement above the evidence instead of a row per rule. `check-rules` rejects an
  `unmeasured_when` reason the collector cannot report. The report format gains fields and no schema
  bump, as `own_traces` and `unmatched` did; the evidence states are still exactly three.
- The `evtx` collector now reports each log's **own state** beside the events in it — the time and record
  id of the oldest and newest surviving record and the size of the file — and, per folder, how many logs
  read held no record and how many channels have any. A rule about a cleared log has to match the log,
  not one event: a gaming "optimiser" script clears every channel in one click, so a folder of empty logs
  is evidence **for** that benign explanation and never corroboration. Each field's innocent explanation,
  and the candidates rejected for having none, are in ADR 0028.
- The `evtx` collector, the last of the four parsers to reach the product: it reads every `.evtx` file
  in `%SystemRoot%\System32\winevt\Logs` and reports, per log, **how many events of each kind** it
  holds — channel, provider, event id, level, a count and the first and last time one was written —
  plus how much of the log decoded. Records are counted, never listed: a real log holds tens of
  thousands. No event's payload reaches the collector, because the parser drops it and with it the user
  names, host names, addresses, SIDs and command lines an event carries. A log that was denied, is
  larger than a host reads in one piece, or was not reached inside the collector's 30-second budget is
  **named in the report as one that was not read** and gaps the run, so a rule reports `unmeasured`
  rather than "nothing was found in the log" — an Event Log nobody could read is what someone who
  wants it unexamined would arrange. The parse runs on a worker thread so that a log that does not
  parse costs the collection its budget rather than the whole program, which until now had no window
  on screen while it scanned. No rule reads it yet (ADR 0024).
- The `bam` collector: it enumerates the Background Activity Moderator's per-account keys under
  `HKLM\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings` and reports, per registry value,
  the program's name, when BAM last saw it run, the parser's moderation state and how many bytes the
  value held — that last one because whether a value is still the documented 24 is the first sign of a
  layout this repository has never confirmed on Windows 11. **No part of the account's SID goes out**,
  hashed or otherwise: it identifies one account and one Windows installation, and the report says how
  many accounts had records instead. A path is emitted only when it begins with a drive letter, the one
  shape SS-mode redaction can reach. An absent BAM key is `source_absent`; a key that is there and
  holds nothing is `source_empty` with `values: 0`. No rule reads it yet (ADR 0023).
- Hosts can enumerate the registry and read a value's bytes: `RegistrySource` gains `subkeys`,
  `value_names` and `read_bytes`, which is what BAM needs and what no other artifact does — its value
  *names* are executable paths and its value *data* is the artifact. A key or value that is not there
  is an answer rather than a failure, as it already is for a file. Each value is bounded at 64 KiB and
  a larger one is refused whole rather than truncated; the count of subkeys and of values is
  deliberately not bounded, because a partial enumeration would read as "there was nothing else". A
  fixture writes a binary value as a map with `content:` or `from:`, the pair a file entry already uses
  (ADR 0022).
- The `prefetch` collector: it lists `%SystemRoot%\Prefetch` and reports, per `.pf` file, the
  program's name, how many times Windows recorded it running, how many run times the file still held
  and the newest of them, plus one account of how many files the folder held and how many decoded —
  an emptied Prefetch folder is `files: 0`. **The files each program loaded and the volumes it touched
  are read and never reported**: Prefetch writes loaded-file paths as `\VOLUME{…}\USERS\<account>\…`,
  which SS-mode redaction cannot reach, a raw listing of them is what SS mode promises not to show
  whether or not a name is replaced in it, and a volume serial number identifies one machine across
  two reports with no rule able to ask anything of it. Reading the folder needs an elevated token, so
  a scan without one reports `not_admin` and says in the report that it could not read the artifact.
  No rule reads it yet (ADR 0021).
- The `pca` collector, the first thing in the product to call `rongroi-parsers`: it reads the three
  Program Compatibility Assistant files under `%WinDir%\appcompat\pca` and reports, per launch record,
  the program's name, when PCA saw it run, and its path — the last of these only when the path begins
  with a drive letter, which is the one shape SS-mode redaction can reach, so that a UNC or device path
  carrying an account name is withheld rather than shown unredacted. The general databases contribute
  only how many records they held and whether every line parsed, because no position in them has an
  established meaning and one of them is a user path. A file that is there and could not be read says so
  in the report rather than being counted away. No rule reads it yet, so what it sees is listed in Self
  mode and counted in SS mode (ADR 0020).
- Hosts can read a file's bytes: `FilesystemSource::read_file` returns the contents of a file a
  collector names, which is what the four parsers in `rongroi-parsers` have been waiting for — their
  whole API is bytes in, structs out, and until now nothing on a `Host` returned bytes. A file that is
  not there is an answer rather than a failure, as it already is for a directory. The read is bounded
  at 64 MiB and a larger file is refused whole rather than truncated: the file's size is chosen by
  whoever put it on the machine being examined, and a truncated artifact would be reported as a damaged
  one. A fixture describes a file's bytes inline with `content:` or points at a file under `fixtures/`
  with `from:`. Nothing consumes it yet; the collectors are the next pull requests (ADR 0019).
- Event Log parser: Windows `.evtx` files decode to a plain struct per record — the record id, the time
  it was written, the event id, the channel, the provider and the level — and a damaged chunk costs its
  own records and nothing else, the rest of the log being returned alongside an account of what failed.
  No event is interpreted: which id means a log was cleared is a rule's judgement, not a parser's. A
  record's payload is deliberately not kept, because that is where user names, host names, addresses and
  command lines live. The binary XML decoder is the `evtx` crate, whose error type stops inside the
  parser module; it brings the unmaintained `encoding` crate with it, and `deny.toml` now carries an
  ignore for RUSTSEC-2021-0153 that states the exposure rather than waving it away (ADR 0018).
- The `evtx` crate is **vendored under `third_party/evtx/` with one patch**, rather than taken from the
  registry. Its binary-XML reader sized a `Vec` from a record's substitution count without bounding it
  against the bytes remaining, so a **crafted** 68 KiB Event Log reached a 7.7 GB allocation — measured,
  not estimated. Crafted matters: the input came out of `fuzz_evtx`, mutated from a well-formed sample,
  and an unmodified Event Log does not do this. macOS survives it, since the reservation is lazy. Windows was not tested: there the
  commit is charged up front and a failed Rust allocation aborts uncatchably, so a machine without that
  much commit available would lose the process. Either way the size is chosen by the file and not by the
  program, which is what this crate's "never panics, never aborts" contract rules out. The patch bounds the reservation by the bytes the input could actually
  contain. Both fixes are now offered upstream as
  [omerbenamram/evtx#294](https://github.com/omerbenamram/evtx/pull/294), which credits the April 2026
  reports (#291, #292, #293) rather than claiming the finding, and discloses that it was written and
  opened by an AI assistant on the account owner's instruction. The directory goes away when an
  upstream release carries the fix. Everything else
  in it is byte-identical to the published crate and `third_party/evtx/PROVENANCE.md` says how to check
  that (ADR 0018).
- `fuzz_evtx`, the fuzz layer's sixth target, seeded from the same `fixtures/evtx/` file the parser tests
  read. It covers more third-party code than any other target, and the RUSTSEC ignore above names it as
  one of the things that bounds the risk of taking that dependency. It earned that billing immediately:
  it found the unbounded allocation above before the parser was ever pushed, and with the patch reverted
  it rediscovers it from the committed fixture alone in under 90 seconds.
- `cargo xtask check-baseline`: the whole rule set is run against fixture hosts described as ordinary
  machines, through the same `scan::run` pipeline the CLI uses, and any `Found` evidence that is not
  recorded in `rules/known-fps.csv` with a written reason fails the gate — as does a row whose rule no
  longer matches, because an unused exception is a claim about the rule set that is no longer true.
  Two baseline profiles ship, and both are silent today (ADR 0017).
- Prefetch parser: Windows `.pf` files — MAM-compressed or not — decode to a plain struct with the
  executable, run count, the last eight run times, the volumes and the loaded files, with every raw
  `FILETIME` kept beside its converted timestamp. SCCA versions 30 and 31 (Windows 10 and 11) are read;
  an older or unrecognised version is a typed error rather than a wrong parse. The decompressor is the
  `prefetch-core` crate, whose error type stops inside the parser module and never reaches the rest of
  the codebase (ADR 0015).
- The fuzz layer `docs/testing.md` has promised since M2: one cargo-fuzz target per parser entry point,
  seeded from the same fixtures the parser tests read, and a CI job that builds them and runs each for 30
  seconds as a smoke gate. `fuzz/` is its own workspace because cargo-fuzz needs nightly, so the pinned
  1.98.1 toolchain builds, lints and tests everything else exactly as before (ADR 0016).
- `fuzz_prefetch`, the fuzz layer's fifth target, seeded from the same `fixtures/prefetch/` files the parser
  tests read. Prefetch is the only parser that hands bytes read from the machine to a third-party
  decompressor, and a target pointed at it is half of why ADR 0015 accepted that dependency's immaturity.
- Unmatched observations: what a collector saw that no rule matched is kept, grouped by collector, and
  listed in Self mode — the files in FiveM's plugin folder and the running processes, which no rule reads.
  SS mode counts them and lists none, because a raw listing of every file and program name is what that
  mode promises not to show. `unmatched` is a new, additive field of the report format (ADR 0014).
- `process` collector: the processes running at scan time, each with its image name and, when Windows
  will name it, the path of its image. Nothing is hashed and no process memory is read; a process whose
  path cannot be resolved is still listed, without that field. No rule reads it yet (ADR 0010).
- Own traces: aeterna-rongroi is itself running while it scans, so the report now separates the
  observations that describe the tool from evidence about the machine, and shows them in an "own traces"
  section of its own — in both Self and SS mode, because hiding "this was us" from the person watching a
  screenshare would tell them less. The section is new in the CLI output and in the desktop report, and
  `own_traces` is a new, additive field of the report format (ADR 0010).
- `rongroi-parsers`: a new crate that turns Windows artifact bytes into plain Rust structs, with its
  first two parsers — BAM registry values and the PCA text files. Parsers are pure (no OS calls, no
  `Host`, no clock, no panic on any input), so they are tested on macOS and Linux as well as Windows.
  A PCA file with a malformed line returns the lines that parsed alongside an account of the ones that
  did not, and bytes whose meaning no public source establishes are kept rather than named or dropped
  (ADR 0013).
- `posture` collector: Windows test signing, memory integrity (HVCI) and whether a TPM is present, beside
  the Secure Boot state it already read. Memory integrity is read from the configured policy in the
  registry, which says what Windows was told to enforce and not that the hypervisor is enforcing it; a
  machine with no TPM is reported as a fact rather than as something that could not be measured (ADR 0011).
- Three rules, all `experimental`: test signing is on, memory integrity is configured off, and no TPM is
  present. The last is the first `context`-strength rule, so SS mode lists it only when it matches.
- `fivem_dir` collector: the files directly inside `%LOCALAPPDATA%\FiveM\FiveM.app\plugins`, each with its path and, when it can be read, its SHA-256. No rule reads it yet, so the files are shown in Self mode for a person to judge (ADR 0009).
- File-system and environment host sources, with `FixtureHost` describing directories and environment variables in YAML (ADR 0009).
- Restart with administrator rights on request: `aeterna-rongroi-cli scan --elevate` and a "Scan as
  administrator" button in the desktop app, so checks that need an elevated token can be measured instead of
  being reported as `Unmeasured`. The program starts again and scans from the beginning; declining the
  Windows prompt is a normal outcome, not an error (ADR 0012).

### Fixed
- ADR 0009 claimed the `fivem_dir` collector's observations were "still visible in Self mode". They were
  not: nothing carried an observation that no rule matched, so both collectors that ship without a rule
  read the machine on every scan and the result was discarded (ADR 0014).
- Desktop app: the report header shows the program version, which the release notes ask people to check.
- Documentation that had drifted from the code. `CONVENTIONS.md` §4 named `cargo xtask scrub-check` as
  what keeps a real user name, host name or SID out of a fixture; that command has never existed, review by
  hand is all there is, and the section now says so and records the gap. ADR 0008 and ADRs 0010–0018 were
  still `proposed` for decisions that are built and merged, and ADR 0008's Context still said no release
  workflow existed. `CONTRIBUTING.md` told a contributor to run `cargo xtask new-collector`, which does not
  exist either. README's Status table called M0 "in progress" and everything after it "planned", and put
  the release pipeline in M3 although it shipped with 0.1.0; it now says which milestones are released,
  which are merged but unreleased, and that nothing reads the M2 parsers yet. `GOVERNANCE.md` still framed
  the pre-first-release steps as outstanding, ADR 0013 placed USN and Amcache in M2 against README's M3,
  and `CONVENTIONS.md` §8 said a screenshare guide exists in Thai when it exists in no language.

## [0.1.0] - 2026-09-11

### Added
- Repository foundation: licenses, NOTICE with GPL section 7 terms, AGENTS.md, CONVENTIONS.md, policies.
- Rule format v1, rules bundle embedded in the executable, evidence engine with Found / NotFound / Unmeasured.
- Secure Boot posture collector with Live and Fixture hosts.
- CLI with Self and SS modes, and an unofficial-build banner.
- Desktop app shell (Tauri 2) with consent screen and English / Thai.
- Release workflow: official Windows executables with `SHA256SUMS`, SBOMs and build attestations in a draft GitHub release (ADR 0008).
