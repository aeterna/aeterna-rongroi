# ADR 0101 — The shape of a program's executable memory: measured, and not proposed for a rule

- Status: accepted (owner, 2027-01-02) — A for each of Q1 to Q3. No rule and no collector is built; the
  measurement below was made on 2027-01-01
- Date: 2027-01-01
- Related: ADR 0002 (evidence, not verdict), ADR 0010 (the process source: "no process memory is touched"),
  ADR 0064 (words in PowerShell commands), ADR 0084 (rule 9), ADR 0094 (a DLL loaded into a real
  `svchost.exe` is out of scope), `docs/research/02-machine-level-anticheat-techniques.md`

## Context

A screenshare technique shown to FiveM staff opens a program such as a game recorder in a process viewer, looks
for executable memory that belongs to no file, and then searches the strings in it. The idea behind it is
sound: code placed in a program's memory without a file on disk shows as *private* memory that may be executed,
while a program's own code and its DLLs show as *image* memory.

This program sees none of that. ADR 0010 reads each process's name, path and start time through
`PROCESS_QUERY_LIMITED_INFORMATION` and nothing else.

There are two separate readings here, and only the first was considered:

| Reading | Windows access right | What it returns |
|---|---|---|
| The **shape** of memory: each region's size, state, protection and type (`VirtualQueryEx`) | `PROCESS_QUERY_INFORMATION` | no content ([Microsoft](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualqueryex)) |
| The **strings** in it (`ReadProcessMemory`) | `PROCESS_VM_READ` | the content: messages, tokens, whatever the program holds |

**The strings are refused here without a measurement.** They are a person's private data, and hard rule 5 and
the collectors' own rule ("collect only what a rule needs") leave no room for them.

The question for the shape is whether it separates an altered program from an ordinary one. A program that
compiles code while it runs also makes private executable memory: V8, the JavaScript engine in Chromium and
Electron, "relies heavily on the ability to allocate and modify executable memory at runtime"
([V8](https://v8.dev/blog/jitless)).

## Measured (2027-01-01, one Windows 11 PC, build 26320)

A throwaway read-only PowerShell probe, not in this repository, opened only the names on a fixed list of
ordinary programs, with `PROCESS_QUERY_INFORMATION` only. FiveM, GTA, anti-cheat and system processes were not
opened. It printed counts per name: no address, path, title or process id. It counted committed private regions
that may be executed (`RX`), and those that may also be written (`RWX`).

The probe ran twice: elevated, and then with a limited token while OBS was open. The table is the limited run.

| Program | Processes opened | With private executable memory | With `RWX` | Most `RWX` regions in one process |
|---|---|---|---|---|
| Discord | 6 of 6 | 4 | 2 | 15 |
| `steamwebhelper` | 8 of 8 | 8 | 8 | 3 |
| `msedgewebview2` | 12 of 12 | 6 | 2 | 1 |
| Docker Desktop | 4 of 4 | 2 | 1 | 4 |
| `SocialClubHelper` (Rockstar) | 7 of 7 | 1 | 1 | 1 |
| OBS (`obs64`) | 1 of 1 | 1 | 1 | 1 |
| iCUE | 1 of 1 | 1 | 1 | 4 |
| `QmlRenderer` | 1 of 1 | 1 | 1 | 1 |
| `explorer` | 1 of 1 | 1 | 0 | 0 |
| `nvcontainer` | 1 of 3 | 0 | 0 | 0 |
| Google Drive, IDM, `Launcher`, `SearchHost`, `StartMenuExperienceHost`, `steam` | 7 of 7 | 0 | 0 | 0 |
| TeamViewer service, `wallpaperservice32` | 0 of 2 | — | — | — |

In total 25 of the 49 processes opened had private executable memory, and 17 had `RWX`. The probe's own
PowerShell is left out; it had 18 `RWX` regions. In the elevated run every process opened, and the counts for the
programs in both runs were the same.

What it says:

- **The shape is ordinary.** Half of the processes have it, among them Discord, Steam's windows, OBS and
  Rockstar's own helper, all of which a FiveM player is likely to run. A rule on it would find something on
  nearly every PC.
- **Size does not separate them either.** Eight of the nine programs with such memory held at least one region
  of 64 KiB or more.
- **The ways to quiet it are refused.** Leaving out "programs known to do this" is a list that vouches for a
  program (hard rule 9), and a list of names is also what injected code would hide behind.
- **Reading it is cheap.** Each name took under 0.1 s, so cost is not the reason to refuse it.

## Decision

1. **No rule and no collector for the shape of memory.** ADR 0010 stands: this program touches no process memory.
2. **No strings from memory**, whatever is decided about the shape.
3. What this program can say about such a cheat stays what leaves a record: the PowerShell line that started it
   (ADR 0064), the file it came from (ADR 0079) and the programs around a game session (ADR 0078).

## Owner questions (answered 2027-01-02: A, A, A)

1. **Q1, build on the shape?** **A** no, as above; **B** show it in Self mode as context without a rule; **C**
   measure more PCs first. Recommended: **A**. B puts a row on nearly every report that reads as an accusation and
   says nothing.
2. **Q2, measure a game recorder?** Medal, the program in the technique, is not installed on the PC measured. **A**
   leave it; **B** install it and measure once. Recommended: **A**. OBS and the Chromium programs already answer
   the question, and no result for Medal would make the shape rare elsewhere.
3. **Q3, tell staff?** **A** add a note to the screenshare guides that private executable memory is ordinary and
   is no ground for a ban; **B** say nothing. Recommended: **A**, because staff are being
   taught the technique. The note is in section 10 of `docs/screenshare-guide.md` and its Thai version.

## Alternatives weighed

| Alternative | Why not |
|---|---|
| Compare each program's shape with its usual one | A list of what is usual for a program is a known-good list (hard rule 9), and the counts change with use and version |
| Only the threads that start in private memory | Not measured. It needs another reading for every thread, and engines that compile code may do the same |
| Compare image memory with the file on disk | Needs `PROCESS_VM_READ`, which this ADR refuses |

## What is unverified

- **One PC, one evening.** Which programs run and how many regions they hold differ between PCs. The finding
  that ordinary programs have such memory does not depend on that; the exact counts do.
- **Medal** was not measured.
- **An altered program** was not measured. This ADR does not say what injected code looks like, only that the
  shape alone does not single it out.
- Whether an antivirus or FiveM's own protection objects to a program that opens others with
  `PROCESS_QUERY_INFORMATION`. Nothing was reported during the two runs; it was not tested.
