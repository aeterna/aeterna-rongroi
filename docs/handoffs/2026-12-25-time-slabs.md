<!--
SPDX-FileCopyrightText: 2026 aeterna-rongroi contributors
SPDX-License-Identifier: CC-BY-SA-4.0
Part of aeterna-rongroi, a cheat-detection tool. Using it to evade detection is out of scope — see AGENTS.md.
-->

# Time slabs: site, window, CLI, README

**Branch:** `feat/time-slabs-ui` · **Base:** `origin/dev` · **Decisions:** ADR 0045 amendment of 2026-12-25, ADR 0100
**Status table:** https://claude.ai/artifact/L3K7bD9U7MzMcH732D2re5 · **Mockup:** https://claude.ai/artifact/5DQFZDvRuRya8WXMCPG9Si
**Owner's choices (2026-12-25):** look A (bright sky); the new scene replaces the old ones; the README picture
repeats; Nakara Guard is named on the site and in the README only; the mockup's words are used, and the English
is reviewed with the pull request.

## Lanes

| Lane | Files | Depends on |
|---|---|---|
| L1 scene | `site/trace-scene.js`, `apps/desktop/src/trace-scene.d.ts`, `apps/desktop/src/trace-scene.test.ts` | — |
| L2 CLI | `crates/rongroi-collectors/src/scan.rs`, `crates/rongroi-cli/**` | — |
| L3 README picture | `xtask/src/trace_picture.rs`, `xtask/src/main.rs`, `docs/assets/trace-slabs-*.svg` | — |
| L4 site | `site/**`, `xtask/src/site.rs` | L1 |
| L5 window | `apps/desktop/src/**` | L1 |

The Orchestrator writes the README text, the generated files and the lock file, and joins the lanes into one
pull request.

## Scene contract (L1; L4 and L5 rely on it)

`site/trace-scene.js` is a plain ES module without imports. The site loads it as it is and the window bundles
the same file, so the two cannot drift. It holds no words: every label comes from its caller.

```ts
export interface Trace { id: string; day: number; label: string; ghost?: boolean }
export interface Lane { id: string; label: string; days: number | null; traces: Trace[]; ring?: boolean }
export interface SceneData { horizon: number; ticks: { day: number; label: string }[]; lanes: Lane[];
  unmeasuredLabel: string; thread?: string[] }
export interface SceneOptions { reduced: () => boolean; still?: boolean; onDay?: (day: number) => void }
export interface Scene { play(): void; goTo(day: number): void; setData(data: SceneData): void;
  settle(): void; destroy(): void }
export function camera(width: number, height: number, yaw: number):
  (point: [number, number, number]) => [number, number, number];
export function createScene(canvas: HTMLCanvasElement, data: SceneData, options: SceneOptions): Scene;
```

- `days: null` is a source that was not measured: a dashed outline over the whole horizon, never a slab.
- `days` past `horizon` draws a slab to the horizon. `ghost` is a mark whose thing is gone: a dashed cube.
- `thread` lists trace ids to join with a line. The window never passes it.
- Colours are the bright sky tokens. Found is the orange cube. An empty measured lane gets a grey open ring;
  `ring: false` turns it off when the lane is empty for another reason than "not found".
- One animation loop. It stops when nothing moves and in a hidden tab. Off screen every call shows its end
  state at once, so words that follow `onDay` never stop half way. `onDay` can fire inside `createScene`.
- `goTo` stays between today and the horizon.
- `still` or `reduced()` means no movement at all: each change draws its end state once.

## What the window's picture says

- One slab per collector. The event log is many files, so its slab is the log with the most found times, then
  one that was read; it names that log and shows only that log's times.
- The count is of times, not findings: one found row can hold several times.
- A found time older than 30 days stands on the last line, "30 days or more", under its own date.
- The grey ring needs every check of that collector to answer "not found".

## State (2026-12-25)

All lanes are joined on the branch. Part of the code was written by the Orchestrator on the owner's order,
because the delegated engines had run out of quota; those commits carry an `Exempt:` trailer, and another
model reviewed the whole branch. **Tried on real Windows**
(Windows 11 build 26320, 2026-12-25): the window in WebView2 as a standard user, with the picture playing once
and then standing still; the CLI in Windows Terminal and in the older console host; a pipe and `--json`, which
hold no escape code. Two faults found there are fixed: "Not measured" printed over itself when several sources
could not be read, and the bars shifted by one cell. The older console host spaces Thai marks apart, as it does
in the plain text. The window as administrator and SS mode were tried the same day.
**Not tried:** Windows 10.

## Way back

Revert the pull request on `dev`; Pages deploys the old page. The report's shape and JSON do not change.
