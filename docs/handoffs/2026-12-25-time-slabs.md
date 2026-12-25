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
export interface Lane { id: string; label: string; days: number | null; traces: Trace[] }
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
- Colours are the bright sky tokens. Found is the orange cube. An empty measured lane gets a grey open ring.
- One animation loop. It stops when nothing moves, off screen, and in a hidden tab.
- `still` or `reduced()` means no movement at all: each change draws its end state once.

## Way back

Revert the pull request on `dev`; Pages deploys the old page. The report's shape and JSON do not change.
