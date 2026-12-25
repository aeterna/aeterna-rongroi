// SPDX-FileCopyrightText: 2026 aeterna-rongroi contributors
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of aeterna-rongroi, a cheat-detection tool. Using it to evade detection is out of scope — see AGENTS.md.
// Types for the shared time-slabs scene module.
declare module "*/trace-scene.js" {
  export interface Trace {
    id: string;
    day: number;
    label: string;
    ghost?: boolean;
  }
  export interface Lane {
    id: string;
    label: string;
    days: number | null;
    traces: Trace[];
    /** `false` when an empty lane does not mean "not found"; the scene then draws no ring. */
    ring?: boolean;
  }
  export interface SceneData {
    horizon: number;
    ticks: { day: number; label: string }[];
    lanes: Lane[];
    unmeasuredLabel: string;
    thread?: string[];
  }
  export interface SceneOptions {
    reduced: () => boolean;
    still?: boolean;
    onDay?: (day: number) => void;
  }
  export interface Scene {
    play(): void;
    goTo(day: number): void;
    setData(data: SceneData): void;
    settle(): void;
    destroy(): void;
  }
  export function camera(
    width: number,
    height: number,
    yaw: number,
  ): (point: [number, number, number]) => [number, number, number];
  export function createScene(
    canvas: HTMLCanvasElement,
    data: SceneData,
    options: SceneOptions,
  ): Scene;
}
