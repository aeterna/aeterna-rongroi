// SPDX-FileCopyrightText: 2026 aeterna-rongroi contributors
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of aeterna-rongroi, a cheat-detection tool. Using it to evade detection is out of scope — see AGENTS.md.
// The shared time-slabs scene: camera framing, still drawing, timing and teardown.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { camera, createScene, type SceneData } from "../../../site/trace-scene.js";

type Call = { name: string; args: unknown[] };
const DATA: SceneData = {
  horizon: 30,
  ticks: [
    { day: 0, label: "today" },
    { day: 30, label: "30 days" },
  ],
  lanes: [{ id: "p", label: "Prefetch", days: 7, traces: [] }],
  unmeasuredLabel: "not measured",
};
const UNMEASURED: SceneData = {
  ...DATA,
  lanes: [{ id: "u", label: "Event logs", days: null, traces: [] }],
};
function fakeContext(canvas: HTMLCanvasElement, calls: Call[]): CanvasRenderingContext2D {
  const push = (name: string, args: unknown[]) => calls.push({ name, args });
  const state: Record<string, unknown> = {
    canvas,
    measureText: () => ({ width: 40 }),
    createLinearGradient: () => ({ addColorStop: () => {} }),
    createRadialGradient: () => ({ addColorStop: () => {} }),
  };
  return new Proxy(state, {
    get(target, prop) {
      if (typeof prop === "string" && prop in target) return target[prop];
      return (...args: unknown[]) => push(String(prop), args);
    },
  }) as unknown as CanvasRenderingContext2D;
}
function makeCanvas(width: number, height: number, nullContext = false) {
  const calls: Call[] = [];
  const canvas = document.createElement("canvas");
  canvas.width = width;
  canvas.height = height;
  Object.defineProperty(canvas, "clientWidth", { value: width });
  Object.defineProperty(canvas, "clientHeight", { value: height });
  canvas.getBoundingClientRect = () => ({ left: 0, top: 0, width, height }) as DOMRect;
  const ctx = nullContext ? null : fakeContext(canvas, calls);
  Object.defineProperty(canvas, "getContext", { value: () => ctx });
  return { canvas, calls };
}
const frames = new Map<number, FrameRequestCallback>();
let clock = 0;
let nextFrame = 0;
let rafCalls = 0;
function fakeRaf(callback: FrameRequestCallback): number {
  rafCalls += 1;
  nextFrame += 1;
  frames.set(nextFrame, callback);
  return nextFrame;
}
const fakeCancel = (handle: number): void => {
  frames.delete(handle);
};
function advanceTo(time: number): void {
  clock = time;
  const due = Array.from(frames.values());
  frames.clear();
  for (const callback of due) callback(time);
}
let onScreen = true;
let views: ((visible: boolean) => void)[] = [];
class FakeObserver {
  constructor(private readonly callback: (entries: unknown[]) => void) {}
  observe = (target: unknown) => {
    views.push((isIntersecting) => this.callback([{ isIntersecting, target }]));
    this.callback([{ isIntersecting: onScreen, target }]);
  };
  unobserve = () => {};
  disconnect = () => {};
}
function sceneOn(canvas: HTMLCanvasElement, onDay?: (day: number) => void, still = false) {
  return createScene(canvas, DATA, { reduced: () => false, still, onDay });
}
Reflect.set(globalThis, "requestAnimationFrame", fakeRaf);
Reflect.set(window, "requestAnimationFrame", fakeRaf);
Reflect.set(globalThis, "cancelAnimationFrame", fakeCancel);
Reflect.set(window, "cancelAnimationFrame", fakeCancel);
Reflect.set(globalThis, "IntersectionObserver", FakeObserver);
Reflect.set(window, "IntersectionObserver", FakeObserver);
Reflect.set(globalThis, "ResizeObserver", FakeObserver);
Reflect.set(window, "ResizeObserver", FakeObserver);
beforeEach(() => {
  frames.clear();
  onScreen = true;
  views = [];
  clock = 0;
  nextFrame = 0;
  rafCalls = 0;
  vi.spyOn(performance, "now").mockImplementation(() => clock);
  if (window.performance !== performance) {
    vi.spyOn(window.performance, "now").mockImplementation(() => clock);
  }
  vi.spyOn(Date, "now").mockImplementation(() => 1_700_000_000_000 + clock);
});
afterEach(() => {
  frames.clear();
  vi.restoreAllMocks();
});
describe("camera", () => {
  it("keeps the floor corners inside and scales far points smaller", () => {
    for (const [width, height] of [
      [1160, 600],
      [335, 340],
    ] as const) {
      const project = camera(width, height, 0);
      for (const x of [-1.17, 1.17]) {
        for (const z of [0, -3.24]) {
          const [sx, sy, scale] = project([x, 0, z]);
          expect(sx).toBeGreaterThanOrEqual(0);
          expect(sx).toBeLessThanOrEqual(width);
          expect(sy).toBeGreaterThanOrEqual(0);
          expect(sy).toBeLessThanOrEqual(height);
          expect(scale).toBeGreaterThan(0);
        }
      }
      expect(project([0, 0, -3.24])[2]).toBeLessThan(project([0, 0, 0])[2]);
    }
  });
});
describe("createScene", () => {
  it("does not throw on any method with a null 2d context", () => {
    const { canvas } = makeCanvas(335, 340, true);
    expect(() => {
      const scene = sceneOn(canvas);
      scene.setData(DATA);
      scene.play();
      scene.goTo(5);
      scene.settle();
      scene.destroy();
    }).not.toThrow();
  });
  it("draws on setData, keeps days null unmeasured and stays still without frames", () => {
    const { canvas, calls } = makeCanvas(1160, 600);
    const scene = sceneOn(canvas, undefined, true);
    calls.length = 0;
    scene.setData(UNMEASURED);
    expect(calls.length).toBeGreaterThan(0);
    const dashes = calls.filter((c) => c.name === "setLineDash").map((c) => c.args[0]);
    expect(dashes.some((dash) => Array.isArray(dash) && dash.length > 0)).toBe(true);
    const texts = calls.filter((c) => c.name === "fillText").map((c) => String(c.args[0]));
    expect(texts.some((text) => text.includes(UNMEASURED.unmeasuredLabel))).toBe(true);
    scene.play();
    expect(rafCalls).toBe(0);
  });
  it("play() runs 5.2 s to the horizon and goTo(day) eases there", () => {
    const { canvas } = makeCanvas(1160, 600);
    const days: number[] = [];
    const scene = sceneOn(canvas, (day) => days.push(day));
    scene.play();
    advanceTo(0);
    advanceTo(5199);
    expect(days.at(-1)).not.toBe(DATA.horizon);
    advanceTo(5200);
    expect(days.at(-1)).toBe(DATA.horizon);
    days.length = 0;
    scene.goTo(20);
    advanceTo(5200);
    const first = days.at(-1);
    expect(first).not.toBe(20);
    for (let time = 5216; frames.size > 0 && time < 20000; time += 16) advanceTo(time);
    expect(days.at(-1)).toBe(20);
    expect(days.some((day) => day !== first && day !== 20)).toBe(true);
  });
  it("settle() draws the end state at once and destroy() stops the loop", () => {
    const { canvas, calls } = makeCanvas(1160, 600);
    const days: number[] = [];
    const scene = sceneOn(canvas, (day) => days.push(day));
    scene.play();
    advanceTo(0);
    advanceTo(1000);
    calls.length = 0;
    scene.settle();
    expect(days.at(-1)).toBe(DATA.horizon);
    expect(calls.length).toBeGreaterThan(0);
    const settled = rafCalls;
    advanceTo(1100);
    expect(rafCalls).toBe(settled);
    scene.goTo(10);
    expect(rafCalls).toBeGreaterThan(settled);
    advanceTo(1100);
    scene.destroy();
    const destroyed = rafCalls;
    advanceTo(1300);
    expect(rafCalls).toBe(destroyed);
  });
  it("answers at once while nobody can see the canvas", () => {
    onScreen = false;
    const { canvas } = makeCanvas(1160, 600);
    const days: number[] = [];
    const scene = sceneOn(canvas, (day) => days.push(day));
    // Before its first view the end state stands, never an empty floor of day 0.
    expect(days.every((day) => day === DATA.horizon)).toBe(true);
    scene.goTo(12);
    expect(days.at(-1)).toBe(12);
    scene.play();
    expect(days.at(-1)).toBe(DATA.horizon);
    expect(frames.size).toBe(0);
  });
  it("finishes a run that is scrolled out of view", () => {
    const { canvas } = makeCanvas(1160, 600);
    const days: number[] = [];
    sceneOn(canvas, (day) => days.push(day));
    advanceTo(0);
    advanceTo(1000);
    expect(days.at(-1)).toBeLessThan(DATA.horizon);
    for (const see of views) see(false);
    expect(days.at(-1)).toBe(DATA.horizon);
  });
  it("never moves the pane past the floor", () => {
    const { canvas } = makeCanvas(1160, 600);
    const days: number[] = [];
    const scene = sceneOn(canvas, (day) => days.push(day), true);
    scene.goTo(2732);
    expect(days.at(-1)).toBe(DATA.horizon);
    scene.goTo(-3);
    expect(days.at(-1)).toBe(0);
  });
  it("never prints the unmeasured words over themselves", () => {
    const { canvas, calls } = makeCanvas(946, 368);
    const lanes = ["a", "b", "c", "d", "e", "f"].map((id) => ({
      id,
      label: id,
      days: null,
      traces: [],
    }));
    createScene(canvas, { ...UNMEASURED, lanes }, { reduced: () => true }).destroy();
    const last = calls.map((call) => call.name).lastIndexOf("clearRect");
    const words = calls
      .slice(last)
      .filter((call) => call.name === "fillText" && call.args[0] === UNMEASURED.unmeasuredLabel);
    expect(words.length).toBeGreaterThan(0);
    for (const [i, a] of words.entries()) {
      for (const b of words.slice(i + 1)) {
        const apart =
          Math.abs(Number(a.args[1]) - Number(b.args[1])) > 40 ||
          Math.abs(Number(a.args[2]) - Number(b.args[2])) > 16;
        expect(apart).toBe(true);
      }
    }
  });
  it("keeps the labels of close marks apart and on the canvas", () => {
    const lane = (id: string, days: number[]) => ({
      id,
      label: id,
      days: 30,
      traces: days.map((day, i) => ({ id: `${id}${i}`, day, label: `2026-12-${day}` })),
    });
    const cases: [number, number, ReturnType<typeof lane>[]][] = [
      [946, 368, [lane("a", [2, 2.4, 3])]],
      [950, 370, [lane("a", [30, 30, 30])]],
      [950, 370, [lane("a", [3, 3, 3]), lane("b", [3, 3, 3]), lane("c", [3, 3, 3])]],
      [700, 273, [lane("a", [0, 0, 0]), lane("b", [0, 0, 0])]],
      [360, 288, [lane("a", [25, 27, 29])]],
    ];
    for (const [width, height, lanes] of cases) {
      const { canvas, calls } = makeCanvas(width, height);
      createScene(canvas, { ...DATA, lanes }, { reduced: () => true }).destroy();
      const last = calls.map((call) => call.name).lastIndexOf("clearRect");
      const boxes = calls
        .slice(last)
        .filter((call) => call.name === "roundRect")
        .map((call) => call.args.map(Number) as [number, number, number, number]);
      const marks = lanes.flatMap((l) => l.traces).length;
      expect(boxes).toHaveLength(marks);
      for (const [i, [x, y, w, h]] of boxes.entries()) {
        expect(y).toBeGreaterThanOrEqual(0);
        expect(y + h).toBeLessThanOrEqual(height);
        for (const [bx, by] of boxes.slice(i + 1)) {
          expect(Math.abs(x - bx) >= w || Math.abs(y - by) >= h).toBe(true);
        }
      }
    }
  });
  it("draws the not-found ring for an empty lane unless the caller says it is not one", () => {
    const rings = (ring?: boolean) => {
      const { canvas, calls } = makeCanvas(900, 400);
      const data = { ...DATA, lanes: [{ id: "p", label: "Prefetch", days: 7, traces: [], ring }] };
      createScene(canvas, data, { reduced: () => true }).destroy();
      return calls.filter((call) => call.name === "ellipse").length;
    };
    expect(rings()).toBeGreaterThan(0);
    expect(rings(false)).toBe(0);
  });
});
