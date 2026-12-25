// SPDX-FileCopyrightText: 2026 aeterna-rongroi contributors
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of aeterna-rongroi, a cheat-detection tool. Using it to evade detection is out of scope — see AGENTS.md.
// The time-slabs scene shared by the landing page and the window (ADR 0045, amendment of 2026-12-25):
// every Windows source is a slab as long as the time it still reaches back, a pane moves from today
// into the past, and what was found stands on its slab at its date. The module holds no words — every
// label comes from the caller's data — and it creates no DOM of its own. The one loop plays once to
// the horizon and stops; still or reduced motion draws each end state at once, and a canvas without
// a 2D context gets a scene whose methods do nothing.

const Z = -0.108; // world depth units per day at a 30-day horizon
// The horizon always lands at this depth, whatever its days, so the camera's fit never moves.
const HORIZON_Z = 30 * Z;
const RUN_MS = 5200; // one play: 5.2 s from today to the horizon
const LANE_SPAN = 1.88; // lane centres always span this width, one lane or seven
const HALF_SCALE = 0.185 / 0.47; // slab half width per unit of spacing (0.185 at five lanes)

// The bright sky tokens only (ADR 0045, amendment of 2026-10-02), as RGB strings: the scene reads no
// style and no dataset, so it cannot drift from the page that hosts it.
const SKY = {
  ink: "29,42,68", // --text
  un: "70,85,184", // --unmeasured
  slab: "255,255,255", // --surface-solid
  side: "150,190,225", // the approved slab side
  edge: "8,105,176", // --blue
  pane: "8,105,176", // --blue
  mark: "230,130,14", // --found-mark
  chip: "255,255,255", // --surface-solid
  slabAlpha: 0.8,
};

function lerp(a, b, t) { return a + (b - a) * t; }
function rgb(tokens) { return "rgb(" + tokens + ")"; }
function rgba(tokens, alpha) { return "rgba(" + tokens + "," + alpha + ")"; }
// One lane or seven fill the same width; the half width scales with the spacing so slabs never touch.
function laneSpacing(count) { return count > 1 ? LANE_SPAN / (count - 1) : LANE_SPAN; }
function laneCentre(i, count) { return (i - (count - 1) / 2) * laneSpacing(count); }
function vecSub(a, b) { return [a[0] - b[0], a[1] - b[1], a[2] - b[2]]; }
function vecDot(a, b) { return a[0] * b[0] + a[1] * b[1] + a[2] * b[2]; }
function vecCross(a, b) {
  return [a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0]];
}
function vecNorm(v) {
  const l = Math.hypot(v[0], v[1], v[2]);
  return [v[0] / l, v[1] / l, v[2] / l];
}

export function camera(width, height, yaw) {
  const pad = width < 600 ? 14 : 24;
  const mob = width / height < 1.3;
  // The frame is fitted with the straight eye (yaw 0), so the picture the reader studies does not
  // shift as the pointer moves the eye sideways.
  const eye = (y) => {
    const c = [-1.75 + y, mob ? 2.5 : 1.62, mob ? 2 : 1.75];
    const t = [0.1, 0, mob ? -1.35 : -1.2];
    const f = vecNorm(vecSub(t, c));
    const r = vecNorm(vecCross(f, [0, 1, 0]));
    const u = vecCross(r, f);
    return (p) => {
      const d = vecSub(p, c);
      const z = vecDot(d, f);
      return [vecDot(d, r) / z, -vecDot(d, u) / z, z];
    };
  };
  const flat = eye(0);
  const xs = [];
  const ys = [];
  for (const x of [-1.17, 1.32]) {
    for (const y of [0, 0.42]) {
      for (const z of [0.2, HORIZON_Z]) { const p = flat([x, y, z]); xs.push(p[0]); ys.push(p[1]); }
    }
  }
  const x0 = Math.min(...xs);
  const x1 = Math.max(...xs);
  const y0 = Math.min(...ys);
  const y1 = Math.max(...ys);
  const sx = (width - pad * 2) / (x1 - x0);
  const sy = (height - pad * 1.6 - 18) / (y1 - y0);
  const s = Math.min(sx, sy * 1.25);
  const sv = Math.min(sy, s);
  const turned = eye(yaw);
  return (point) => {
    const a = turned(point);
    return [(a[0] - (x0 + x1) / 2) * s + width / 2, (a[1] - (y0 + y1) / 2) * sv + height / 2 - 6, s / a[2]];
  };
}

function nullScene() {
  return { play() {}, goTo() {}, setData() {}, settle() {}, destroy() {} };
}

class Scene {
  onMove = (e) => {
    // Yaw answers a mouse only, and never while the scene is meant to stand still.
    if (e.pointerType !== "mouse" || this.frozen()) { return; }
    const r = this.canvas.getBoundingClientRect();
    if (!r.width) { return; }
    this.yg = ((e.clientX - r.left) / r.width - 0.5) * 0.7;
    this.kick();
  };

  onLeave = () => {
    this.yg = 0; this.kick();
  };

  onVisibility = () => {
    // A hidden tab stops the loop; on the way back the run's clock is moved by the time it lost,
    // so the pane resumes where it stopped instead of leaping ahead.
    if (this.tabHidden()) {
      if (this.raf) { cancelAnimationFrame(this.raf); }
      this.hiddenAt = performance.now(); this.raf = 0;
    } else {
      if (this.auto !== null && this.hiddenAt !== null) { this.auto += performance.now() - this.hiddenAt; }
      this.hiddenAt = null; this.kick();
    }
  };

  constructor(canvas, g, data, options) {
    this.canvas = canvas; this.g = g;
    this.o = options || {};
    this.reduced = typeof this.o.reduced === "function" ? this.o.reduced : () => false;
    this.day = 0; this.goal = data.horizon; this.yaw = 0; this.yg = 0; this.threadShown = 0;
    this.auto = null; this.raf = 0; this.hiddenAt = null;
    this.vis = false; this.seen = false; this.W = 0; this.H = 0;
    this.ro = null; this.io = null;
    this.byId = new Map(); this.traces = [];
    this.setData(data);
    if (typeof ResizeObserver === "function" && typeof IntersectionObserver === "function") {
      this.ro = new ResizeObserver(() => { this.size(); });
      this.ro.observe(canvas);
      this.io = new IntersectionObserver((entries) => {
        // Entries can arrive batched; the newest one carries the current visibility.
        this.vis = entries[entries.length - 1].isIntersecting;
        if (!this.vis) {
          // Its end state stands while nobody sees it, so the words beside it never stop half way.
          if (this.seen) { this.settle(); }
          return;
        }
        if (!this.seen) { this.seen = true; this.play(); }
        this.kick();
      }, { threshold: 0.25 });
      this.io.observe(canvas);
    } else {
      // Without the observer APIs there is no first view to wait for: the end state stands at once.
      this.vis = true; this.seen = true;
      this.size();
      this.settle();
    }
    canvas.addEventListener("pointermove", this.onMove);
    canvas.addEventListener("pointerleave", this.onLeave);
    if (typeof document === "object" && document) {
      document.addEventListener("visibilitychange", this.onVisibility);
    }
  }

  frozen() { return !!this.o.still || !!this.reduced(); }

  tabHidden() { return typeof document === "object" && !!document && document.hidden === true; }

  setData(data) {
    const old = this.byId; this.data = data;
    this.byId = new Map(); this.traces = [];
    data.lanes.forEach((lane, i) => {
      lane.traces.forEach((trace) => {
        const prev = old.get(trace.id);
        const ghost = !!trace.ghost;
        // A trace that turns ghost replays the break-up; one born ghost is a dashed cube at once.
        const gone = !prev ? (ghost ? 1 : 0) : ghost && !prev.ghost ? 0 : prev.gone;
        const entry = { lane: i, trace: trace, ghost: ghost, k: prev ? prev.k : 0, gone: gone };
        this.traces.push(entry);
        this.byId.set(trace.id, entry);
      });
    });
    if (this.frozen() || !this.vis) { this.settle(); } else { this.kick(); }
  }

  shown(trace) { return this.day >= trace.day - 0.01; }

  play() {
    if (this.frozen() || !this.vis) {
      this.goal = this.data.horizon;
      this.settle();
      return;
    }
    this.day = 0; this.goal = 0; this.threadShown = 0;
    for (const e of this.traces) { e.k = 0; }
    this.auto = performance.now();
    this.kick();
  }

  goTo(day) {
    this.auto = null;
    this.goal = Math.max(0, Math.min(day, this.data.horizon));
    if (this.frozen() || !this.vis) { this.settle(); } else { this.kick(); }
  }

  settle() {
    // The end state of the current goal; a run that was playing settles at the horizon.
    if (this.auto !== null) { this.goal = this.data.horizon; }
    this.auto = null; this.day = this.goal;
    for (const e of this.traces) {
      e.k = this.shown(e.trace) ? 1 : 0;
      e.gone = e.ghost ? 1 : 0;
    }
    this.threadShown = this.day >= this.data.horizon - 1 ? 1 : 0;
    this.yaw = 0;
    this.draw();
  }

  size() {
    const r = this.canvas.getBoundingClientRect();
    if (!r.width) { return; }
    const d = Math.min(globalThis.devicePixelRatio || 1, 2);
    this.W = r.width; this.H = r.height;
    this.canvas.width = r.width * d; this.canvas.height = r.height * d;
    this.g.setTransform(d, 0, 0, d, 0, 0);
    this.draw();
  }

  kick() {
    if (this.raf || !this.vis || !this.W || this.tabHidden() || this.frozen()) { return; }
    // No frames to schedule (an old engine, a plain test host): the end state stands at once.
    if (typeof requestAnimationFrame !== "function") { this.settle(); return; }
    this.raf = requestAnimationFrame((t) => { this.step(t); });
  }

  step(t) {
    this.raf = 0;
    if (this.frozen()) { this.settle(); return; }
    const horizon = this.data.horizon;
    if (this.auto !== null) {
      const q = Math.min(1, (t - this.auto) / RUN_MS);
      this.day = horizon * (q < 0.5 ? 2 * q * q : 1 - 2 * (1 - q) * (1 - q));
      this.goal = this.day;
      if (q >= 1) { this.auto = null; }
    } else {
      this.day = lerp(this.day, this.goal, 0.16);
      if (Math.abs(this.day - this.goal) <= 0.02) { this.day = this.goal; }
    }
    let moving = this.auto !== null || Math.abs(this.day - this.goal) > 0.02;
    // A value close enough to its target snaps, so the loop can end instead of chasing forever.
    const ease = (v, target, speed) => {
      const n = lerp(v, target, speed);
      if (Math.abs(n - target) < 0.004) { return target; }
      moving = true;
      return n;
    };
    const last = horizon - 1;
    for (const e of this.traces) {
      e.k = ease(e.k, this.shown(e.trace) ? 1 : 0, 0.13);
      e.gone = ease(e.gone, e.ghost ? 1 : 0, 0.07);
    }
    this.yaw = ease(this.yaw, this.yg, 0.08);
    this.threadShown = ease(this.threadShown, this.day >= last && this.auto === null ? 1 : 0, this.day < last ? 0.2 : 0.06);
    this.draw();
    if (moving) { this.kick(); }
  }

  destroy() {
    if (this.raf) { cancelAnimationFrame(this.raf); }
    this.raf = 0;
    if (this.ro) { this.ro.disconnect(); }
    if (this.io) { this.io.disconnect(); }
    this.canvas.removeEventListener("pointermove", this.onMove);
    this.canvas.removeEventListener("pointerleave", this.onLeave);
    if (typeof document === "object" && document) {
      document.removeEventListener("visibilitychange", this.onVisibility);
    }
  }

  draw() {
    const g = this.g;
    const W = this.W;
    if (!W) { return; }
    const H = this.H;
    const small = W < 600;
    const names = [];
    const said = [];
    const data = this.data;
    const horizon = data.horizon;
    const dayDepth = HORIZON_Z / horizon;
    const zPane = this.day * dayDepth;
    const P = camera(W, H, this.yaw);
    g.clearRect(0, 0, W, H);

    const poly = (pts, fill, stroke, width = 1, dash = []) => {
      g.beginPath();
      pts.forEach((pt, i) => {
        const a = P(pt);
        if (i) { g.lineTo(a[0], a[1]); } else { g.moveTo(a[0], a[1]); }
      });
      g.closePath();
      if (fill) { g.fillStyle = fill; g.fill(); }
      if (stroke) {
        g.strokeStyle = stroke; g.lineWidth = width; g.setLineDash(dash);
        g.stroke();
        g.setLineDash([]);
      }
    };
    const line = (a, b, stroke, width = 1, dash = []) => {
      const p = P(a); const q = P(b);
      g.setLineDash(dash); g.strokeStyle = stroke; g.lineWidth = width;
      g.beginPath();
      g.moveTo(p[0], p[1]); g.lineTo(q[0], q[1]);
      g.stroke(); g.setLineDash([]);
    };
    const font = (size, weight = 500) => { g.font = weight + " " + size + "px Anuphan,system-ui,sans-serif"; };
    const box = (x0, x1, y0, y1, z0, z1, top, front, side, stroke, dash = []) => {
      poly([[x0, y0, z0], [x0, y1, z0], [x0, y1, z1], [x0, y0, z1]], side, stroke, 1, dash);
      poly([[x0, y0, z0], [x1, y0, z0], [x1, y1, z0], [x0, y1, z0]], front, stroke, 1, dash);
      poly([[x0, y1, z0], [x1, y1, z0], [x1, y1, z1], [x0, y1, z1]], top, stroke, 1, dash);
    };

    // The time floor: today's line is the strongest, each past tick fainter.
    for (const tick of data.ticks) { line([-1.17, 0, tick.day * dayDepth], [1.17, 0, tick.day * dayDepth], rgba(SKY.ink, tick.day === 0 ? 0.34 : 0.16)); }
    const spacing = laneSpacing(data.lanes.length);
    const hw = spacing * HALF_SCALE;
    for (let i = data.lanes.length - 1; i >= 0; i--) {
      const lane = data.lanes[i];
      const x = laneCentre(i, data.lanes.length);
      const un = lane.days === null;
      const end = un ? HORIZON_Z : Math.min(lane.days, horizon) * dayDepth;
      // The dashed reach past a slab's end keeps the missing time in plain sight, so a short read
      // never says "nothing happened"; a source not measured is the whole horizon dashed.
      if (un) {
        poly([[x - hw, 0, 0], [x + hw, 0, 0], [x + hw, 0, HORIZON_Z], [x - hw, 0, HORIZON_Z]], null, rgba(SKY.un, 0.75), 1.5, [6, 5]);
      } else if (end > HORIZON_Z) {
        poly([[x - hw, 0, end], [x + hw, 0, end], [x + hw, 0, HORIZON_Z], [x - hw, 0, HORIZON_Z]], null, rgba(SKY.ink, 0.2), 1, [2, 6]);
      }
      if (un) {
        // The reason word sits just inside the front, staggered per lane on a small canvas.
        const lp = P([x, 0.01, -(small ? 0.45 + i * 0.55 : 0.93)]);
        font(small ? 11 : 13);
        g.textAlign = "center"; g.textBaseline = "middle";
        // Of slabs side by side only one carries the words where they would run into each other; each one
        // keeps its dashed outline, and the caller's list gives every source its words.
        const wide = g.measureText(data.unmeasuredLabel).width + 8;
        if (said.every((q) => Math.abs(q[0] - lp[0]) > wide || Math.abs(q[1] - lp[1]) > 16)) {
          said.push(lp);
          g.fillStyle = rgb(SKY.un); g.fillText(data.unmeasuredLabel, lp[0], lp[1]);
        }
      } else {
        box(x - hw, x + hw, 0, 0.055, 0, end, rgba(SKY.slab, SKY.slabAlpha), rgba(SKY.slab, Math.min(1, SKY.slabAlpha + 0.15)), rgba(SKY.side, 0.75), rgba(SKY.edge, 0.42));
        const pr = Math.min(this.day, lane.days) * dayDepth;
        poly([[x - hw, 0.056, 0], [x + hw, 0.056, 0], [x + hw, 0.056, pr], [x - hw, 0.056, pr]], rgba(SKY.pane, 0.13));
        line([x - hw, 0.057, end], [x + hw, 0.057, end], rgb(SKY.edge), 2);
        if (lane.traces.length === 0 && lane.ring !== false && this.day >= Math.min(lane.days, horizon)) {
          // An empty measured lane gets a grey open ring at the middle of what it still reaches: not
          // found. A caller whose lane is empty for another reason turns it off with `ring: false`.
          const z = end * 0.5;
          const a = P([x, 0.06, z]); const b = P([x + 0.09, 0.06, z]);
          const v = P([x, 0.06, z - 0.09]);
          g.beginPath();
          g.ellipse(a[0], a[1], Math.abs(b[0] - a[0]), Math.max(4, Math.abs(v[1] - a[1])), 0, 0, Math.PI * 2);
          g.strokeStyle = rgba(SKY.ink, 0.7); g.lineWidth = 2.5;
          g.stroke();
        }
      }
      names.push([lane.label, P([x, 0, 0.12])]);
    }
    // The names stand on top of every slab. A long one starts under its own slab and runs outward, but
    // never past the canvas.
    font(small ? 12 : 14, 600);
    g.textAlign = "center"; g.textBaseline = "top"; g.fillStyle = rgb(SKY.ink);
    for (const [name, p] of names) {
      const half = g.measureText(name).width / 2;
      g.fillText(name, Math.min(p[0] + Math.max(0, half - (small ? 40 : 48)), W - half - 6), p[1]);
    }
    g.textBaseline = "middle";
    for (const tick of data.ticks) {
      const p = P([1.24, 0, tick.day * dayDepth]);
      font(small ? 11 : 13);
      g.textAlign = "left"; g.textBaseline = "middle";
      g.fillStyle = rgba(SKY.ink, 0.78); g.fillText(tick.label, p[0] + 4, p[1]);
    }

    // Far to near, the pane drawn among the marks at the depth it has reached.
    const it = this.traces
      .map((e) => ({ lane: e.lane, trace: e.trace, ghost: e.ghost, k: e.k, gone: e.gone, x: laneCentre(e.lane, data.lanes.length), z: e.trace.day * dayDepth }))
      .sort((a, b) => a.z - b.z);
    const cube = (o) => {
      if (o.k <= 0.01) { return; }
      const s = 0.075;
      const y = 0.075 + (1 - o.k) * 0.14;
      g.globalAlpha = o.k;
      if (o.ghost && o.gone > 0.01) {
        // The break-up: 27 shards on fixed paths (nothing here is random), the dashed cube rising
        // behind them — then only the dashed cube stays.
        const q = o.gone;
        for (let a = 0; a < 27 && q < 0.99; a++) {
          const j = (seed) => { const v = Math.sin((a + 1) * seed) * 43758.5; return v - Math.floor(v) - 0.5; };
          const h = s * 0.62 * (1 - q * 0.5);
          const fx = o.x + ((a % 3) - 1) * 0.05 + j(12.9) * q * 0.7;
          const fy = y + (Math.floor(a / 3) % 3) * 0.05 + q * (0.25 + j(78.2) * 0.3);
          const fz = o.z + (Math.floor(a / 9) - 1) * 0.05 + j(39.4) * q * 0.5;
          g.globalAlpha = o.k * (1 - q);
          box(fx, fx + h * 0.6, fy, fy + h * 0.6, fz, fz - h * 0.6, rgb(SKY.mark), rgba(SKY.mark, 0.8), rgba(SKY.mark, 0.6));
        }
        g.globalAlpha = o.k * q;
        box(o.x - s, o.x + s, 0.06, 0.06 + s * 2, o.z + s, o.z - s, null, null, null, rgba(SKY.ink, 0.6), [4, 4]);
      } else {
        const a = P([o.x, 0.058, o.z]);
        g.fillStyle = rgba(SKY.ink, 0.2); g.beginPath();
        g.ellipse(a[0], a[1], a[2] * 0.12, a[2] * 0.05, 0, 0, Math.PI * 2); g.fill();
        box(o.x - s, o.x + s, y, y + s * 2, o.z + s, o.z - s, rgb(SKY.mark), rgb(SKY.mark), rgb(SKY.mark));
        // The approved cube's own top sheen and warm side shade.
        poly([[o.x - s, y + s * 2, o.z + s], [o.x + s, y + s * 2, o.z + s], [o.x + s, y + s * 2, o.z - s], [o.x - s, y + s * 2, o.z - s]], "rgba(255,255,255,0.34)");
        poly([[o.x - s, y, o.z + s], [o.x - s, y + s * 2, o.z + s], [o.x - s, y + s * 2, o.z - s], [o.x - s, y, o.z - s]], "rgba(60,20,0,0.24)");
      }
      g.globalAlpha = 1;
    };
    const pane = () => {
      const near = (this.auto !== null || Math.abs(this.day - horizon) > 0.3) ? 1 : 0.35;
      poly([[-1.17, 0, zPane], [1.17, 0, zPane], [1.17, 0.4, zPane], [-1.17, 0.4, zPane]], rgba(SKY.pane, 0.13 * near), rgba(SKY.pane, 0.85 * near), 1.5);
      line([-1.17, 0.012, zPane], [1.17, 0.012, zPane], rgba(SKY.pane, near), 3);
    };
    let paneDrawn = false;
    for (const o of it) {
      if (!paneDrawn && o.z > zPane) { pane(); paneDrawn = true; }
      cube(o);
    }
    if (!paneDrawn) { pane(); }
    if (this.threadShown > 0.01) {
      // Only the ids the caller listed, in that order, and only the marks already standing.
      const live = [];
      (data.thread || []).forEach((id) => {
        const o = it.find((e) => e.trace.id === id && e.k > 0.9);
        if (o) { live.push(o); }
      });
      if (live.length > 1) {
        const threadPoint = (o) => [o.x, 0.17 + (o.k < 1 ? (1 - o.k) * 0.12 : 0), o.z];
        const n = (live.length - 1) * this.threadShown; const sag = small ? 16 : 34;
        g.strokeStyle = rgb(SKY.mark); g.lineWidth = 2;
        g.beginPath();
        for (let q = 0; q < Math.ceil(n); q++) {
          const a = P(threadPoint(live[q]));
          const b = P(threadPoint(live[q + 1]));
          const reach = Math.min(1, n - q); g.moveTo(a[0], a[1]);
          for (let u = 1; u <= 16; u++) {
            const t = (u / 16) * reach;
            g.lineTo(lerp(a[0], b[0], t), lerp(a[1], b[1], t) - Math.sin(t * Math.PI) * sag);
          }
        }
        g.stroke();
      }
    }
    const placed = [];
    // Labels last, whole; below 600 px only the first lane's trace labels are drawn.
    for (const o of it) {
      if (o.k < 0.5 || (small && o.lane > 0)) { continue; }
      const p = P([o.x, 0.3, o.z]);
      const text = o.trace.label;
      font(small ? 11 : 13, 600);
      const w = g.measureText(text).width + 16;
      const h = 24;
      const bx = Math.min(W - w - 2, Math.max(2, p[0] - w / 2));
      // Marks a day or two apart would print their labels over each other, so a later one takes the
      // nearest free place above or below, always inside the canvas.
      const inside = (y) => Math.min(H - h - 2, Math.max(2, y));
      const taken = (y) => placed.some((q) => Math.abs(q[0] - bx) < Math.max(q[2], w) && Math.abs(q[1] - y) < h);
      const home = inside(p[1] - h - (o.ghost ? 2 : 4));
      let by = home;
      for (let step = 1; taken(by) && step * (h + 2) < H; step++) {
        by = inside(home - step * (h + 2));
        if (taken(by)) { by = inside(home + step * (h + 2)); }
      }
      placed.push([bx, by, w]);
      g.globalAlpha = (o.k - 0.5) * 2;
      g.fillStyle = rgb(SKY.chip); g.strokeStyle = rgba(SKY.mark, 0.9);
      g.lineWidth = 1; g.textAlign = "center"; g.textBaseline = "middle";
      g.beginPath(); g.roundRect(bx, by, w, h, 7);
      g.fill(); g.stroke();
      g.fillStyle = rgb(SKY.ink);
      g.fillText(text, bx + w / 2, by + h / 2 + 1);
      g.globalAlpha = 1;
    }
    // The pane's day leaves with every drawn frame, so the words beside the scene can follow it.
    if (typeof this.o.onDay === "function") { this.o.onDay(this.day); }
  }
}

export function createScene(canvas, data, options) {
  const g = canvas.getContext("2d");
  if (!g) { return nullScene(); }
  return new Scene(canvas, g, data, options);
}
