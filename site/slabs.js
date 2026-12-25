// SPDX-FileCopyrightText: 2026 aeterna-rongroi contributors
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of aeterna-rongroi, a cheat-detection tool. Using it to evade detection is out of scope — see AGENTS.md.
// The landing page's example scan: reads the five sources from the list on the page, draws them with the
// shared scene, and keeps the list's words in step with the day the pane has reached. Every word comes from
// the HTML; without this script the list stands as written and no control shows.

import { createScene } from "./trace-scene.js";

const root = document.querySelector("[data-slabs]");
if (root) start(root);

function start(root) {
  const part = (name) => root.querySelector("[data-slabs-" + name + "]");
  const canvas = part("canvas");
  const play = part("play");
  const remove = part("delete");
  const admin = part("admin");
  const day = part("day");
  const dayLabel = part("day-label");
  const dayOut = part("day-out");
  const status = part("status");
  const items = Array.from(root.querySelectorAll("[data-lane]"));
  const controls = [play, remove, admin, dayLabel, dayOut, day];
  if (!canvas || !status || controls.includes(null) || items.length === 0) return;

  const say = (name, n) => (root.getAttribute("data-msg-" + name) || "").replace("{n}", String(n));
  const horizon = Number(day.max);
  const removeText = remove.textContent;
  const lanes = items.map(readLane);
  if (lanes.includes(null)) return;

  const reduce = window.matchMedia("(prefers-reduced-motion: reduce)");
  let deleted = false;
  let elevated = false;
  let dragged = false; // the reader set the slider last, so the pane follows it and never moves it

  function readLane(item) {
    const name = item.querySelector("b");
    const words = item.querySelector("b ~ span");
    const mark = item.querySelector(".mark");
    if (!name || !words || !mark) return null;
    try {
      return {
        id: item.dataset.lane,
        days: Number(item.dataset.days),
        needsAdmin: item.hasAttribute("data-admin"),
        isFile: item.hasAttribute("data-file"),
        onlyDeleted: item.dataset.tracesWhen === "deleted",
        traces: JSON.parse(item.dataset.traces),
        label: name.textContent,
        item: item,
        words: words,
        mark: mark,
      };
    } catch {
      return null;
    }
  }

  function measured(lane) {
    return !lane.needsAdmin || elevated;
  }

  function tracesOf(lane) {
    return measured(lane) && (!lane.onlyDeleted || deleted) ? lane.traces : [];
  }

  function sceneData() {
    const shown = lanes.map((lane) => ({
      id: lane.id,
      label: lane.label,
      days: measured(lane) ? lane.days : null,
      traces: tracesOf(lane).map((trace, i) => ({
        id: lane.id + "-" + i,
        day: trace.day,
        label: lane.isFile && deleted ? say("deleted") : trace.label,
        ghost: lane.isFile && deleted,
      })),
    }));
    return {
      horizon: horizon,
      ticks: [0, 7, 14, horizon].map((at) => ({
        day: at,
        label: at === 0 ? say("today") : at === horizon ? say("ago", at) : say("days", at),
      })),
      lanes: shown,
      unmeasuredLabel: say("unmeasured"),
      thread: shown.flatMap((lane) => lane.traces.map((trace) => trace.id)),
    };
  }

  // What one source says once the pane has reached `at` days ago: its state and its words.
  function answer(lane, at) {
    if (!measured(lane)) return ["unmeasured", say("admin")];
    if (lane.isFile) return deleted ? ["not_found", say("gone")] : ["found", say("here")];
    const seen = tracesOf(lane).filter((trace) => trace.day <= at + 0.01).length;
    const past = at > lane.days;
    if (seen > 0) {
      const more = past ? " · " + say("beyond", lane.days) : "";
      return ["found", say("found", seen) + more];
    }
    if (past) return ["not_found", say("end", lane.days)];
    const whole = Math.round(at);
    return ["not_found", whole <= 1 ? say("none-one") : say("none", whole)];
  }

  function showDay(at) {
    const whole = Math.round(at);
    const words = whole === 0 ? say("today") : whole === 1 ? say("yesterday") : say("ago", whole);
    if (dayOut.textContent !== words) {
      dayOut.textContent = words;
      day.setAttribute("aria-valuetext", words);
    }
    if (!dragged) day.value = String(at);
    for (const lane of lanes) {
      const [state, text] = answer(lane, at);
      if (lane.words.textContent !== text) lane.words.textContent = text;
      if (lane.item.className === state) continue;
      lane.item.className = state;
      lane.mark.className = "mark mark-" + state.replace("_", "-");
    }
  }

  canvas.hidden = false;
  for (const control of controls) control.hidden = false;
  // The scene reports a day while it is being made, so showDay never touches `scene`.
  const scene = createScene(canvas, sceneData(), {
    reduced: () => reduce.matches,
    onDay: showDay,
  });

  // A toggle shows every source's answer again, and says the new list once for a screen reader.
  function changed() {
    dragged = false;
    scene.setData(sceneData());
    scene.goTo(horizon);
    status.textContent = lanes.map((lane) => lane.label + ": " + answer(lane, horizon)[1]).join(". ");
  }

  play.addEventListener("click", () => {
    dragged = false;
    scene.play();
  });
  remove.addEventListener("click", () => {
    deleted = !deleted;
    remove.textContent = deleted ? say("restore") : removeText;
    changed();
  });
  admin.addEventListener("click", () => {
    elevated = !elevated;
    admin.setAttribute("aria-pressed", String(elevated));
    changed();
  });
  day.addEventListener("input", () => {
    dragged = true;
    scene.goTo(Number(day.value));
  });
  // The canvas draws its own text, so it is drawn again once the page's typeface has arrived.
  if (document.fonts) document.fonts.ready.then(() => scene.setData(sceneData()));
}
