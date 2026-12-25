// SPDX-FileCopyrightText: 2026 aeterna-rongroi contributors
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of aeterna-rongroi, a cheat-detection tool. Using it to evade detection is out of scope — see AGENTS.md.
// The time slabs: pure slab selection from the report, and the word list.
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import i18n, { initI18n } from "../i18n";
import type { ReportView, TimelineEntry, TraceAge } from "../types";
import { TimeSlabs } from "./TimeSlabs";
import { slabsOf } from "./TimeSlabs.data";

const SNAPSHOTS = resolve(process.cwd(), "../../crates/rongroi-collectors/tests/snapshots");
const FOUND = "87a53c8f-b0e4-477d-91e7-93b904ba965f";
const NOT_FOUND = "d7191cf3-ce56-480b-8501-66a198f83e08";
/** Reads an insta snapshot, strips its front matter (`---\n…\n---\n`) and parses the JSON body. */
function snapshot(name: string): ReportView {
  const raw = readFileSync(resolve(SNAPSHOTS, `report_snapshot__${name}.snap`), "utf8");
  const body = raw.replace(/\r\n/g, "\n").split("\n---\n").slice(1).join("\n---\n");
  return JSON.parse(body) as ReportView;
}
const BASE = snapshot("trace_ages_elevated_ss_view");
function copy(): ReportView {
  return JSON.parse(JSON.stringify(BASE)) as ReportView;
}
function entry(at: string, collector: string, ruleId = FOUND): TimelineEntry {
  return {
    at,
    collector,
    field: "last_run",
    place: null,
    subject: null,
    source: { kind: "evidence", rule_id: ruleId },
  };
}
function withEmptyPrefetch(): ReportView {
  const view = copy();
  const empty: TraceAge = { collector: "prefetch", state: "measured", count: 0 };
  if (view.trace_ages) {
    view.trace_ages.rows = view.trace_ages.rows.map((row) =>
      row.collector === "prefetch" ? empty : row,
    );
  }
  return view;
}
const LATE = "2026-02-01T00:00:00Z";
function withLatePrefetch(): ReportView {
  const view = copy();
  const late: TraceAge = { collector: "prefetch", state: "measured", oldest: LATE, count: 1 };
  if (view.trace_ages) {
    view.trace_ages.rows = view.trace_ages.rows.map((row) =>
      row.collector === "prefetch" ? late : row,
    );
  }
  return view;
}
beforeAll(async () => {
  await initI18n("en");
});
beforeEach(async () => {
  await i18n.changeLanguage("en");
});
afterEach(() => {
  cleanup();
});
describe("slabsOf", () => {
  it("picks the fixed order once per collector, only where rows exist", () => {
    expect(BASE.trace_ages?.rows.length).toBeGreaterThan(6);
    const slabs = slabsOf(BASE);
    expect(slabs.map((slab) => slab.id)).toEqual([
      "usn",
      "prefetch",
      "userassist",
      "bam",
      "pca",
      "evtx",
    ]);
    expect(slabs.find((slab) => slab.id === "evtx")?.name).toBe(
      "evtx · Microsoft-Windows-CodeIntegrity%4Operational.evtx",
    );
  });
  it("keeps an unmeasured reason, and gives a row without days 0 and holdsNothing", () => {
    expect(slabsOf(BASE).find((slab) => slab.id === "bam")).toMatchObject({
      days: null,
      reason: "access_denied",
      holdsNothing: false,
    });
    const prefetch = slabsOf(withEmptyPrefetch()).find((slab) => slab.id === "prefetch");
    expect(prefetch).toMatchObject({ days: 0, holdsNothing: true, marks: [] });
    expect(prefetch?.reason).toBeUndefined();
  });
  it("marks only found evidence, newest first, at most three", () => {
    const view = copy();
    view.timeline.entries = [
      entry("2025-12-28T00:00:00Z", "prefetch"),
      entry("2025-12-31T00:00:00Z", "prefetch"),
      entry("2025-12-30T00:00:00Z", "prefetch"),
      entry("2025-12-29T00:00:00Z", "prefetch"),
    ];
    const prefetch = slabsOf(view).find((slab) => slab.id === "prefetch");
    expect(prefetch?.marks.map((mark) => mark.day)).toEqual([1, 2, 3]);
    expect(prefetch?.marks.every((mark) => mark.ruleId === FOUND)).toBe(true);
    expect(slabsOf(BASE).find((slab) => slab.id === "evtx")?.marks).toHaveLength(2);
    expect(slabsOf(BASE).find((slab) => slab.id === "pca")?.marks).toEqual([]);
  });
  it("counts every found time, not only the three it draws", () => {
    const view = copy();
    view.timeline.entries = [1, 2, 3, 4, 5].map((n) =>
      entry(`2025-12-${31 - n}T00:00:00Z`, "prefetch"),
    );
    const prefetch = slabsOf(view).find((slab) => slab.id === "prefetch");
    expect(prefetch).toMatchObject({ foundWithTime: 5 });
    expect(prefetch?.marks).toHaveLength(3);
  });
  it("keeps a time later than the scan apart from a source that holds nothing", () => {
    expect(slabsOf(withLatePrefetch()).find((slab) => slab.id === "prefetch")).toMatchObject({
      days: 0,
      holdsNothing: false,
      afterScan: LATE,
    });
  });
  it("says not found only of a source that was read and has no found evidence", () => {
    const ring = (view: ReportView, id: string) =>
      slabsOf(view).find((slab) => slab.id === id)?.notFound;
    expect(ring(BASE, "prefetch")).toBe(true);
    expect(ring(BASE, "bam")).toBe(false);
    expect(ring(withEmptyPrefetch(), "prefetch")).toBe(false);
    expect(ring(withLatePrefetch(), "prefetch")).toBe(false);
    const undated = copy();
    undated.timeline.entries = [];
    undated.evidence = [
      { rule_id: FOUND, collector: "evtx", strength: "tamper", state: "found", observations: [] },
    ];
    expect(ring(undated, "evtx")).toBe(false);
  });
  it("leaves out entries later than the scan and rules that are not found", () => {
    const view = copy();
    view.timeline.entries = [
      entry("2026-01-02T00:00:00Z", "prefetch"),
      entry("2025-12-31T00:00:00Z", "prefetch"),
      entry("2025-12-30T00:00:00Z", "prefetch", NOT_FOUND),
    ];
    const prefetch = slabsOf(view).find((slab) => slab.id === "prefetch");
    expect(prefetch?.marks.map((mark) => mark.day)).toEqual([1]);
  });
});
describe("TimeSlabs", () => {
  it("lists every slab in words in English, with its span, reason and marks", () => {
    const { container, rerender } = render(<TimeSlabs view={BASE} />);
    expect(screen.getByText("How far back each source reaches")).toBeTruthy();
    expect(
      screen.getByText(
        "This shows what the finished scan read. A short slab is ordinary on many PCs: what came before it is not known.",
      ),
    ).toBeTruthy();
    expect(container.querySelectorAll(".time-slabs-list li")).toHaveLength(6);
    const list = container.querySelector(".time-slabs-list")?.textContent ?? "";
    for (const text of [
      "NTFS change journal",
      "Windows Prefetch",
      "Microsoft-Windows-CodeIntegrity%4Operational.evtx",
      "3641 days",
      "not read — Windows refused to open this",
      "2 found with a time",
    ]) {
      expect(list).toContain(text);
    }
    // The picture is named by the section's title; its words are the list.
    expect(screen.getByRole("img", { name: "How far back each source reaches" }).tagName).toBe(
      "CANVAS",
    );
    rerender(<TimeSlabs view={withEmptyPrefetch()} />);
    expect(container.querySelector(".time-slabs-list")?.textContent).toContain(
      "holds nothing with a time",
    );
    rerender(<TimeSlabs view={withLatePrefetch()} />);
    expect(container.querySelector(".time-slabs-list")?.textContent).toContain(
      `oldest ${LATE}, later than this scan's own time`,
    );
  });
  it("lists every slab in Thai, with the unmeasured reason in words", async () => {
    await i18n.changeLanguage("th");
    const { container } = render(<TimeSlabs view={BASE} />);
    expect(screen.getByText("แต่ละแหล่งย้อนดูได้ไกลแค่ไหน")).toBeTruthy();
    const list = container.querySelector(".time-slabs-list")?.textContent ?? "";
    expect(list).toContain("Prefetch ของ Windows");
    expect(list).toContain("3641 วัน");
    expect(list).toContain("อ่านไม่ได้ — Windows ไม่อนุญาตให้เปิดอ่าน");
    expect(list).toContain("เจอแบบมีเวลา 2 รายการ");
  });
  it("renders nothing without trace_ages or rows", () => {
    const view = copy();
    view.trace_ages = undefined;
    const { container, rerender } = render(<TimeSlabs view={view} />);
    expect(container.innerHTML).toBe("");
    const empty = copy();
    if (empty.trace_ages) empty.trace_ages.rows = [];
    rerender(<TimeSlabs view={empty} />);
    expect(container.innerHTML).toBe("");
  });
});
