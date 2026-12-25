// SPDX-FileCopyrightText: 2026 aeterna-rongroi contributors
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of aeterna-rongroi, a cheat-detection tool. Using it to evade detection is out of scope — see AGENTS.md.
// Picks the slabs the time-slabs picture has room for, from trace ages and the timeline (ADR 0045,
// amendment 2026-12-25). Pure: it invents no time, count or state the report does not hold.
import type { ReportView, TimelineEntry, TraceAge, UnmeasuredReason } from "../types";
/** One found evidence time on a slab: its day before the scan and its rule. */
export interface SlabMark {
  id: string;
  day: number;
  ruleId: string;
}
/** One source's slab as the picture and its list show it. */
export interface Slab {
  id: string;
  /** The one log or file this row is about, when the report names one. */
  subject?: string;
  days: number | null;
  reason?: UnmeasuredReason;
  /** Read, and it holds nothing with a time. */
  holdsNothing: boolean;
  /** Its oldest time, when that is later than the scan: no day count is made up for it (ADR 0088). */
  afterScan?: string;
  /** Read, and every check of it answered "not found". Evidence without a time is still found. */
  notFound: boolean;
  /** Every found time, of which `marks` holds the newest three. */
  foundWithTime: number;
  marks: SlabMark[];
}
/** The collectors the picture has room for, in the order the lanes appear. */
const ORDER = ["usn", "prefetch", "userassist", "bam", "pca", "evtx"] as const;
const MS_PER_DAY = 86_400_000;
/** Reads an RFC 3339 time, keeping milliseconds so a longer fractional part parses everywhere. */
function instant(at: string): number {
  return Date.parse(at.replace(/(\.\d{3})\d+/, "$1"));
}
/** Whether a time is from the source `row` is about: a row that names no log covers its collector. */
function isFrom(entry: TimelineEntry, row: TraceAge): boolean {
  if (entry.collector !== row.collector) return false;
  return !row.subject || entry.subject?.split("\\").pop() === row.subject;
}

/**
 * One slab per collector above, in `ORDER`. Of a collector with several rows (one per event log), the
 * row with the most found times, then one that was read, then the report's first; its marks are its own,
 * never another log's. This only picks what the picture has room for: every row stays in the
 * trace-ages section.
 */
export function slabsOf(view: ReportView): Slab[] {
  const rows = view.trace_ages?.rows ?? [];
  const found = new Set(
    view.evidence.filter((entry) => entry.state === "found").map((entry) => entry.rule_id),
  );
  // "Not found" is said of a source only when every check that read it says so.
  const allNotFound = (collector: string) => {
    const states = view.evidence.filter((e) => e.collector === collector).map((e) => e.state);
    return states.length > 0 && states.every((state) => state === "not_found");
  };
  const scan = instant(view.header.generated_at);
  const slabs: Slab[] = [];
  const dated: { entry: TimelineEntry; mark: SlabMark; at: number }[] = [];
  for (const [index, entry] of view.timeline.entries.entries()) {
    const source = entry.source;
    if (source.kind !== "evidence" || !found.has(source.rule_id)) continue;
    const at = instant(entry.at);
    if (!Number.isFinite(at) || !Number.isFinite(scan) || at > scan) continue;
    const day = Math.max(0, Math.floor((scan - at) / MS_PER_DAY));
    // The id starts with the entry's time so the scene's mark label is its date.
    dated.push({ entry, mark: { id: `${entry.at}#${index}`, day, ruleId: source.rule_id }, at });
  }
  for (const collector of ORDER) {
    const [best] = rows
      .filter((candidate) => candidate.collector === collector)
      .map((row) => ({ row, times: dated.filter(({ entry }) => isFrom(entry, row)) }))
      .sort(
        (a, b) =>
          b.times.length - a.times.length ||
          Number(b.row.state === "measured") - Number(a.row.state === "measured"),
      );
    if (!best) continue;
    const { row, times } = best;
    const marks = times
      .sort((a, b) => b.at - a.at)
      .slice(0, 3)
      .map((time) => time.mark);
    const base = {
      id: collector,
      subject: row.subject ?? undefined,
      marks,
      foundWithTime: times.length,
    };
    if (row.state === "unmeasured") {
      slabs.push({ ...base, days: null, reason: row.reason, holdsNothing: false, notFound: false });
    } else {
      slabs.push({
        ...base,
        days: row.days_before ?? 0,
        holdsNothing: row.oldest === undefined,
        afterScan: row.days_before === undefined ? row.oldest : undefined,
        notFound: row.days_before !== undefined && allNotFound(collector),
      });
    }
  }
  return slabs;
}
