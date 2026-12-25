// SPDX-FileCopyrightText: 2026 aeterna-rongroi contributors
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of aeterna-rongroi, a cheat-detection tool. Using it to evade detection is out of scope — see AGENTS.md.
// Picks the slabs the time-slabs picture has room for, from trace ages and the timeline (ADR 0045,
// amendment 2026-12-25). Pure: it invents no time, count or state the report does not hold.
import type { ReportView, TraceAge, UnmeasuredReason } from "../types";
/** One found evidence time on a slab: its day before the scan and its rule. */
export interface SlabMark {
  id: string;
  day: number;
  ruleId: string;
}
/** One source's slab as the picture and its list show it. */
export interface Slab {
  id: string;
  name: string;
  days: number | null;
  reason?: UnmeasuredReason;
  /** Read, and it holds nothing with a time. */
  holdsNothing: boolean;
  /** Its oldest time, when that is later than the scan: no day count is made up for it (ADR 0088). */
  afterScan?: string;
  /** Read, and no evidence was found in it. Evidence without a time is still found. */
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
/** A row's name: its collector id, then its subject, or its place when it has no subject. */
function rowName(row: TraceAge): string {
  const detail = row.subject ?? row.place;
  return detail ? `${row.collector} · ${detail}` : row.collector;
}
/**
 * One slab per row of the report's trace ages for the collectors above, in `ORDER`; of a collector
 * with several rows, the first in the report's order. This only picks what the picture has room
 * for: every row stays in the trace-ages section.
 */
export function slabsOf(view: ReportView): Slab[] {
  const rows = view.trace_ages?.rows ?? [];
  const found = new Set(
    view.evidence.filter((entry) => entry.state === "found").map((entry) => entry.rule_id),
  );
  const foundIn = new Set(
    view.evidence.filter((entry) => entry.state === "found").map((entry) => entry.collector),
  );
  const scan = instant(view.header.generated_at);
  const slabs: Slab[] = [];
  for (const collector of ORDER) {
    const row = rows.find((candidate) => candidate.collector === collector);
    if (!row) continue;
    const times: { mark: SlabMark; at: number }[] = [];
    for (const [index, entry] of view.timeline.entries.entries()) {
      const source = entry.source;
      if (entry.collector !== collector || source.kind !== "evidence") continue;
      if (!found.has(source.rule_id)) continue;
      const at = instant(entry.at);
      if (!Number.isFinite(at) || !Number.isFinite(scan) || at > scan) continue;
      const day = Math.max(0, Math.floor((scan - at) / MS_PER_DAY));
      // The id starts with the entry's time so the scene's mark label is its date.
      times.push({ mark: { id: `${entry.at}#${index}`, day, ruleId: source.rule_id }, at });
    }
    const marks = times
      .sort((a, b) => b.at - a.at)
      .slice(0, 3)
      .map((time) => time.mark);
    const base = { id: collector, name: rowName(row), marks, foundWithTime: times.length };
    if (row.state === "unmeasured") {
      slabs.push({ ...base, days: null, reason: row.reason, holdsNothing: false, notFound: false });
    } else {
      slabs.push({
        ...base,
        days: row.days_before ?? 0,
        holdsNothing: row.oldest === undefined,
        afterScan: row.days_before === undefined ? row.oldest : undefined,
        notFound: row.days_before !== undefined && !foundIn.has(collector),
      });
    }
  }
  return slabs;
}
