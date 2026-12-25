// SPDX-FileCopyrightText: 2026 aeterna-rongroi contributors
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of aeterna-rongroi, a cheat-detection tool. Using it to evade detection is out of scope — see AGENTS.md.
// The window's time slabs: the shared scene beside its words (ADR 0045, amendment 2026-12-25). Only
// `trace_ages` gives the lengths; the picture is named by the title and the list says it in words.
import type { TFunction } from "i18next";
import { useEffect, useRef } from "react";
import { useTranslation } from "react-i18next";
import { createScene, type Scene, type SceneData } from "../../../../site/trace-scene.js";
import { motionReduced, useAnimationsOff } from "../motion";
import type { Mode, ReportView, UnmeasuredReason } from "../types";
import "./TimeSlabs.css";
import { type Slab, slabsOf } from "./TimeSlabs.data";

const HORIZON = 30;
const TICKS = [0, 7, 14, 30] as const;
/** The name in front of a slab. The event log is many files, so its slab says which one it is. */
function laneLabel(slab: Slab): string {
  const short = SHORT[slab.id] ?? slab.id;
  const log = slab.subject
    ?.replace(/\.evtx$/i, "")
    .replace(/%4.*$/, "")
    .replace(/^Microsoft-Windows-/, "");
  return log ? `${short} (${log})` : short;
}

/** `not_admin` is "not known", never "empty"; `source_absent` and `source_empty` keep their words. */
function notRead(t: TFunction, reason: UnmeasuredReason): string {
  if (reason === "not_admin") return t("trace_ages.not_admin");
  if (reason === "source_absent" || reason === "source_empty") return t(`reason.${reason}`);
  return t("trace_ages.not_read", { reason: t(`reason.${reason}`) });
}
/** Windows' own names, the same in every language and short enough to stand in front of a slab. */
const SHORT: Record<string, string> = {
  usn: "USN Journal",
  prefetch: "Prefetch",
  userassist: "UserAssist",
  bam: "BAM",
  pca: "PCA",
  evtx: "Event log",
};

/** The scene's data with translated labels; marks carry their entry's date from their id. */
export function sceneData(t: TFunction, slabs: Slab[]): SceneData {
  return {
    horizon: HORIZON,
    ticks: TICKS.map((day) => ({
      day,
      label:
        day === 0
          ? t("time_slabs.tick_today")
          : t(day === HORIZON ? "time_slabs.tick_beyond" : "time_slabs.tick_days", { count: day }),
    })),
    lanes: slabs.map((slab) => ({
      id: slab.id,
      label: laneLabel(slab),
      days: slab.days,
      ring: slab.notFound,
      traces: slab.marks.map((mark) => ({
        id: mark.id,
        // Older than the floor: it stands on the last line, which reads "or more", under its own date.
        day: Math.min(mark.day, HORIZON),
        label: mark.id.slice(0, 10),
      })),
    })),
    unmeasuredLabel: t("time_slabs.unmeasured"),
  };
}
interface Props {
  view: ReportView;
  mode?: Mode;
  focusRule?: string | null;
}
export function TimeSlabs({ view, mode, focusRule }: Props) {
  const { t, i18n } = useTranslation("report");
  const slabs = slabsOf(view);
  if (slabs.length === 0) return null;
  return (
    <section className="time-slabs" aria-labelledby="time-slabs-title">
      <h3 id="time-slabs-title">{t("time_slabs.title")}</h3>
      <p className="scope">{t("time_slabs.note")}</p>
      <SlabScene
        data={sceneData(t, slabs)}
        view={view}
        language={i18n.language}
        slabs={slabs}
        mode={mode}
        focusRule={focusRule}
      />
      <ul className="time-slabs-list">
        {slabs.map((slab) => {
          const state =
            slab.days === null ? "unmeasured" : slab.holdsNothing ? "holds-nothing" : "measured";
          let far: string;
          if (slab.days === null) {
            far = slab.reason ? notRead(t, slab.reason) : t("time_slabs.unmeasured");
          } else if (slab.holdsNothing) {
            far = t("trace_ages.holds_nothing");
          } else if (slab.afterScan !== undefined) {
            far = t("trace_ages.oldest_after_scan", { at: slab.afterScan });
          } else {
            far = t("trace_ages.days_before", { count: slab.days });
          }
          return (
            <li key={slab.id} data-state={state}>
              <span className="time-slabs-line">
                <strong>{SHORT[slab.id] ?? slab.id}</strong>
                {slab.subject && ` · ${slab.subject}`}: {far}
                {(slab.foundWithTime > 0 || (slab.days !== null && !slab.holdsNothing)) &&
                  ` · ${t("time_slabs.marks", { count: slab.foundWithTime })}`}
              </span>
            </li>
          );
        })}
      </ul>
    </section>
  );
}
function SlabScene({
  data,
  view,
  language,
  slabs,
  mode,
  focusRule,
}: {
  data: SceneData;
  view: ReportView;
  language: string;
  slabs: Slab[];
  mode?: Mode;
  focusRule?: string | null;
}) {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const sceneRef = useRef<Scene | null>(null);
  const dataRef = useRef(data);
  dataRef.current = data;
  const animationsOff = useAnimationsOff();
  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return undefined;
    const scene = createScene(canvas, dataRef.current, {
      reduced: motionReduced,
      still: mode === "ss",
    });
    sceneRef.current = scene;
    return () => {
      scene.destroy();
      sceneRef.current = null;
    };
  }, [mode]);
  const last = useRef({ view, language });
  useEffect(() => {
    if (last.current.view === view && last.current.language === language) return;
    last.current = { view, language };
    sceneRef.current?.setData(data);
  }, [data, view, language]);
  useEffect(() => {
    if (animationsOff) sceneRef.current?.settle();
  }, [animationsOff]);
  const previousFocus = useRef(focusRule);
  const seenFocus = useRef(false);
  useEffect(() => {
    const first = !seenFocus.current;
    seenFocus.current = true;
    if (first && (focusRule === null || focusRule === undefined)) return;
    if (!first && previousFocus.current === focusRule) return;
    previousFocus.current = focusRule;
    if (focusRule === null || focusRule === undefined) {
      sceneRef.current?.goTo(HORIZON);
      return;
    }
    const mark = slabs
      .flatMap((slab) => slab.marks)
      .find((candidate) => candidate.ruleId === focusRule);
    if (mark) sceneRef.current?.goTo(mark.day);
  }, [focusRule, slabs]);
  return (
    <canvas
      ref={canvasRef}
      className="time-slabs-canvas"
      role="img"
      aria-labelledby="time-slabs-title"
    />
  );
}
