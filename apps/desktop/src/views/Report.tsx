// SPDX-FileCopyrightText: 2026 aeterna-rongroi contributors
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of aeterna-rongroi, a cheat-detection tool. Using it to evade detection is out of scope — see AGENTS.md.

import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { ageTexts, codeLinks, reportView, ruleTexts } from "../api";
import { type EvidenceGroup, groupEvidence, type StateFilter } from "../grouping";
import { withKeys } from "../keys";
import { motionReduced } from "../motion";
import type {
  AgeText,
  BootTime,
  CodeLinks,
  Evidence,
  Mode,
  Observation,
  ReportView,
  RowBand,
  RuleText,
  SavedSummary,
  SsOptions,
} from "../types";
import { AiExportButton } from "./AiExportButton";
import { CodeLink } from "./CodeLink";
import { CommandPalette, evidenceMatches } from "./CommandPalette";
import { EvidenceRow } from "./EvidenceRow";
import { GameScope } from "./GameScope";
import { GameWindowsSection } from "./GameWindows";
import { HumanSummary } from "./HumanSummary";
import "./Report.motion.css";
import { usePresenter } from "./Report.presenter";
import { ReportPresenter } from "./ReportPresenter";
import { ReportProgress } from "./ReportProgress";
import { ReportSkeleton } from "./ReportSkeleton";
import { ReportSummary } from "./ReportSummary";
import { SavedRecordBox } from "./SavedRecordBox";
import { Timeline } from "./Timeline";
import { CrossSource, TraceAges } from "./TraceAges";

/** E1: one rise per group, stepping 120 ms through the first eight groups; past them, no delay. */
const REVEAL_STAGGER_STEP_MS = 120;
const REVEAL_STAGGER_GROUPS = 8;
/** How long one group's rise lasts. */
const REVEAL_DURATION_MS = 300;
/** How long a play can still be running: the last staggered group's delay plus its rise. */
const REVEAL_LIFETIME_MS =
  (REVEAL_STAGGER_GROUPS - 1) * REVEAL_STAGGER_STEP_MS + REVEAL_DURATION_MS;
/** The step for one group's place in the stagger; past the eighth group, no delay at all. */
function revealDelayMs(index: number): number {
  return index < REVEAL_STAGGER_GROUPS ? index * REVEAL_STAGGER_STEP_MS : 0;
}

/** Reads the user's motion preference; a missing matchMedia (tests, jsdom) counts as no request. */
function prefersReducedMotion(): boolean {
  return motionReduced();
}

interface Props {
  mode: Mode;
  /** What the player agreed SS mode may show beyond its default (ADR 0052). */
  options?: SsOptions;
  /** The saved record built at consent, in SS mode (ADR 0073). */
  saved?: SavedSummary;
  onBack: () => void;
}

export function Report({ mode, options, saved, onBack }: Props) {
  const { t, i18n } = useTranslation("report");
  const [view, setView] = useState<ReportView | null>(null);
  const [texts, setTexts] = useState<Record<string, RuleText>>({});
  const [ages, setAges] = useState<Record<string, AgeText>>({});
  const [links, setLinks] = useState<CodeLinks | null>(null);
  const [filter, setFilter] = useState<StateFilter | null>(null);
  const [technicalAll, setTechnicalAll] = useState(false);
  const [searchQuery, setSearchQuery] = useState("");
  const [viewMode, setViewMode] = useState<"summary" | "technical">("summary");
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [focusEvidenceSignal, setFocusEvidenceSignal] = useState(0);
  const [showScrollTop, setShowScrollTop] = useState(false);
  // E1: the group stagger, on while its animation runs, and only ever for the tech view's first
  // show; `revealPlayed` keeps the once-per-mount promise against every later re-render.
  const [revealOn, setRevealOn] = useState(false);
  const revealPlayed = useRef(false);

  useEffect(() => {
    // The way back to the top is only worth a control once the reader has left it.
    const onScroll = () => setShowScrollTop(window.scrollY > 200);
    onScroll();
    window.addEventListener("scroll", onScroll, { passive: true });
    return () => window.removeEventListener("scroll", onScroll);
  }, []);

  useEffect(() => {
    // E1: the stagger plays once per report, on the technical view's first show after the view has
    // loaded. Under reduced motion the groups are simply there; the CSS media query answers the
    // same request anyway, in case the reader switches while a play is on.
    if (view === null || viewMode !== "technical" || revealPlayed.current) return;
    revealPlayed.current = true;
    if (prefersReducedMotion()) return;
    setRevealOn(true);
  }, [view, viewMode]);

  useEffect(() => {
    if (!revealOn) return undefined;
    if (viewMode !== "technical") {
      // Leaving the technical view mid-play ends it: with the class gone, coming back plays nothing.
      setRevealOn(false);
      return undefined;
    }
    // The class stays on exactly as long as the longest play can last, then the groups render plain
    // and no filter, search or view toggle can restart what already played.
    const timer = window.setTimeout(() => setRevealOn(false), REVEAL_LIFETIME_MS);
    return () => window.clearTimeout(timer);
  }, [revealOn, viewMode]);

  useEffect(() => {
    void reportView(mode, options).then(setView);
  }, [mode, options]);

  useEffect(() => {
    void ruleTexts(i18n.language).then(setTexts);
  }, [i18n.language]);

  useEffect(() => {
    // A failed call leaves the retention texts out; the rows themselves still show (ADR 0061).
    void ageTexts(i18n.language)
      .then(setAges)
      .catch(() => {});
  }, [i18n.language]);

  useEffect(() => {
    // Carried fix (b): a failed call leaves `links` at `null`, the same as one still in flight —
    // both mean "not known yet", never a build guessed to be one thing or the other.
    void codeLinks()
      .then(setLinks)
      .catch(() => {});
  }, []);

  useEffect(() => {
    function onKeyDown(event: KeyboardEvent) {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        setPaletteOpen(true);
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  useEffect(() => {
    if (focusEvidenceSignal === 0) return;
    document.querySelector<HTMLElement>(".group h3")?.focus();
  }, [focusEvidenceSignal]);

  // Presenter mode needs the same group order the technical view renders, and the hook has to run
  // before the view's early return; before the view arrives there are simply no groups.
  const groups = view
    ? groupEvidence(
        view.evidence.filter((item) => evidenceMatches(item, texts[item.rule_id], searchQuery)),
        filter,
        view.collector_order,
      )
    : [];
  const groupIds = groups.map((group) => `group-${group.collector}`);
  const presenter = usePresenter(groupIds, mode === "ss" && viewMode === "technical");

  if (!view) {
    return <ReportSkeleton />;
  }
  const { header } = view;
  const rights =
    header.elevated === null
      ? t("header.elevated_unknown")
      : header.elevated
        ? t("header.elevated_yes")
        : t("header.elevated_no");
  const fileBase = links?.commit ? `${links.repository}/blob/${links.commit}` : null;
  const treeBase = links?.commit ? `${links.repository}/tree/${links.commit}` : null;
  // Carried fix (b): whether `codeLinks()` has arrived at all, independent of what it said.
  const linksKnown = links !== null;
  const official = header.provenance.official;
  const query = searchQuery.trim().toLowerCase();
  // E10 picks a position in the rendered order; no row's state or identity decides which group is
  // current or dim.
  const presenterIndex = groupIds.length === 0 ? 0 : Math.min(presenter.index, groupIds.length - 1);

  function pickEvidence(item: Evidence) {
    setSearchQuery(item.rule_id);
    setViewMode("technical");
    setPaletteOpen(false);
    setFocusEvidenceSignal((signal) => signal + 1);
  }

  return (
    <section className="report">
      {mode === "ss" && saved && <SavedRecordBox saved={saved} />}

      <CommandPalette
        open={paletteOpen}
        evidence={view.evidence}
        texts={texts}
        onClose={() => setPaletteOpen(false)}
        onPick={pickEvidence}
      />

      {/* E3: the progress line and group dots belong to the technical view; the summary unmounts them. */}
      {viewMode === "technical" && <ReportProgress groups={groups} />}

      <div className="report-mode-bar">
        <div className="view-switcher-wrap">
          <div className={`glider ${viewMode === "technical" ? "right" : ""}`} />
          <button
            type="button"
            className={`view-pill ${viewMode === "summary" ? "active" : ""}`}
            onClick={() => setViewMode("summary")}
          >
            <svg
              width="15"
              height="15"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2.2"
              strokeLinecap="round"
              strokeLinejoin="round"
              aria-hidden="true"
            >
              <path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2" />
              <circle cx="12" cy="7" r="4" />
            </svg>
            <span>{t("view_switcher.summary")}</span>
          </button>
          <button
            type="button"
            className={`view-pill ${viewMode === "technical" ? "active" : ""}`}
            onClick={() => setViewMode("technical")}
          >
            <svg
              width="15"
              height="15"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2.2"
              strokeLinecap="round"
              strokeLinejoin="round"
              aria-hidden="true"
            >
              <polyline points="16 18 22 12 16 6" />
              <polyline points="8 6 2 12 8 18" />
            </svg>
            <span>{t("view_switcher.technical")}</span>
          </button>
        </div>
        <AiExportButton view={view} header={header} texts={texts} />
      </div>

      <GameScope />

      <div
        className="view-human-wrap"
        style={{ display: viewMode === "summary" ? "block" : "none" }}
      >
        <HumanSummary
          view={view}
          texts={texts}
          onSwitchToTechnical={() => setViewMode("technical")}
          mode={mode}
        />
      </div>

      <div
        className={`view-tech-wrap${revealOn ? " reveal-on" : ""}`}
        style={{ display: viewMode === "technical" ? "block" : "none" }}
      >
        <ReportSummary listed={view.listed} filter={filter} onFilter={setFilter} />

        <dl className="facts context">
          <dt>{mode === "ss" ? t("header.mode_ss") : t("header.mode_self")}</dt>
          <dd />
          <dt>{t("header.scan_tier")}</dt>
          <dd>{header.scan_tier === "full" ? t("header.tier_full") : t("header.tier_standard")}</dd>
          <dt>{t("header.version")}</dt>
          <dd>{header.provenance.version}</dd>
          <dt>{t("header.platform")}</dt>
          <dd>{[header.platform, header.os_build].filter(Boolean).join(" ")}</dd>
          <dt>{t("header.rights")}</dt>
          <dd>{rights}</dd>
          {/* One line of context for reading every time below it, with the sentence that stops a start
            days ago being read as something the player did (ADR 0039). */}
          <dt>{t("header.boot_time")}</dt>
          <dd>
            <BootTimeValue bootTime={header.boot_time} />
          </dd>
          <dt>{t("header.rules")}</dt>
          <dd>
            {header.rules_bundle.rule_count} ·{" "}
            <code>{header.rules_bundle.sha256.slice(0, 12)}</code>
          </dd>
        </dl>

        {/* Facts about the scan, not about the machine: each applies to every rule it stopped, so it
          is stated once here rather than as a row per rule (ADR 0027, ADR 0030). */}
        {view.scope.not_admin > 0 && (
          <p className="scope">{t("scope.not_admin", { checks: view.scope.not_admin })}</p>
        )}
        {view.scope.not_attempted > 0 && (
          <p className="scope">{t("scope.not_attempted", { checks: view.scope.not_attempted })}</p>
        )}
        {(view.scope.not_consented ?? 0) > 0 && (
          <p className="scope">
            {t("scope.not_consented", { checks: view.scope.not_consented ?? 0 })}
          </p>
        )}
        {mode === "ss" && header.scan_tier === "full" && !options?.server_identity && (
          <p className="muted">{t("header.server_identity_hidden")}</p>
        )}
        {mode === "ss" && header.scan_tier === "full" && !options?.download_host && (
          <p className="muted">{t("header.download_host_hidden")}</p>
        )}

        <div className="toolbar">
          <div className="toolbar-search">
            <input
              type="search"
              className="search-input"
              placeholder={t("toolbar.search_placeholder")}
              aria-label={t("toolbar.search_label")}
              value={searchQuery}
              onChange={(event) => setSearchQuery(event.target.value)}
            />
            {searchQuery && (
              <button
                type="button"
                className="clear-search"
                aria-label={t("toolbar.clear_search")}
                onClick={() => setSearchQuery("")}
              >
                ✕
              </button>
            )}
          </div>
          <div className="toolbar-controls">
            {filter ? (
              <p className="muted">
                {t("toolbar.filtered")}{" "}
                <button type="button" className="disclosure" onClick={() => setFilter(null)}>
                  {t("toolbar.clear")}
                </button>
              </p>
            ) : (
              <span />
            )}
            <label className="switch">
              <input
                type="checkbox"
                checked={technicalAll}
                onChange={(event) => setTechnicalAll(event.target.checked)}
              />{" "}
              {t("toolbar.technical_all")}
            </label>
            {mode === "ss" && viewMode === "technical" && (
              <ReportPresenter groupIds={groupIds} presenter={presenter} />
            )}
          </div>
        </div>

        {view.evidence.length === 0 && <p>{t("empty")}</p>}
        {/* A count of 0 is still a filter; choosing it says so rather than showing nothing. */}
        {view.evidence.length > 0 && groups.length === 0 && (
          <p className="muted">{t(query ? "toolbar.search_empty" : "toolbar.filtered_empty")}</p>
        )}
        {groups.map((group, index) => (
          <Group
            key={group.collector}
            group={group}
            texts={texts}
            bands={view.row_bands ?? {}}
            fileBase={fileBase}
            treeBase={treeBase}
            linksKnown={linksKnown}
            official={official}
            technicalAll={technicalAll}
            unfold={filter === "not_found"}
            revealDelay={revealOn ? revealDelayMs(index) : null}
            presenter={presenter.on ? (index === presenterIndex ? "current" : "dim") : null}
          />
        ))}

        {/* After the evidence and apart from it: the times this view may show, in order (ADR 0051). */}
        {/* Above the timeline, in both modes, only when its conditions hold (ADR 0061 section 3). */}
        <CrossSource statements={view.cross_source ?? []} />

        {/* Directly after the latest-session statement, in both modes; absent with no session (ADR 0078). */}
        <GameWindowsSection view={view} mode={mode} />

        <Timeline timeline={view.timeline} texts={texts} />

        {/* Beside the timeline, in both modes (ADR 0061). */}
        {view.trace_ages && <TraceAges ages={view.trace_ages} texts={ages} />}

        {/* Apart from the evidence, and shown in both modes: this is what the program itself left in
          what the collectors saw, not evidence about the PC (ADR 0010). */}
        {view.own_traces.length > 0 && (
          <section className="own-traces" aria-labelledby="own-traces-title">
            <h3 id="own-traces-title">{t("own_traces.title")}</h3>
            <details>
              <summary className="muted">{t("own_traces.note")}</summary>
              <ul className="observations">
                {withKeys(
                  view.own_traces,
                  (entry) => `${entry.collector}:${fieldsOf(entry.observation)}`,
                ).map(([key, entry]) => (
                  <li key={key}>
                    <span className="muted">({entry.collector})</span>
                    <div className="detail">{fieldsOf(entry.observation)}</div>
                  </li>
                ))}
              </ul>
            </details>
          </section>
        )}

        {/* After the evidence and the own traces: what the collectors saw that no rule matched. Self
          mode lists it; in SS mode the list is empty and it is counted below instead (ADR 0014). */}
        {view.unmatched.length > 0 && (
          <section className="unmatched" aria-labelledby="unmatched-title">
            <h3 id="unmatched-title">{t("unmatched.title")}</h3>
            <details>
              <summary className="muted">{t("unmatched.note")}</summary>
              <ul className="observations">
                {withKeys(
                  view.unmatched.flatMap((group) =>
                    group.observations.map((observation) => ({
                      collector: group.collector,
                      observation,
                    })),
                  ),
                  ({ collector, observation }) => `${collector}:${fieldsOf(observation)}`,
                ).map(([key, { collector, observation }]) => (
                  <li key={key}>
                    <span className="muted">({collector})</span>
                    <div className="detail">{fieldsOf(observation)}</div>
                  </li>
                ))}
              </ul>
            </details>
          </section>
        )}

        {mode === "ss" && (
          <p className="muted">
            {t("hidden", {
              notFound: view.hidden.not_found,
              unmeasuredExpected: view.hidden.unmeasured_expected,
              unmeasuredUnexpected: view.hidden.unmeasured_unexpected,
              unmatched: view.hidden.unmatched,
            })}
          </p>
        )}
      </div>

      {/* Where to ask after a Self Check report (ADR 0099): same words whatever the result, nothing from the scan in the address. */}
      {mode === "self" && links !== null && (
        <section className="ask" aria-labelledby="ask-title">
          <h3 id="ask-title">{t("ask.title")}</h3>
          <p>{t("ask.body")}</p>
          <CodeLink text={links.discussions} copy={links.discussions} qr />
        </section>
      )}

      <button type="button" onClick={onBack}>
        {t("common:actions.back")}
      </button>

      {showScrollTop && (
        <button
          type="button"
          className="scroll-top"
          aria-label={t("scroll_top")}
          onClick={() => {
            const reduceMotion = motionReduced();
            window.scrollTo({ top: 0, behavior: reduceMotion ? "auto" : "smooth" });
            // The button unmounts once the window is back at the top, so focus moves to the header's
            // way home rather than falling to the body.
            document.getElementById("home-button")?.focus({ preventScroll: true });
          }}
        >
          <svg
            width="20"
            height="20"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            strokeWidth="2"
            strokeLinecap="round"
            strokeLinejoin="round"
            aria-hidden="true"
          >
            <path d="M12 20V5" />
            <path d="m5 12 7-7 7 7" />
          </svg>
        </button>
      )}
    </section>
  );
}

function Group({
  group,
  texts,
  bands,
  fileBase,
  treeBase,
  linksKnown,
  official,
  technicalAll,
  revealDelay,
  unfold,
  presenter,
}: {
  group: EvidenceGroup;
  texts: Record<string, RuleText>;
  bands: Record<string, RowBand>;
  fileBase: string | null;
  treeBase: string | null;
  linksKnown: boolean;
  official: boolean;
  technicalAll: boolean;
  revealDelay: number | null;
  unfold: boolean;
  presenter: "current" | "dim" | null;
}) {
  const { t } = useTranslation("report");
  const [showNotFound, setShowNotFound] = useState(false);
  const notFound = group.rows.filter((item) => item.state === "not_found");
  const others = group.rows.filter((item) => item.state !== "not_found");
  const counts = (["found", "unmeasured", "not_found"] as const)
    .map((state) => [state, group.rows.filter((item) => item.state === state).length] as const)
    .filter(([, count]) => count > 0)
    .map(([state, count]) => t(`group_count.${state}`, { count }))
    .join(" · ");
  const titleId = `group-${group.collector}`;
  const row = (item: Evidence) => (
    <EvidenceRow
      key={item.rule_id}
      item={item}
      text={texts[item.rule_id]}
      band={bands[item.rule_id]}
      fileBase={fileBase}
      treeBase={treeBase}
      linksKnown={linksKnown}
      official={official}
      technicalAll={technicalAll}
    />
  );
  return (
    <section
      className="group"
      aria-labelledby={titleId}
      data-presenter={presenter ?? undefined}
      style={revealDelay === null ? undefined : { animationDelay: `${revealDelay}ms` }}
    >
      <div className="group-head">
        <h3 id={titleId} tabIndex={-1}>
          {t(`collector.${group.collector}`, { defaultValue: group.collector })}
        </h3>
        <span className="muted counts">{counts}</span>
      </div>
      <ul className="rows">
        {others.map(row)}
        {notFound.length > 0 &&
          (showNotFound || technicalAll || unfold ? (
            notFound.map(row)
          ) : (
            <li>
              <button type="button" className="fold" onClick={() => setShowNotFound(true)}>
                <span className="mark mark-not_found" aria-hidden="true" />
                {t("fold_not_found", { count: notFound.length })}
              </button>
            </li>
          ))}
      </ul>
    </section>
  );
}

function BootTimeValue({ bootTime }: { bootTime: BootTime }) {
  const { t } = useTranslation("report");
  if (bootTime.state === "unmeasured") {
    return <>{t("header.boot_time_unmeasured", { reason: t(`reason.${bootTime.reason}`) })}</>;
  }
  const seconds = bootTime.seconds_since_boot;
  const days = Math.floor(seconds / 86_400);
  const hours = Math.floor((seconds % 86_400) / 3_600);
  const minutes = Math.floor((seconds % 3_600) / 60);
  const since =
    days > 0
      ? t("header.elapsed_days", { days, hours, minutes })
      : t("header.elapsed", { hours, minutes });
  return (
    <>
      {t("header.boot_time_value", { at: bootTime.booted_at, since })}{" "}
      <span className="muted">{t("header.boot_time_note")}</span>
    </>
  );
}

/** One observation as a line of `field=value`, the way both trailing lists show it. */
function fieldsOf(observation: Observation): string {
  return Object.entries(observation.fields)
    .map(([key, value]) => `${key}=${String(value)}`)
    .join(", ");
}
