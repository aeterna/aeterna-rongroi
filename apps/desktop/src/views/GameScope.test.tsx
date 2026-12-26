// SPDX-FileCopyrightText: 2026 aeterna-rongroi contributors
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of aeterna-rongroi, a cheat-detection tool. Using it to evade detection is out of scope — see AGENTS.md.

// The game-scope note states which game files were checked before any "not found" count is read.

import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { clearMocks, mockIPC } from "@tauri-apps/api/mocks";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import i18n, { initI18n } from "../i18n";
import type { Mode, ReportView } from "../types";
import { GameScope } from "./GameScope";
import { Report } from "./Report";

// Vitest runs with apps/desktop as the working directory.
const SNAPSHOTS = resolve(process.cwd(), "../../crates/rongroi-collectors/tests/snapshots");

/** Reads an insta snapshot, strips its front matter (`---\n…\n---\n`) and parses the JSON body. */
function snapshot(name: string): ReportView {
  const raw = readFileSync(resolve(SNAPSHOTS, `report_snapshot__${name}.snap`), "utf8");
  const body = raw.replace(/\r\n/g, "\n").split("\n---\n").slice(1).join("\n---\n");
  return JSON.parse(body) as ReportView;
}

const SELF_VIEW = snapshot("secure_boot_off_self_view");
const SS_VIEW = snapshot("secure_boot_off_ss_view");

const EN_TITLE = "Game files: FiveM only";
const EN_BODY = 'Other games on this PC were not checked, so "Not found" does not cover them.';
const EN_MORE = "What about SixM and GTA VI?";
const EN_MORE_TEXT =
  "SixM and GTA VI are in our lab, for study only. This version does not read their files. We are waiting for the official GTA VI on PC.";

const TH_TITLE = "ไฟล์เกม: ตรวจเฉพาะ FiveM";
const TH_BODY = 'เกมอื่นในเครื่องนี้ยังไม่ได้ตรวจ "ไม่เจอ" จึงไม่รวมเกมอื่น';
const TH_MORE = "แล้ว SixM กับ GTA VI ล่ะ";
const TH_MORE_TEXT =
  "SixM และ GTA VI อยู่ในห้องทดลองเพื่อการศึกษาเท่านั้น รุ่นนี้ไม่อ่านไฟล์ของเกมเหล่านั้น เรารอ GTA VI บน PC อย่างเป็นทางการ";

beforeAll(async () => {
  await initI18n("en");
});

beforeEach(async () => {
  await i18n.changeLanguage("en");
  mockIPC((cmd, args) => {
    const payload = (args ?? {}) as Record<string, unknown>;
    switch (cmd) {
      case "report_view":
        return (payload.mode as Mode) === "ss" ? SS_VIEW : SELF_VIEW;
      case "rule_texts":
        return {};
      case "age_texts":
        return {};
      case "code_links":
        return {
          repository: "https://example.invalid",
          code: "",
          commit: null,
          discussions: "https://example.invalid/discussions",
        };
      default:
        throw new Error(`unexpected command ${cmd}`);
    }
  });
});

afterEach(() => {
  cleanup();
  clearMocks();
});

describe("GameScope words", () => {
  it("shows the exact English words", () => {
    render(<GameScope />);
    expect(screen.getByText(EN_TITLE)).toBeTruthy();
    expect(screen.getByText(EN_BODY)).toBeTruthy();
    expect(screen.getByText(EN_MORE)).toBeTruthy();
    expect(screen.getByText(EN_MORE_TEXT)).toBeTruthy();
  });

  it("shows the exact Thai words", async () => {
    await i18n.changeLanguage("th");
    render(<GameScope />);
    expect(screen.getByText(TH_TITLE)).toBeTruthy();
    expect(screen.getByText(TH_BODY)).toBeTruthy();
    expect(screen.getByText(TH_MORE)).toBeTruthy();
    expect(screen.getByText(TH_MORE_TEXT)).toBeTruthy();
  });
});

describe("GameScope note", () => {
  it("marks the note with the not-measured mark and starts with the SixM and GTA VI note closed", () => {
    const { container } = render(<GameScope />);
    const note = screen.getByRole("note");
    expect(note.className).toBe("game-scope");
    const mark = note.querySelector(".mark.mark-unmeasured");
    expect(mark).toBeTruthy();
    expect(mark?.getAttribute("aria-hidden")).toBe("true");
    const details = container.querySelector("details");
    expect(details).toBeTruthy();
    expect(details?.open).toBe(false);
  });

  it("opens the SixM and GTA VI note when its summary is chosen", () => {
    const { container } = render(<GameScope />);
    const details = container.querySelector("details");
    if (!details) throw new Error("no details in GameScope");
    expect(details.open).toBe(false);
    fireEvent.click(screen.getByText(EN_MORE));
    expect(details.open).toBe(true);
  });
});

describe("Report game-scope placement", () => {
  const modes: Mode[] = ["self", "ss"];

  for (const mode of modes) {
    it(`shows the note once, after the mode bar and before both views' counts, in ${mode} mode`, async () => {
      render(<Report mode={mode} onBack={() => {}} />);
      const note = await screen.findByRole("note");
      expect(document.querySelectorAll(".game-scope")).toHaveLength(1);
      expect(screen.getAllByRole("note")).toHaveLength(1);

      const modeBar = document.querySelector(".report-mode-bar");
      const humanWrap = document.querySelector(".view-human-wrap");
      const humanCounts = document.querySelector(".view-human-wrap .tally");
      const techCounts = document.querySelector(".view-tech-wrap .tally");
      expect(modeBar).toBeTruthy();
      expect(humanWrap).toBeTruthy();
      expect(humanCounts).toBeTruthy();
      expect(techCounts).toBeTruthy();
      if (!modeBar || !humanWrap || !humanCounts || !techCounts) return;

      expect(
        modeBar.compareDocumentPosition(note) & Node.DOCUMENT_POSITION_FOLLOWING,
      ).toBeTruthy();
      expect(
        note.compareDocumentPosition(humanWrap) & Node.DOCUMENT_POSITION_FOLLOWING,
      ).toBeTruthy();
      expect(
        note.compareDocumentPosition(humanCounts) & Node.DOCUMENT_POSITION_FOLLOWING,
      ).toBeTruthy();
      expect(
        note.compareDocumentPosition(techCounts) & Node.DOCUMENT_POSITION_FOLLOWING,
      ).toBeTruthy();

      fireEvent.click(screen.getByRole("button", { name: "Detailed Report" }));
      expect(document.querySelectorAll(".game-scope")).toHaveLength(1);
      expect(screen.getAllByRole("note")).toHaveLength(1);
    });
  }
});
