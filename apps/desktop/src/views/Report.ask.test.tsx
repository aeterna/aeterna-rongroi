// SPDX-FileCopyrightText: 2026 aeterna-rongroi contributors
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of aeterna-rongroi, a cheat-detection tool. Using it to evade detection is out of scope — see AGENTS.md.

// ADR 0099: one "where to ask" block at the end of the Self Check report, absent in SS mode.

import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { clearMocks, mockIPC } from "@tauri-apps/api/mocks";
import { cleanup, render, screen, within } from "@testing-library/react";
import { afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import i18n, { initI18n } from "../i18n";
import type { Mode, ReportView } from "../types";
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
const NO_FOUND_VIEW: ReportView = {
  ...SELF_VIEW,
  evidence: SELF_VIEW.evidence.filter((item) => item.state !== "found"),
  listed: { ...SELF_VIEW.listed, found: 0 },
};

const DISCUSSIONS = "https://github.com/aeterna/aeterna-rongroi/discussions";
const ASK_TITLE = "Is there a row you are unsure about, or think is wrong?";
const ASK_BODY =
  "Ask or tell us on this GitHub page. The page is public: do not post the whole report. The rule's name and the program you think caused it are enough.";

let viewOverride: ReportView | null = null;
let qrUrls: string[] = [];

beforeAll(async () => {
  await initI18n("en");
});

beforeEach(async () => {
  await i18n.changeLanguage("en");
  viewOverride = null;
  qrUrls = [];
  mockIPC((cmd, args) => {
    const payload = (args ?? {}) as Record<string, unknown>;
    switch (cmd) {
      case "report_view":
        return viewOverride ?? ((payload.mode as Mode) === "ss" ? SS_VIEW : SELF_VIEW);
      case "rule_texts":
        return {};
      case "age_texts":
        return {};
      case "code_links":
        return {
          repository: "https://github.com/aeterna/aeterna-rongroi",
          code: "https://github.com/aeterna/aeterna-rongroi",
          commit: null,
          discussions: DISCUSSIONS,
        };
      case "code_link_qr":
        qrUrls.push(String(payload.url ?? ""));
        return `<?xml version="1.0" standalone="yes"?><svg xmlns="http://www.w3.org/2000/svg"></svg>`;
      default:
        throw new Error(`unexpected command ${cmd}`);
    }
  });
});

afterEach(() => {
  cleanup();
  clearMocks();
});

describe("Report ask block (ADR 0099)", () => {
  it("shows the heading, sentence and fixed discussions address in Self Check and asks for its QR code", async () => {
    render(<Report mode="self" onBack={() => {}} />);
    const region = await screen.findByRole("region", { name: ASK_TITLE });
    expect(within(region).getByRole("heading", { level: 3, name: ASK_TITLE })).toBeTruthy();
    expect(within(region).getByText(ASK_BODY)).toBeTruthy();
    expect(within(region).getByText(DISCUSSIONS)).toBeTruthy();
    expect(await within(region).findByAltText(`QR code for ${DISCUSSIONS}`)).toBeTruthy();
    expect(qrUrls).toEqual([DISCUSSIONS]);
    expect(DISCUSSIONS).not.toMatch(/[?#]/);
  });

  it("shows the same block when the report has no found row", async () => {
    viewOverride = NO_FOUND_VIEW;
    render(<Report mode="self" onBack={() => {}} />);
    const region = await screen.findByRole("region", { name: ASK_TITLE });
    expect(within(region).getByRole("heading", { level: 3, name: ASK_TITLE })).toBeTruthy();
    expect(within(region).getByText(ASK_BODY)).toBeTruthy();
    expect(within(region).getByText(DISCUSSIONS)).toBeTruthy();
  });

  it("shows none of the ask block in SS mode", async () => {
    render(<Report mode="ss" onBack={() => {}} />);
    await screen.findByText("Overview Summary");
    await screen.findByText(/^Hidden in SS mode:/);
    expect(screen.queryByRole("region", { name: ASK_TITLE })).toBeNull();
    expect(screen.queryByText(ASK_BODY)).toBeNull();
    expect(screen.queryByText(DISCUSSIONS)).toBeNull();
    expect(qrUrls).toEqual([]);
  });
});
