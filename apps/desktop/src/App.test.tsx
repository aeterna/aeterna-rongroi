// SPDX-FileCopyrightText: 2026 aeterna-rongroi contributors
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of aeterna-rongroi, a cheat-detection tool. Using it to evade detection is out of scope — see AGENTS.md.

// L4: the UI renders the same report the Rust pipeline produces (the insta snapshots), through mocked IPC.

import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { clearMocks, mockIPC } from "@tauri-apps/api/mocks";
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";
import i18n, { initI18n } from "./i18n";
import type {
  GameCandidate,
  GameWindows,
  ReportHeader,
  ReportView,
  RuleText,
  UnmeasuredReason,
} from "./types";
import { COPIED_FOR_MS } from "./views/CodeLink";

// Vitest runs with apps/desktop as the working directory.
const SNAPSHOTS = resolve(process.cwd(), "../../crates/rongroi-collectors/tests/snapshots");

/** Reads an insta snapshot, strips its front matter (`---\n…\n---\n`) and parses the JSON body. */
function snapshot(name: string): ReportView {
  const raw = readFileSync(resolve(SNAPSHOTS, `report_snapshot__${name}.snap`), "utf8");
  const body = raw.replace(/\r\n/g, "\n").split("\n---\n").slice(1).join("\n---\n");
  return JSON.parse(body) as ReportView;
}

const RULE_ID = "7c1f3a52-9d4e-4b8a-a6f2-3e5d9b0c41e7";
const ENGLISH_RETENTION =
  "Current setting only. It says nothing about how the PC was configured in the past.";
const THAI_RETENTION = "เป็นค่าที่ตั้งไว้ตอนนี้เท่านั้น บอกไม่ได้ว่าในอดีตเครื่องนี้เคยตั้งค่าไว้อย่างไร";
// Both are mandatory in every rule and CI rejects a rule that leaves either empty, so the mock
// carries them the way the real bundle does (ADR 0027).
const ENGLISH_DESCRIPTION = "Windows reports that UEFI Secure Boot is off.";
const THAI_DESCRIPTION = "Windows รายงานว่า UEFI Secure Boot ปิดอยู่";
const ENGLISH_FALSEPOSITIVE = "PCs that boot in legacy BIOS or CSM mode";
const THAI_FALSEPOSITIVE = "เครื่องที่บูตแบบ legacy BIOS หรือ CSM";
const selfView = snapshot("secure_boot_off_self_view");
const ssView = snapshot("secure_boot_off_ss_view");

// The evidence entry these tests build their overrides from: the Secure Boot rule, found by id
// rather than taken as `evidence[0]`. Every assertion below is about that rule's own text, and the
// order of the evidence list is the order of the rules bundle — which changes whenever a rule is
// added, as `rules/evtx/` did.
function subject(view: ReportView) {
  const found = view.evidence.find((item) => item.rule_id === RULE_ID);
  if (!found) {
    throw new Error(`the snapshot has no evidence for ${RULE_ID}`);
  }
  return found;
}
let calls: string[] = [];
let viewOverride: ReportView | null = null;
/** Rule texts added to the mocked `rule_texts` answer, for tests that need a timeline selector's. */
let extraTexts: Record<string, RuleText> = {};
let headerOverride: ReportHeader | null = null;
let linksOverride: {
  repository: string;
  code: string;
  commit: string | null;
  discussions: string;
} | null = null;
// Carried fix (b): a `code_links` call that never resolves, so `links` stays `null` — the same shape
// the UI sees while the call is still in flight or after it failed.
let linksNeverResolve = false;
/** An IPC call Rust refused, for the pages that must say so rather than stay blank. */
let headerFails = false;
let linksFail = false;
let clipboardWrites: string[] = [];
/** What the mocked Rust saw of the saved record (ADR 0073). */
let savedArgs: Record<string, unknown>[] = [];
let saveAnswer: string | null = "C:\\Users\\player\\Documents\\rongroi-K7Q-2MX-3f9a1c2e.json";
const DIGEST = "3f9a1c2e7b4d5a60918273645f0e1d2c3b4a5968778695a4b3c2d1e0f9a8b7c6";
const VISUAL_HASH = "9c4d7e2a1b3f5068";
const REPOSITORY = "https://github.com/aeterna/aeterna-rongroi";
const COMMIT = "2c673c54aeb084cd3773057efbb9ed3b98fd2dbc";
// Carried fix (d): the real descriptor before any test stubs it, so it can be restored afterwards
// instead of leaking a fake `navigator.clipboard` into the next test file.
const originalClipboardDescriptor = Object.getOwnPropertyDescriptor(navigator, "clipboard");

beforeAll(async () => {
  await initI18n("en");
});

beforeEach(async () => {
  calls = [];
  viewOverride = null;
  extraTexts = {};
  headerOverride = null;
  linksOverride = null;
  linksNeverResolve = false;
  headerFails = false;
  linksFail = false;
  clipboardWrites = [];
  savedArgs = [];
  saveAnswer = "C:\\Users\\player\\Documents\\rongroi-K7Q-2MX-3f9a1c2e.json";
  await i18n.changeLanguage("en");
  mockIPC((cmd, args) => {
    calls.push(cmd);
    const payload = (args ?? {}) as Record<string, unknown>;
    switch (cmd) {
      case "report_header":
        if (headerFails) {
          throw new Error("refused");
        }
        return headerOverride ?? selfView.header;
      case "report_view":
        return viewOverride ?? (payload.mode === "ss" ? ssView : selfView);
      case "rule_texts":
        return {
          ...extraTexts,
          [RULE_ID]: {
            title: payload.lang === "th" ? "Secure Boot ถูกปิดอยู่" : "Secure Boot is turned off",
            description: payload.lang === "th" ? THAI_DESCRIPTION : ENGLISH_DESCRIPTION,
            falsepositives: [payload.lang === "th" ? THAI_FALSEPOSITIVE : ENGLISH_FALSEPOSITIVE],
            retention: payload.lang === "th" ? THAI_RETENTION : ENGLISH_RETENTION,
            status: "test",
            files: {
              rule: "rules/posture/boot/secure-boot-disabled/rule.yaml",
              fixtures: "rules/posture/boot/secure-boot-disabled/tests",
              collector: "crates/rongroi-collectors/src/posture.rs",
              references: [],
            },
          },
        };
      case "age_texts":
        return {
          prefetch: {
            retention:
              payload.lang === "th"
                ? "Windows ลบไฟล์ Prefetch เอง"
                : "Windows removes Prefetch files itself.",
            documented: false,
            references: ["docs/adr/0030-the-words-for-what-was-not-measured.md"],
          },
        };
      case "code_links":
        if (linksNeverResolve) {
          return new Promise(() => {});
        }
        if (linksFail) {
          throw new Error("refused");
        }
        return (
          linksOverride ?? {
            repository: REPOSITORY,
            code: REPOSITORY,
            commit: null,
            discussions: `${REPOSITORY}/discussions`,
          }
        );
      case "relaunch_full":
        return "failed";
      case "build_saved_record": {
        savedArgs.push(payload);
        const typed = payload.caseCode as string | null;
        if (typed === "K7Q-2MU") {
          throw "a case code cannot hold 'U'";
        }
        return {
          digest: DIGEST,
          size: 163_000,
          case_code: typed ? "K7Q-2MX" : null,
          visual_hash: VISUAL_HASH,
        };
      }
      case "save_saved_record":
        return saveAnswer;
      case "code_link_qr":
        return `<?xml version="1.0" standalone="yes"?><svg xmlns="http://www.w3.org/2000/svg"></svg>`;
      default:
        throw new Error(`unexpected command ${cmd}`);
    }
  });
});

afterEach(() => {
  cleanup();
  clearMocks();
  if (originalClipboardDescriptor) {
    Object.defineProperty(navigator, "clipboard", originalClipboardDescriptor);
  } else {
    // jsdom had no `navigator.clipboard` of its own before any test stubbed it.
    (navigator as { clipboard?: unknown }).clipboard = undefined;
  }
});

/** Opens a closed row by clicking its title. */
function openRow(title: string) {
  fireEvent.click(screen.getByText(title));
}

function stubClipboard(result: "ok" | "refused") {
  Object.defineProperty(navigator, "clipboard", {
    configurable: true,
    value: {
      writeText: (text: string) => {
        if (result === "refused") {
          return Promise.reject(new Error("refused"));
        }
        clipboardWrites.push(text);
        return Promise.resolve();
      },
    },
  });
}

describe("App", () => {
  it("snapshots are the Rust pipeline output", () => {
    expect(selfView.mode).toBe("self");
    expect(ssView.mode).toBe("ss");
    expect(subject(selfView).rule_id).toBe(RULE_ID);
  });

  it("announces an unofficial build on the start screen", async () => {
    render(<App />);
    expect(await screen.findByRole("alert")).toHaveProperty(
      "textContent",
      expect.stringContaining("UNOFFICIAL BUILD"),
    );
  });

  // ADR 0051: the SS view shows its timeline, with what it never says above it, and the scan's own
  // time as an anchor.
  // ADR 0061: the SS view shows how far back each source reaches, beside the anchors; a source not
  // read without administrator rights is "not known", never "empty"; the statement is shown with
  // every record's line and its ordinary causes in full.
  it("shows the trace ages and the cross-source statement in SS mode", async () => {
    viewOverride = snapshot("trace_ages_elevated_ss_view");
    render(<App />);
    fireEvent.click(await screen.findByText("Screenshare check (SS mode)"));
    fireEvent.click(screen.getByText("I agree — show the SS view"));
    expect(await screen.findByText("How far back the traces reach")).toBeTruthy();
    expect(screen.getByText(/beside when parts of this PC were set up/)).toBeTruthy();
    expect(
      screen.getByText(
        /Windows installed or last feature-upgraded \(InstallDate\): 2025-10-21, 72 days before this scan/,
      ),
    ).toBeTruthy();
    expect(screen.getByText(/Earliest installation date Windows Setup kept \(2 kept/)).toBeTruthy();
    expect(screen.getByText(/1 other logs: 1 hold records, 0 not read/)).toBeTruthy();
    expect(
      screen.getByText(/Windows removes Prefetch files itself\. \(not documented/),
    ).toBeTruthy();
    expect(screen.getByText("a clock that was changed")).toBeTruthy();

    expect(
      screen.getByText("FiveM on this PC, beside Windows' records of programs that ran"),
    ).toBeTruthy();
    expect(
      screen.getByText(
        /no entry for FiveM\.exe, GTA5\.exe, GTA5_Enhanced\.exe, PlayGTAV\.exe or FiveM_b…_GTAProcess\.exe\. It holds 1 entries; the oldest is from 2016-01-12/,
      ),
    ).toBeTruthy();
    expect(
      screen.getByText(
        "not read — Windows refused to open this. Whether it holds an entry is not known.",
      ),
    ).toBeTruthy();
    expect(screen.getByText(/This is not evidence of anything/)).toBeTruthy();
    expect(
      screen.getByText(
        "a clock that was changed, so that times from different sources are not on the same clock",
      ),
    ).toBeTruthy();
  });

  // ADR 0062: each edition's last session beside its own folders, in both languages, from the
  // synthetic hosts' snapshots — the session line, each line form, the join line, the margin, the
  // causes in full, and "not known".
  it("shows each edition's session statement in SS mode", async () => {
    const statements = snapshot(
      "session_elevated_statements",
    ) as unknown as ReportView["cross_source"];
    viewOverride = { ...snapshot("trace_ages_elevated_ss_view"), cross_source: statements };
    render(<App />);
    fireEvent.click(await screen.findByText("Screenshare check (SS mode)"));
    fireEvent.click(screen.getByText("I agree — show the SS view"));
    expect(
      await screen.findByText("FiveM for GTA V Legacy: its last session, beside its own folders"),
    ).toBeTruthy();
    expect(
      screen.getByText(
        "began 2025-12-31T20:00:00Z (Prefetch, FiveM.exe); ended 2025-12-31T21:30:00Z (BAM); 2 hours before this scan",
      ),
    ).toBeTruthy();
    expect(screen.getByText("last written 36 hours before the session began")).toBeTruthy();
    expect(screen.getByText("Resource cache index (priv)")).toBeTruthy();
    expect(screen.getByText("not read: the folder could not be listed")).toBeTruthy();
    expect(
      screen.getByText(
        "last created 1 minute after the session began; the folder's latest log write was 40 minutes before the session ended",
      ),
    ).toBeTruthy();
    // The per-server cache is not compared (owner decision 12 of 2026-10-02).
    expect(screen.queryByText("(written when a server is joined)")).toBeNull();
    expect(screen.queryByText("Server cache")).toBeNull();
    expect(
      screen.getAllByText(
        "A time more than 10 minutes before the session began is shown as before it; any later time as after it.",
      ),
    ).toHaveLength(2);
    expect(
      screen.getByText(
        "FiveM ended by Task Manager, a crash or a shutdown, which may skip the write it makes when it closes",
      ),
    ).toBeTruthy();
  });

  it("says when FiveM last ran is not known, in Thai", async () => {
    const statements = snapshot(
      "session_limited_running_statements",
    ) as unknown as ReportView["cross_source"];
    viewOverride = { ...snapshot("trace_ages_elevated_ss_view"), cross_source: statements };
    await i18n.changeLanguage("th");
    render(<App />);
    fireEvent.click(await screen.findByText("ตรวจเครื่องตัวเอง"));
    expect(
      await screen.findByText("ยังรันอยู่ตั้งแต่ 2025-12-31T23:40:00Z (process ที่กำลังรัน, FiveM.exe)"),
    ).toBeTruthy();
    expect(
      screen.getByText(/^ไม่รู้ว่า FiveM รันครั้งล่าสุดเมื่อไร เพราะอ่าน Prefetch และ BAM ไม่ได้ \(/),
    ).toBeTruthy();
  });

  it("says a source not read without administrator rights is not known, in Thai too", async () => {
    const view = snapshot("trace_ages_elevated_ss_view");
    const ages = view.trace_ages;
    if (!ages) {
      throw new Error("the snapshot has no trace ages");
    }
    viewOverride = {
      ...view,
      cross_source: [],
      trace_ages: {
        ...ages,
        rows: ages.rows.map((row) =>
          row.collector === "prefetch"
            ? { collector: "prefetch", state: "unmeasured", reason: "not_admin" }
            : row,
        ),
      },
    };
    await i18n.changeLanguage("th");
    render(<App />);
    fireEvent.click(await screen.findByText("ตรวจเครื่องตัวเอง"));
    expect(await screen.findByText("ร่องรอยย้อนกลับไปได้ไกลแค่ไหน")).toBeTruthy();
    expect(screen.getByText("อ่านไม่ได้เพราะไม่มีสิทธิ์ผู้ดูแลระบบ — ไม่รู้")).toBeTruthy();
    expect(screen.queryByText("FiveM ในเครื่องนี้ เทียบกับบันทึกของ Windows ว่าโปรแกรมใดเคยรัน")).toBeNull();
  });

  // ADR 0088: an install date dated after the scan keeps its date, says it is later than the scan,
  // and shows no day count.
  it("shows an anchor dated after the scan with its date and no day count", async () => {
    const view = snapshot("trace_ages_elevated_ss_view");
    const ages = view.trace_ages;
    if (!ages) {
      throw new Error("the snapshot has no trace ages");
    }
    viewOverride = {
      ...view,
      trace_ages: {
        ...ages,
        anchors: ages.anchors.map((anchor) =>
          anchor.anchor === "install_date"
            ? { anchor: "install_date", state: "measured", on: "2026-11-02", source: "HKLM" }
            : anchor,
        ),
      },
    };
    render(<App />);
    fireEvent.click(await screen.findByText("Screenshare check (SS mode)"));
    fireEvent.click(screen.getByText("I agree — show the SS view"));
    const anchorLine = await screen.findByText(
      /Windows installed or last feature-upgraded \(InstallDate\): 2026-11-02/,
    );
    expect(anchorLine.textContent).toContain("2026-11-02, later than this scan's own date");
    expect(anchorLine.textContent).not.toMatch(/\d+ days? before/);
  });

  it("shows the timeline in SS mode with its note and the scan time", async () => {
    render(<App />);
    fireEvent.click(await screen.findByText("Screenshare check (SS mode)"));
    fireEvent.click(screen.getByText("I agree — show the SS view"));
    expect(await screen.findByText("Timeline")).toBeTruthy();
    expect(screen.getByText(/An order of recorded times is not an order of events/)).toBeTruthy();
    expect(screen.getByText("This scan ran")).toBeTruthy();
    expect(screen.getByText(ssView.header.generated_at)).toBeTruthy();
  });

  it("names the selector behind a selected time and its ordinary causes", async () => {
    viewOverride = {
      ...ssView,
      timeline: {
        entries: [
          {
            at: "2026-09-15T18:02:11Z",
            collector: "prefetch",
            field: "last_run",
            place: null,
            source: { kind: "selector", selector_id: "selector-id" },
            subject: "FIVEM.EXE",
          },
        ],
        bands: [],
        unmeasured: [{ collector: "usn", reason: "not_admin" }],
      },
    };
    extraTexts = {
      "selector-id": {
        title: "When Prefetch recorded a program named like FiveM or GTA V",
        description: "Puts a time on the timeline.",
        falsepositives: ["Any program of one of these names"],
        retention: "Only the Prefetch files still in the folder.",
        status: "experimental",
        files: { rule: "r", fixtures: "f", collector: "c", references: [] },
      },
    };
    render(<App />);
    fireEvent.click(await screen.findByText("Screenshare check (SS mode)"));
    fireEvent.click(screen.getByText("I agree — show the SS view"));
    expect(await screen.findByText(/Windows Prefetch · FIVEM\.EXE/)).toBeTruthy();
    expect(
      screen.getAllByText(/When Prefetch recorded a program named like FiveM or GTA V/).length,
    ).toBe(2);
    expect(screen.getByText("Any program of one of these names")).toBeTruthy();
    expect(
      screen.getByText(
        "NTFS change journal: not measured — Windows would not show this without administrator rights",
      ),
    ).toBeTruthy();
  });

  it("shows nothing from the report when SS consent is refused", async () => {
    render(<App />);
    fireEvent.click(await screen.findByText("Screenshare check (SS mode)"));
    expect(screen.getByText("You may refuse.")).toBeTruthy();
    // The scan ran before this screen, so consent has to say what it read, not only settings.
    expect(
      screen.getByText(/what Windows recorded about programs that ran \(Prefetch, BAM/),
    ).toBeTruthy();
    // ADR 0051: what the SS timeline shows is named, program by program.
    expect(
      screen.getByText(
        /a timeline of: .*GTA5_Enhanced\.exe, PlayGTAV\.exe or FiveM_b<number>_GTAProcess\.exe/,
      ),
    ).toBeTruthy();
    // The boot time is not a collector, and staff see it at the top of the report (ADR 0039).
    expect(screen.getByText(/when Windows last started, which staff will see/)).toBeTruthy();
    expect(screen.getByText(/marked read-only/)).toBeTruthy();
    fireEvent.click(screen.getByText("I refuse"));
    expect(screen.getByText("Nothing was shown")).toBeTruthy();
    expect(calls).not.toContain("report_view");
  });

  it("shows the SS view with hidden counts after consent", async () => {
    render(<App />);
    fireEvent.click(await screen.findByText("Screenshare check (SS mode)"));
    fireEvent.click(screen.getByText("I agree — show the SS view"));
    expect(await screen.findByText("Found")).toBeTruthy();
    expect(await screen.findByText("Check: Secure Boot is turned off")).toBeTruthy();
    // One not-found rule is hidden: `tpm-absent` is `context` strength, and SS mode lists a context
    // rule only when it matches, while posture rules are listed whatever their state (ADR 0011).
    // Twenty-two not-measured rules are hidden: the firmware reading needs administrator rights, which this
    // fixture's scan did not have, so it is said once in the scope line rather than as a row (ADR 0038);
    // the nine full-scan rules, because this was a standard scan, which every rule expects (ADR 0052,
    // ADR 0055, ADR 0064, ADR 0096); the
    // seven `os_image` rules, because this fixture describes no `CurrentVersion` key for them to read
    // (ADR 0056); and three `install_marker` rules, because the fixture sets no environment variable
    // for the folders they name (ADR 0057). Since ADR 0094 the BAM rule for a Windows program's
    // name outside Windows' folders is one more; its Prefetch and Process rules are listed as rows,
    // since they are not expected. The one unmatched observation is `install_marker`'s registry
    // marker, which needs no environment variable and answered `present: false`.
    expect(
      screen.getByText(
        "Hidden in SS mode: 1 not found · 22 not measured (expected) · 0 not measured (not expected) · 1 unmatched observations",
      ),
    ).toBeTruthy();
    expect(calls).toContain("report_view");
  });

  it("builds the saved record at consent with the typed case code and shows its digest for staff to note", async () => {
    render(<App />);
    fireEvent.click(await screen.findByText("Screenshare check (SS mode)"));
    fireEvent.change(screen.getByPlaceholderText("XXX-XXX"), { target: { value: "k7q-2mx" } });
    fireEvent.click(screen.getByText("I agree — show the SS view"));
    expect(await screen.findByText("3f9a 1c2e 7b4d 5a60")).toBeTruthy();
    expect(screen.getByText("K7Q-2MX")).toBeTruthy();
    expect(screen.getByText(DIGEST)).toBeTruthy();
    expect(screen.getByText(VISUAL_HASH)).toBeTruthy();
    expect(screen.getByText(/Visual check code/)).toBeTruthy();
    expect(savedArgs).toEqual([
      {
        options: { server_identity: false, account_identifier: false, download_host: false },
        caseCode: "k7q-2mx",
      },
    ]);
  });

  it("keeps the player on the consent screen when the case code is refused", async () => {
    render(<App />);
    fireEvent.click(await screen.findByText("Screenshare check (SS mode)"));
    fireEvent.change(screen.getByPlaceholderText("XXX-XXX"), { target: { value: "K7Q-2MU" } });
    fireEvent.click(screen.getByText("I agree — show the SS view"));
    expect(
      await screen.findByText(/That case code was not accepted: a case code cannot hold 'U'/),
    ).toBeTruthy();
    expect(calls).not.toContain("report_view");
  });

  it("saves the record where the player chose and says where, or that it was not saved", async () => {
    render(<App />);
    fireEvent.click(await screen.findByText("Screenshare check (SS mode)"));
    fireEvent.click(screen.getByText("I agree — show the SS view"));
    fireEvent.click(await screen.findByText("Save this report"));
    expect(
      await screen.findByText(
        /Saved to C:\\Users\\player\\Documents\\rongroi-K7Q-2MX-3f9a1c2e\.json/,
      ),
    ).toBeTruthy();
    saveAnswer = null;
    fireEvent.click(screen.getByText("Save this report"));
    expect(await screen.findByText("Not saved.")).toBeTruthy();
  });

  it("offers no save and no digest in Self mode", async () => {
    render(<App />);
    fireEvent.click(await screen.findByText("Check my own PC"));
    expect(await screen.findByText("Found")).toBeTruthy();
    expect(screen.queryByText("Save this report")).toBeNull();
    expect(calls).not.toContain("build_saved_record");
  });

  it("shows the program version in the report header, which the release notes ask people to check", async () => {
    render(<App />);
    fireEvent.click(await screen.findByText("Check my own PC"));
    expect(await screen.findByText("Version")).toBeTruthy();
    expect(screen.getByText(selfView.header.provenance.version)).toBeTruthy();
  });

  // One line of context in the header, in both modes, with the caveat beside it that stops a start
  // days before the scan being read as something the player did (ADR 0039).
  it.each([
    ["Check my own PC", null],
    ["Screenshare check (SS mode)", "I agree — show the SS view"],
  ])("shows when Windows started, with its caveat, after %s", async (open, agree) => {
    render(<App />);
    fireEvent.click(await screen.findByText(open));
    if (agree) {
      fireEvent.click(screen.getByText(agree));
    }
    expect(await screen.findByText("Windows start")).toBeTruthy();
    expect(screen.getByText(/^2025-12-28T21:56:56Z, 3d 2h 3m before this scan\./)).toBeTruthy();
    expect(screen.getByText(/Not reset by "Shut down" with Fast Startup/)).toBeTruthy();
  });

  it("shows when Windows started in Thai", async () => {
    render(<App />);
    await act(async () => {
      await i18n.changeLanguage("th");
    });
    fireEvent.click(await screen.findByText("ตรวจเครื่องตัวเอง"));
    expect(await screen.findByText("Windows เริ่มทำงาน")).toBeTruthy();
    expect(
      screen.getByText(/^2025-12-28T21:56:56Z \(3 วัน 2 ชม\. 3 นาที ก่อนการสแกนนี้\)/),
    ).toBeTruthy();
  });

  // No time where none was measured, and the reason in the words every unmeasured row uses.
  it("shows an unmeasured boot time as a reason and no time", async () => {
    viewOverride = {
      ...selfView,
      header: { ...selfView.header, boot_time: { state: "unmeasured", reason: "not_windows" } },
      // The trace ages read the same header in Rust, so their boot-time anchor says the same.
      trace_ages: selfView.trace_ages && {
        ...selfView.trace_ages,
        anchors: selfView.trace_ages.anchors.map((anchor) =>
          anchor.anchor === "boot_time"
            ? { anchor: "boot_time", state: "unmeasured", reason: "not_windows" }
            : anchor,
        ),
      },
    };
    render(<App />);
    fireEvent.click(await screen.findByText("Check my own PC"));
    expect(await screen.findByText("not measured — not running on Windows")).toBeTruthy();
    expect(screen.queryByText(/before this scan/)).toBeNull();
  });

  it("offers the administrator restart when the scan ran without administrator rights", async () => {
    render(<App />);
    expect(await screen.findByText("Scan as administrator")).toBeTruthy();
  });

  it("does not offer the administrator restart when the scan already had those rights", async () => {
    headerOverride = { ...selfView.header, elevated: true };
    render(<App />);
    // The banner proves the header arrived, so the button is absent by choice and not by timing.
    await screen.findByRole("alert");
    expect(screen.queryByText("Scan as administrator")).toBeNull();
  });

  it("does not offer the administrator restart before the header has loaded", () => {
    render(<App />);
    expect(screen.queryByText("Scan as administrator")).toBeNull();
  });

  // The header is the way back from a long report: the bottom button stays, but reaching it must not
  // be the only way out of a report that runs for pages.
  it("shows no home button on the start screen and one on a report screen that returns to start", async () => {
    render(<App />);
    expect(await screen.findByRole("alert")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Back to the start screen" })).toBeNull();
    fireEvent.click(screen.getByText("Check my own PC"));
    await screen.findByText("Found");
    fireEvent.click(screen.getByRole("button", { name: "Back to the start screen" }));
    expect(screen.getByText("What do you want to do?")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Back to the start screen" })).toBeNull();
  });

  // Beside the home button, the app name and the place the player is in, so a report says what it is.
  it.each([
    ["Check my own PC", null, "aeterna-rongroi / Self check"],
    [
      "Screenshare check (SS mode)",
      "I agree — show the SS view",
      "aeterna-rongroi / Screenshare check",
    ],
  ])("shows the breadcrumb for %s", async (open, agree, trail) => {
    render(<App />);
    fireEvent.click(await screen.findByText(open));
    if (agree) {
      fireEvent.click(screen.getByText(agree));
    }
    await screen.findByText("Found");
    expect(screen.getByRole("navigation", { name: "Breadcrumb" }).textContent).toBe(trail);
  });

  // The breadcrumb already names the app and the place, so a report keeps the <h1> for the heading
  // order but hides it, and does not render the tagline a second time.
  it("hides the app title on a report screen and leaves the start screen's title whole", async () => {
    render(<App />);
    const startHeading = screen.getByRole("heading", { level: 1 });
    expect(startHeading.className).not.toContain("visually-hidden");
    expect(
      screen.getByText(
        "Offline PC check for FiveM communities. Shows evidence — never says a PC is clean.",
      ),
    ).toBeTruthy();

    fireEvent.click(await screen.findByText("Check my own PC"));
    await screen.findByText("Found");
    expect(screen.getByRole("heading", { level: 1 }).className).toContain("visually-hidden");
    expect(
      screen.queryByText(
        "Offline PC check for FiveM communities. Shows evidence — never says a PC is clean.",
      ),
    ).toBeNull();
  });

  // The last part of the trail is the page the reader is on, and says so to assistive technology.
  it("marks the breadcrumb's current place as the page", async () => {
    render(<App />);
    fireEvent.click(await screen.findByText("Check my own PC"));
    await screen.findByText("Found");
    expect(
      screen
        .getByRole("navigation", { name: "Breadcrumb" })
        .querySelector(".breadcrumb-current")
        ?.getAttribute("aria-current"),
    ).toBe("page");
  });

  // The scroll-to-top button unmounts once the window is back at the top, so focus must move to the
  // header's way home instead of falling to the body.
  it("moves focus to the home button when the scroll-to-top button is used", async () => {
    render(<App />);
    fireEvent.click(await screen.findByText("Check my own PC"));
    await screen.findByText("Found");

    const originalScrollY = Object.getOwnPropertyDescriptor(window, "scrollY");
    Object.defineProperty(window, "scrollY", { configurable: true, value: 250 });
    fireEvent.scroll(window);
    const scrollTop = screen.getByRole("button", { name: "Back to top" });
    scrollTop.focus();

    const scrollTo = vi.spyOn(window, "scrollTo").mockImplementation(() => {});
    try {
      fireEvent.click(scrollTop);
      Object.defineProperty(window, "scrollY", { configurable: true, value: 0 });
      fireEvent.scroll(window);
      expect(screen.queryByRole("button", { name: "Back to top" })).toBeNull();
      expect(document.activeElement).toBe(
        screen.getByRole("button", { name: "Back to the start screen" }),
      );
    } finally {
      scrollTo.mockRestore();
      if (originalScrollY) {
        Object.defineProperty(window, "scrollY", originalScrollY);
      } else {
        Reflect.deleteProperty(window, "scrollY");
      }
    }
  });

  // A relaunch ends this process; until the answer arrives, a second click must not start another.
  it("disables the administrator restart while it is in flight and enables it after a decline", async () => {
    let resolveElevate: (outcome: "declined") => void = () => {};
    const pending = new Promise<"declined">((resolve) => {
      resolveElevate = resolve;
    });
    render(<App />);
    const button = await screen.findByRole("button", { name: "Scan as administrator" });
    mockIPC((cmd) => {
      calls.push(cmd);
      if (cmd === "relaunch_elevated") {
        return pending;
      }
      throw new Error(`unexpected command ${cmd}`);
    });
    fireEvent.click(button);
    expect(button).toHaveProperty("disabled", true);
    await act(async () => {
      resolveElevate("declined");
      await pending;
    });
    expect(button).toHaveProperty("disabled", false);
    expect(screen.getByText("You declined the Windows prompt. Nothing changed.")).toBeTruthy();
  });

  it("switches to Thai, keeping the UNOFFICIAL BUILD token in English", async () => {
    render(<App />);
    await act(async () => {
      await i18n.changeLanguage("th");
    });
    fireEvent.click(await screen.findByText("ตรวจเครื่องตัวเอง"));
    expect(await screen.findByText("ตรวจ: Secure Boot ถูกปิดอยู่")).toBeTruthy();
    expect(screen.getByRole("alert").textContent).toContain("UNOFFICIAL BUILD");
  });

  it("lists what the tool itself left, apart from the evidence", async () => {
    viewOverride = {
      ...selfView,
      own_traces: [
        {
          collector: "process",
          observation: {
            collector: "process",
            fields: {
              name: "aeterna-rongroi.exe",
              path: "%USERPROFILE%\\Downloads\\aeterna-rongroi.exe",
            },
          },
        },
      ],
    };
    render(<App />);
    fireEvent.click(await screen.findByText("Check my own PC"));
    fireEvent.click(await screen.findByText("Detailed Report"));
    const section = await screen.findByRole("region", { name: "Own traces (excluded)" });
    expect(section.textContent).toContain("aeterna-rongroi.exe");
    // The evidence list above it is untouched.
    expect(screen.getByText("Check: Secure Boot is turned off")).toBeTruthy();
  });

  it("lists what the collectors saw that no rule matched, apart from the evidence", async () => {
    viewOverride = {
      ...selfView,
      unmatched: [
        {
          collector: "fivem_dir",
          observations: [
            {
              collector: "fivem_dir",
              fields: {
                location: "plugins",
                path: "C:\\Users\\a\\AppData\\Local\\FiveM\\FiveM.app\\plugins\\overlay.dll",
              },
            },
          ],
        },
      ],
    };
    render(<App />);
    fireEvent.click(await screen.findByText("Check my own PC"));
    fireEvent.click(await screen.findByText("Detailed Report"));
    const section = await screen.findByRole("region", { name: "Unmatched observations" });
    expect(section.textContent).toContain("overlay.dll");
    // The evidence list above it is untouched.
    expect(screen.getByText("Check: Secure Boot is turned off")).toBeTruthy();
  });

  it("shows no unmatched section when every observation matched a rule", async () => {
    // The view is given no unmatched group, which is the case under test. The fixture behind
    // `selfView` does produce one — `install_marker` answers its registry marker `present: false` on
    // a host that describes no environment (ADR 0057) — and that is another test's business.
    viewOverride = { ...selfView, unmatched: [] };
    render(<App />);
    fireEvent.click(await screen.findByText("Check my own PC"));
    // The evidence proves the view arrived, so the section is absent by choice and not by timing.
    await screen.findByText("Check: Secure Boot is turned off");
    expect(screen.queryByRole("region", { name: "Unmatched observations" })).toBeNull();
  });

  // A match shown without what else produces it is a match shown as an accusation. Both halves are
  // written in every rule and translated, and neither reached a screen before (ADR 0027).
  it("shows a found entry's description and its false positives", async () => {
    render(<App />);
    fireEvent.click(await screen.findByText("Check my own PC"));
    await screen.findByText("Check: Secure Boot is turned off");
    expect(screen.getByText(`About this check: ${ENGLISH_DESCRIPTION}`)).toBeTruthy();
    expect(screen.getByText("Ordinary things that also produce this:")).toBeTruthy();
    expect(screen.getByText(ENGLISH_FALSEPOSITIVE)).toBeTruthy();
  });

  it("shows a found entry's description and its false positives in Thai", async () => {
    render(<App />);
    await act(async () => {
      await i18n.changeLanguage("th");
    });
    fireEvent.click(await screen.findByText("ตรวจเครื่องตัวเอง"));
    await screen.findByText("ตรวจ: Secure Boot ถูกปิดอยู่");
    expect(screen.getByText(`เกี่ยวกับการตรวจนี้: ${THAI_DESCRIPTION}`)).toBeTruthy();
    expect(screen.getByText("เรื่องปกติที่ทำให้เกิดผลแบบนี้ได้เหมือนกัน:")).toBeTruthy();
    expect(screen.getByText(THAI_FALSEPOSITIVE)).toBeTruthy();
  });

  // `description` says what the check is, which a reader needs whatever the answer was;
  // `falsepositives` explains a match, and nothing matched.
  it("shows the description but no false positives beside a not-found entry", async () => {
    const first = subject(selfView);
    viewOverride = {
      ...selfView,
      evidence: [
        {
          rule_id: first.rule_id,
          collector: first.collector,
          strength: first.strength,
          state: "not_found",
          retention: ENGLISH_RETENTION,
        },
      ],
    };
    render(<App />);
    fireEvent.click(await screen.findByText("Check my own PC"));
    fireEvent.click(await screen.findByText("Not found: 1 — show what was checked"));
    openRow("Check: Secure Boot is turned off");
    expect(await screen.findByText(`About this check: ${ENGLISH_DESCRIPTION}`)).toBeTruthy();
    expect(screen.queryByText("Ordinary things that also produce this:")).toBeNull();
    expect(screen.queryByText(ENGLISH_FALSEPOSITIVE)).toBeNull();
  });

  // The whole of what `unmeasured_when` does to a view: a reason the rule named is a number, a
  // reason it did not name is a row (ADR 0027).
  it("lists the unmeasured result its rule did not expect and counts the one it did", async () => {
    const first = subject(selfView);
    viewOverride = {
      ...ssView,
      evidence: [
        {
          rule_id: first.rule_id,
          collector: first.collector,
          strength: first.strength,
          state: "unmeasured",
          reason: "read_failed",
          expected: false,
        },
      ],
      hidden: { ...ssView.hidden, unmeasured_expected: 3 },
    };
    render(<App />);
    fireEvent.click(await screen.findByText("Screenshare check (SS mode)"));
    fireEvent.click(screen.getByText("I agree — show the SS view"));
    expect(await screen.findByText("Not measured (not expected)")).toBeTruthy();
    expect(
      screen.getByText(
        "Hidden in SS mode: 1 not found · 3 not measured (expected) · 0 not measured (not expected) · 1 unmatched observations",
      ),
    ).toBeTruthy();
  });

  // One fact about the scan that applies to every rule at once, and the one unmeasured reason with
  // a remedy, so it is stated once above the evidence (ADR 0012, ADR 0027).
  it("states missing administrator rights once, above the evidence", async () => {
    viewOverride = { ...selfView, scope: { not_admin: 2, not_attempted: 0 } };
    render(<App />);
    fireEvent.click(await screen.findByText("Check my own PC"));
    const statements = await screen.findAllByText(/could not be answered because this scan/);
    expect(statements).toHaveLength(1);
    expect(statements[0]?.textContent).toContain("2 check(s)");
  });

  // The second scope statement, and the same shape for the same reason: a source this program
  // stopped short of is one fact about how far the scan got, and it says so about the program and
  // never about the PC (ADR 0030).
  it("states the sources it never reached once, above the evidence", async () => {
    viewOverride = { ...selfView, scope: { not_admin: 0, not_attempted: 3 } };
    render(<App />);
    fireEvent.click(await screen.findByText("Check my own PC"));
    const statements = await screen.findAllByText(/this program stopped reading before/);
    expect(statements).toHaveLength(1);
    expect(statements[0]?.textContent).toContain("3 check(s)");
    expect(statements[0]?.textContent).toContain("not a finding about this PC");
  });

  // Each of the sixteen reasons reaches a reader as a sentence, never as its identifier: a row
  // reading `source_empty` is a row that says nothing to the person it is about (ADR 0030).
  it.each([
    ["not_on_this_os", "this version of Windows does not keep this record"],
    ["not_attempted", "the scan did not open it"],
    ["service_disabled", "the Windows service that writes this record is switched off"],
    [
      "service_not_running",
      "the Windows service that answers this is not running; it may still be starting, so scanning again later may read it",
    ],
    [
      "too_recent",
      "this log was written moments before the scan and may not yet hold what Windows recorded; scanning again in a few minutes may read it",
    ],
    ["source_absent", "this PC has no such record to read"],
    ["source_empty", "the place this is kept is there and holds nothing"],
    ["partial", "part of this was read and part of it was not"],
    ["budget_spent", "this program stopped reading before it finished"],
    ["not_consented", "only a full scan reads this, and this was the standard scan"],
    ["other_volume", "this is on another drive, and this program reads only the system drive"],
  ])("shows %s as a sentence a non-expert reads", async (reason, sentence) => {
    const first = selfView.evidence[0];
    if (!first) {
      throw new Error("the self-view snapshot has no evidence");
    }
    viewOverride = {
      ...selfView,
      evidence: [
        {
          rule_id: first.rule_id,
          collector: first.collector,
          strength: first.strength,
          state: "unmeasured",
          reason: reason as UnmeasuredReason,
          expected: false,
        },
      ],
      // The row is what this test reads; the timeline and the trace ages state their own
      // unmeasured sources.
      timeline: { ...selfView.timeline, unmeasured: [] },
      trace_ages: undefined,
    };
    render(<App />);
    fireEvent.click(await screen.findByText("Check my own PC"));
    fireEvent.click(await screen.findByText(/^Check: /));
    expect(await screen.findByText(new RegExp(sentence))).toBeTruthy();
  });

  // A count the change journal gives is for the span it still held; the row says that span, and a
  // source that held no record says there was none (ADR 0047, amendment of 2026-09-30).
  it.each([
    [
      { state: "span", from: "2026-09-30T10:24:00Z", to: "2026-09-30T11:03:00Z" },
      /held only 2026-09-30T10:24:00Z to 2026-09-30T11:03:00Z/,
    ],
    [{ state: "no_span" }, /so there is no span/],
  ] as const)("shows the span a row's count is for (%o)", async (band, sentence) => {
    const first = selfView.evidence[0];
    if (!first) {
      throw new Error("the self-view snapshot has no evidence");
    }
    viewOverride = {
      ...selfView,
      evidence: [
        {
          rule_id: first.rule_id,
          collector: first.collector,
          strength: first.strength,
          state: "found",
          observations: [],
        },
      ],
      row_bands: { [first.rule_id]: band },
    };
    render(<App />);
    fireEvent.click(await screen.findByText("Check my own PC"));
    expect(await screen.findByText(sentence)).toBeTruthy();
  });

  // The third scope statement: which scan the player chose is one fact about the scan (ADR 0052).
  it("states the checks only a full scan answers once, above the evidence", async () => {
    viewOverride = { ...selfView, scope: { not_admin: 0, not_attempted: 0, not_consented: 1 } };
    render(<App />);
    fireEvent.click(await screen.findByText("Check my own PC"));
    const statements = await screen.findAllByText(/read only in a full scan/);
    expect(statements).toHaveLength(1);
    expect(statements[0]?.textContent).toContain("1 check(s)");
  });

  // A full scan is chosen in a new copy that asks in a Windows dialog before it reads anything; this
  // window only offers it, and says so (ADR 0052).
  it("offers a full scan after a standard one and asks Rust to start a new copy", async () => {
    render(<App />);
    expect(await screen.findByText("This was a standard scan.")).toBeTruthy();
    fireEvent.click(screen.getByText("Full scan"));
    expect(await screen.findByText(/did not start the program again/)).toBeTruthy();
    expect(calls).toContain("relaunch_full");
  });

  it("does not offer a full scan after one, and names what it read on the consent screen", async () => {
    headerOverride = { ...selfView.header, scan_tier: "full" };
    render(<App />);
    expect(await screen.findByText(/This was a full scan/)).toBeTruthy();
    expect(screen.queryByText("Full scan")).toBeNull();
    fireEvent.click(screen.getByText("Screenshare check (SS mode)"));
    expect(screen.getByText(/also read the name of each server cache folder/)).toBeTruthy();
    // Off until the player turns it on.
    const toggle = screen.getByRole("checkbox", { name: /Also show which servers these are/ });
    expect((toggle as HTMLInputElement).checked).toBe(false);
  });

  it("passes the player's answer about server names to the view", async () => {
    headerOverride = { ...selfView.header, scan_tier: "full" };
    const seen: unknown[] = [];
    render(<App />);
    fireEvent.click(await screen.findByText("Screenshare check (SS mode)"));
    fireEvent.click(screen.getByRole("checkbox", { name: /Also show which servers these are/ }));
    mockIPC((cmd, args) => {
      calls.push(cmd);
      if (cmd === "report_view") {
        seen.push((args as Record<string, unknown>).options);
        return ssView;
      }
      if (cmd === "rule_texts") {
        return {};
      }
      if (cmd === "code_links") {
        return {
          repository: REPOSITORY,
          code: REPOSITORY,
          commit: null,
          discussions: `${REPOSITORY}/discussions`,
        };
      }
      if (cmd === "build_saved_record") {
        // The record is built with the same answer the view is (ADR 0073).
        seen.push((args as Record<string, unknown>).options);
        return { digest: DIGEST, size: 1, case_code: null, visual_hash: VISUAL_HASH };
      }
      return selfView.header;
    });
    fireEvent.click(screen.getByText("I agree — show the SS view"));
    await screen.findByText("Found");
    expect(seen).toHaveLength(2);
    expect(seen).toContainEqual({
      server_identity: true,
      account_identifier: false,
      download_host: false,
    });
  });

  it("offers no server-name choice after a standard scan", async () => {
    render(<App />);
    fireEvent.click(await screen.findByText("Screenshare check (SS mode)"));
    expect(
      screen.queryByRole("checkbox", { name: /Also show which servers these are/ }),
    ).toBeNull();
    expect(screen.queryByText(/also read the name of each server cache folder/)).toBeNull();
  });

  it("states nothing about administrator rights when every check was answerable", async () => {
    // The snapshot's own scan could not read the firmware without those rights (ADR 0038), so the
    // answerable case is written here: the same view with no rule stopped by them.
    viewOverride = { ...selfView, scope: { not_admin: 0, not_attempted: 0 } };
    render(<App />);
    fireEvent.click(await screen.findByText("Check my own PC"));
    // The evidence proves the view arrived, so the statement is absent by choice and not by timing.
    await screen.findByText("Check: Secure Boot is turned off");
    expect(screen.queryByText(/could not be answered because this scan/)).toBeNull();
  });

  it("shows the look-back note of not-found evidence in the chosen language", async () => {
    const first = subject(selfView);
    viewOverride = {
      ...selfView,
      evidence: [
        {
          rule_id: first.rule_id,
          collector: first.collector,
          strength: first.strength,
          state: "not_found",
          retention: ENGLISH_RETENTION,
        },
      ],
    };
    render(<App />);
    await act(async () => {
      await i18n.changeLanguage("th");
    });
    fireEvent.click(await screen.findByText("ตรวจเครื่องตัวเอง"));
    fireEvent.click(await screen.findByText("ไม่เจอ 1 รายการ — กดเพื่อดูว่าตรวจอะไรไปบ้าง"));
    fireEvent.click(screen.getByText("ตรวจ: Secure Boot ถูกปิดอยู่"));
    expect(await screen.findByText(`ย้อนดูได้: ${THAI_RETENTION}`)).toBeTruthy();
    expect(screen.queryByText(ENGLISH_RETENTION, { exact: false })).toBeNull();
  });

  // Three counts of states and the sentence that no report proves a PC clean, above the rows; never
  // one number (ADR 0002, ADR 0045).
  it("lists how many rows are in each state, beside the sentence that it proves nothing clean", async () => {
    render(<App />);
    fireEvent.click(await screen.findByText("Check my own PC"));
    fireEvent.click(await screen.findByText("Detailed Report"));
    const summary = await screen.findByRole("region", { name: "What this scan lists" });
    const buttons = Array.from(summary.querySelectorAll("button"));
    expect(buttons.map((b) => b.textContent)).toEqual([
      `${selfView.listed.found} found — each one lists ordinary things that also produce it`,
      `${selfView.listed.not_found} not found — each row says how far back it can see`,
      `${selfView.listed.unmeasured} not measured — each row says why`,
    ]);
    // A screen reader reads the count and its words apart, not "1found".
    expect(
      screen.getByRole("button", {
        name: `${selfView.listed.found} found — each one lists ordinary things that also produce it`,
      }),
    ).toBeTruthy();
    expect(summary.textContent).toContain("This report cannot prove that a PC is clean.");
  });

  it("filters the rows to one state from its count", async () => {
    render(<App />);
    fireEvent.click(await screen.findByText("Check my own PC"));
    fireEvent.click(await screen.findByText("Detailed Report"));
    const summary = await screen.findByRole("region", { name: "What this scan lists" });
    const found = summary.querySelector("button");
    if (!found) throw new Error("no count");
    fireEvent.click(found);
    expect(found.getAttribute("aria-pressed")).toBe("true");
    expect(screen.getByText("Check: Secure Boot is turned off")).toBeTruthy();
    expect(screen.queryByText(/— show what was checked$/)).toBeNull();
    fireEvent.click(screen.getByText("Show every state"));
    expect(found.getAttribute("aria-pressed")).toBe("false");
  });

  // A count of 0 is a button like the others; choosing it must not leave an empty page.
  it("says so when the chosen state has no row", async () => {
    viewOverride = {
      ...selfView,
      evidence: selfView.evidence.filter((item) => item.state !== "unmeasured"),
      listed: { ...selfView.listed, unmeasured: 0 },
    };
    render(<App />);
    fireEvent.click(await screen.findByText("Check my own PC"));
    fireEvent.click(await screen.findByText("Detailed Report"));
    const summary = await screen.findByRole("region", { name: "What this scan lists" });
    expect(screen.queryByText("No row in this scan is in this state.")).toBeNull();
    fireEvent.click(summary.querySelectorAll("button")[2] as HTMLElement);
    expect(screen.getByText("No row in this scan is in this state.")).toBeTruthy();
    // It is about the filter, not the report: the report's own empty sentence stays away.
    expect(screen.queryByText("No evidence to show.")).toBeNull();
    fireEvent.click(screen.getByText("Show every state"));
    expect(screen.queryByText("No row in this scan is in this state.")).toBeNull();
  });

  // Two copies of one program running are two identical observations (ADR 0010).
  it("lists two identical observations twice, without a repeated key", async () => {
    const twin = {
      collector: "process",
      fields: { name: "FiveM.exe", path: "C:\\Users\\a\\AppData\\Local\\FiveM\\FiveM.exe" },
    };
    viewOverride = {
      ...selfView,
      unmatched: [{ collector: "process", observations: [twin, twin] }],
    };
    const errors = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      render(<App />);
      fireEvent.click(await screen.findByText("Check my own PC"));
      fireEvent.click(await screen.findByText("Detailed Report"));
      const section = await screen.findByRole("region", { name: "Unmatched observations" });
      expect(section.querySelectorAll("li").length).toBeGreaterThanOrEqual(2);
      expect(section.textContent?.split("name=FiveM.exe").length).toBe(3);
      const keyWarnings = errors.mock.calls.filter((call) =>
        call.some((part) => String(part).includes("same key")),
      );
      expect(keyWarnings).toEqual([]);
    } finally {
      errors.mockRestore();
    }
  });

  it("groups rows under a plain name for their collector", async () => {
    render(<App />);
    await act(async () => {
      await i18n.changeLanguage("th");
    });
    fireEvent.click(await screen.findByText("ตรวจเครื่องตัวเอง"));
    fireEvent.click(await screen.findByText("รายงานฉบับเต็ม"));
    expect(await screen.findByRole("region", { name: "การตั้งค่าความปลอดภัยของเครื่อง" })).toBeTruthy();
  });

  it("starts a not-found row closed, with the description cut short and not labelled", async () => {
    const first = subject(selfView);
    viewOverride = {
      ...selfView,
      evidence: [
        {
          rule_id: first.rule_id,
          collector: first.collector,
          strength: first.strength,
          state: "not_found",
          retention: ENGLISH_RETENTION,
        },
      ],
    };
    render(<App />);
    fireEvent.click(await screen.findByText("Check my own PC"));
    fireEvent.click(await screen.findByText("Detailed Report"));
    fireEvent.click(await screen.findByText("Not found: 1 — show what was checked"));
    const head = screen.getByText("Check: Secure Boot is turned off").closest("button");
    expect(head?.getAttribute("aria-expanded")).toBe("false");
    expect(screen.getByText(ENGLISH_DESCRIPTION)).toBeTruthy();
    expect(screen.queryByText(`About this check: ${ENGLISH_DESCRIPTION}`)).toBeNull();
  });

  it("opens technical details and the rule's files at this build's commit", async () => {
    linksOverride = {
      repository: REPOSITORY,
      code: `${REPOSITORY}/tree/${COMMIT}`,
      commit: COMMIT,
      discussions: `${REPOSITORY}/discussions`,
    };
    stubClipboard("ok");
    render(<App />);
    fireEvent.click(await screen.findByText("Check my own PC"));
    fireEvent.click(await screen.findByLabelText("Show technical details for every row"));
    expect(screen.getAllByText(RULE_ID).length).toBeGreaterThan(0);
    expect(screen.getAllByText("secure_boot").length).toBeGreaterThan(0);
    const rulePath = screen.getByText("rules/posture/boot/secure-boot-disabled/rule.yaml");
    const copy = rulePath.parentElement?.querySelector("button");
    if (!copy) throw new Error("no copy button");
    await act(async () => {
      fireEvent.click(copy);
    });
    expect(clipboardWrites).toEqual([
      `${REPOSITORY}/blob/${COMMIT}/rules/posture/boot/secure-boot-disabled/rule.yaml`,
    ]);
    expect(copy.textContent).toBe("Copied");
  });

  it("shows no file links for an unofficial build and says why", async () => {
    render(<App />);
    fireEvent.click(await screen.findByText("Check my own PC"));
    fireEvent.click(await screen.findByLabelText("Show technical details for every row"));
    const rulePath = await screen.findByText("rules/posture/boot/secure-boot-disabled/rule.yaml");
    expect(rulePath.parentElement?.querySelector("button")).toBeNull();
    expect(screen.getAllByText(/This build is not official/).length).toBeGreaterThan(0);
  });

  // An official build whose commit was not recorded is still official: the sentence says the commit
  // is not known, never that the build is not official.
  it("says the commit is not known, not that the build is unofficial, for an official build without one", async () => {
    const official = {
      ...selfView.header,
      provenance: { ...selfView.header.provenance, official: true, commit: null },
    };
    headerOverride = official;
    viewOverride = { ...selfView, header: official };
    linksOverride = {
      repository: REPOSITORY,
      code: REPOSITORY,
      commit: null,
      discussions: `${REPOSITORY}/discussions`,
    };
    render(<App />);
    fireEvent.click(await screen.findByText("Check my own PC"));
    fireEvent.click(await screen.findByLabelText("Show technical details for every row"));
    const rulePath = await screen.findByText("rules/posture/boot/secure-boot-disabled/rule.yaml");
    expect(rulePath.parentElement?.querySelector("button")).toBeNull();
    expect(
      (await screen.findAllByText(/The commit this program was built from is not known\./)).length,
    ).toBeGreaterThan(0);
    expect(screen.queryByText(/This build is not official/)).toBeNull();
  });

  // Carried fix (b): before `codeLinks()` has arrived (or after it has failed), the report does not
  // yet know whether this build is official, so it must not say either thing about the commit.
  it("says nothing about the build's commit before the code links resolve", async () => {
    linksNeverResolve = true;
    render(<App />);
    fireEvent.click(await screen.findByText("Check my own PC"));
    fireEvent.click(await screen.findByLabelText("Show technical details for every row"));
    const rulePath = await screen.findByText("rules/posture/boot/secure-boot-disabled/rule.yaml");
    expect(rulePath.parentElement?.querySelector("button")).toBeNull();
    expect(screen.queryByText(/This build is not official/)).toBeNull();
    expect(screen.queryByText(/At the commit this program was built from/)).toBeNull();
  });

  it("opens About & code from the start screen, with the repository and its QR code", async () => {
    stubClipboard("ok");
    render(<App />);
    fireEvent.click(await screen.findByText("About & code"));
    expect(await screen.findByText("About this program and its code")).toBeTruthy();
    expect(screen.getByText(REPOSITORY)).toBeTruthy();
    const qr = await screen.findByAltText(`QR code for ${REPOSITORY}`);
    expect(qr.getAttribute("src")).toMatch(/^data:image\/svg\+xml;charset=utf-8,/);
    // The snapshot's build is unofficial: its code is not known, and the page says so.
    expect(screen.getByText(/The code this build was made from is not known/)).toBeTruthy();
    // The window uses the consent screen's form of the ADR 0003 statement (`consent.sends`,
    // `consent.webview`), which ADR 0045 §7 keeps unchanged.
    expect(screen.getByText("aeterna-rongroi's own code sends nothing anywhere.")).toBeTruthy();
    await act(async () => {
      fireEvent.click(screen.getAllByText("Copy link")[0] as HTMLElement);
    });
    expect(clipboardWrites).toEqual([REPOSITORY]);
  });

  it("links the commit of an official build and the attestation command for its file", async () => {
    headerOverride = {
      ...selfView.header,
      provenance: { ...selfView.header.provenance, official: true, commit: COMMIT },
    };
    linksOverride = {
      repository: REPOSITORY,
      code: `${REPOSITORY}/tree/${COMMIT}`,
      commit: COMMIT,
      discussions: `${REPOSITORY}/discussions`,
    };
    render(<App />);
    fireEvent.click(await screen.findByText("About & code"));
    expect(await screen.findByText(`${REPOSITORY}/tree/${COMMIT}`)).toBeTruthy();
    expect(
      screen.getByText(
        `gh attestation verify aeterna-rongroi-${selfView.header.provenance.version}-windows-x64.exe -R aeterna/aeterna-rongroi`,
      ),
    ).toBeTruthy();
    expect(screen.queryByText(/The code this build was made from is not known/)).toBeNull();
  });

  it("says on About & code that an official build's commit is not known, without calling it unofficial", async () => {
    headerOverride = {
      ...selfView.header,
      provenance: { ...selfView.header.provenance, official: true, commit: null },
    };
    linksOverride = {
      repository: REPOSITORY,
      code: REPOSITORY,
      commit: null,
      discussions: `${REPOSITORY}/discussions`,
    };
    render(<App />);
    fireEvent.click(await screen.findByText("About & code"));
    expect(
      await screen.findByText("The commit this build was made from is not known."),
    ).toBeTruthy();
    expect(screen.queryByText(/not built by the release workflow/)).toBeNull();
  });

  // About & code is reachable from every screen, so leaving it returns to the screen it was opened
  // from: an SS report stays an SS report, without asking for consent a second time.
  it("returns from About & code to the report it was opened from", async () => {
    render(<App />);
    fireEvent.click(await screen.findByText("Screenshare check (SS mode)"));
    fireEvent.click(screen.getByText("I agree — show the SS view"));
    expect(await screen.findByText("Found")).toBeTruthy();
    fireEvent.click(screen.getByText("About & code"));
    expect(await screen.findByText("About this program and its code")).toBeTruthy();
    // Opening it again from itself must not make it its own way back.
    fireEvent.click(screen.getByText("About & code"));
    fireEvent.click(screen.getByText("Back"));
    expect(await screen.findByText("Found")).toBeTruthy();
    expect(screen.getByText(/^Hidden in SS mode:/)).toBeTruthy();
    expect(screen.queryByText("You may refuse.")).toBeNull();
    expect(screen.queryByText("What do you want to do?")).toBeNull();
  });

  // The header is the app's: About & code does not ask Rust for it a second time.
  it("asks for the header once, whether or not About & code is opened", async () => {
    render(<App />);
    fireEvent.click(await screen.findByText("About & code"));
    await screen.findByText(REPOSITORY);
    expect(calls.filter((cmd) => cmd === "report_header")).toEqual(["report_header"]);
  });

  it("says on About & code that its details could not be read, and still goes back", async () => {
    linksFail = true;
    render(<App />);
    fireEvent.click(await screen.findByText("About & code"));
    expect(
      await screen.findByText("What this page shows could not be read from the program."),
    ).toBeTruthy();
    fireEvent.click(screen.getByText("Back"));
    expect(await screen.findByText("Check my own PC")).toBeTruthy();
  });

  it("says on About & code that its details could not be read when the header was refused", async () => {
    headerFails = true;
    render(<App />);
    fireEvent.click(await screen.findByText("About & code"));
    expect(
      await screen.findByText("What this page shows could not be read from the program."),
    ).toBeTruthy();
  });

  it("offers to copy again after saying Copied", async () => {
    stubClipboard("ok");
    render(<App />);
    fireEvent.click(await screen.findByText("About & code"));
    await screen.findByText(REPOSITORY);
    vi.useFakeTimers();
    try {
      await act(async () => {
        fireEvent.click(screen.getAllByText("Copy link")[0] as HTMLElement);
      });
      expect(screen.getByText("Copied")).toBeTruthy();
      act(() => {
        vi.advanceTimersByTime(COPIED_FOR_MS - 1);
      });
      expect(screen.getByText("Copied")).toBeTruthy();
      act(() => {
        vi.advanceTimersByTime(1);
      });
      expect(screen.queryByText("Copied")).toBeNull();
    } finally {
      vi.useRealTimers();
    }
  });

  it("says a refused copy and leaves the text to select", async () => {
    stubClipboard("refused");
    render(<App />);
    fireEvent.click(await screen.findByText("About & code"));
    await screen.findByText(REPOSITORY);
    await act(async () => {
      fireEvent.click(screen.getAllByText("Copy link")[0] as HTMLElement);
    });
    expect(screen.getByText("Could not copy — select the text instead")).toBeTruthy();
  });

  it("shows strength badge beside the check title", async () => {
    render(<App />);
    fireEvent.click(await screen.findByText("Check my own PC"));
    await screen.findByText("Check: Secure Boot is turned off");
    expect(screen.getAllByText("posture").length).toBeGreaterThan(0);
  });

  it("filters evidence rows with quick search and shows search empty state", async () => {
    render(<App />);
    fireEvent.click(await screen.findByText("Check my own PC"));
    const searchInput = await screen.findByPlaceholderText("Search checks, collectors, rule IDs…");
    fireEvent.change(searchInput, { target: { value: "nonexistent-keyword-xyz" } });
    expect(screen.getByText("No checks match your search.")).toBeTruthy();
    expect(screen.queryByText("Check: Secure Boot is turned off")).toBeNull();
    fireEvent.click(screen.getByLabelText("Clear search"));
    expect(screen.getByText("Check: Secure Boot is turned off")).toBeTruthy();
  });

  it("copies raw observation JSON to clipboard in technical layer", async () => {
    stubClipboard("ok");
    render(<App />);
    fireEvent.click(await screen.findByText("Check my own PC"));
    fireEvent.click(await screen.findByText("Detailed Report"));
    fireEvent.click(await screen.findByLabelText("Show technical details for every row"));
    const copyJsonButtons = await screen.findAllByRole("button", { name: "Copy raw JSON" });
    expect(copyJsonButtons.length).toBeGreaterThan(0);
    await act(async () => {
      fireEvent.click(copyJsonButtons[0] as HTMLElement);
    });
    expect(clipboardWrites.length).toBeGreaterThan(0);
    expect(clipboardWrites[0]).toContain("secure_boot");
    expect(copyJsonButtons[0]?.textContent).toBe("Copied");
  });

  it("switches between Overview Summary and Detailed Report tabs", async () => {
    render(<App />);
    fireEvent.click(await screen.findByText("Check my own PC"));
    // Overview Summary is active by default
    expect(await screen.findByText("Overview Summary")).toBeTruthy();
    expect(screen.getByText("Observations Found")).toBeTruthy();
    // Switch to Detailed Report
    fireEvent.click(screen.getByText("Detailed Report"));
    expect(await screen.findByRole("region", { name: "What this scan lists" })).toBeTruthy();
    // Switch back to Overview Summary
    fireEvent.click(screen.getByText("Overview Summary"));
    expect(screen.getByText("Observations Found")).toBeTruthy();
  });

  it("copies sanitized AI export prompt to clipboard", async () => {
    stubClipboard("ok");
    render(<App />);
    fireEvent.click(await screen.findByText("Check my own PC"));
    const aiButton = await screen.findByRole("button", { name: "Copy for AI Analysis" });
    await act(async () => {
      fireEvent.click(aiButton);
    });
    expect(clipboardWrites.length).toBeGreaterThan(0);
    expect(clipboardWrites[0]).toContain(
      "Please explain this PC check report from aeterna-rongroi v",
    );
    expect(aiButton.textContent).toContain("Copied!");
  });

  // ADR 0078 (P6, decisions 3–7): the game-window section sits directly after the latest-session
  // statement, in both modes. Its facts and ordinary causes come from the core; the test host is
  // synthetic — no person's name, host name or SID appears in it.
  function gameWindows(overrides: Partial<GameWindows> = {}): GameWindows {
    return {
      sessions: [
        {
          edition: "legacy",
          start: "2025-12-31T20:00:00Z",
          end: "2025-12-31T21:30:00Z",
          latest: true,
          l1: { fact: "true" },
          loaded_outside: 2,
        },
      ],
      candidates: [
        {
          name: "overlay-helper.exe",
          path: "C:\\Tools\\overlay-helper.exe",
          t1: { fact: "false" },
          t2: { fact: "true" },
          t3: { fact: "false" },
          t4: { fact: "false" },
          i1: { fact: "true" },
          i2: { fact: "false" },
          i3: { fact: "false" },
          i4: { fact: "true" },
          i5: { fact: "false" },
          near_sessions: { near: 1, found: 1 },
        },
      ],
      counts: { before: 1, during: 2, after: 0, before_scan: 4 },
      unnamed: { before: 0, during: 1, after: 0, before_scan: 3 },
      clock: { changes: [], history: "known" },
      ...overrides,
    };
  }

  it("shows the game-window section with its facts, causes and window counts in Self mode", async () => {
    viewOverride = { ...selfView, game_windows: gameWindows() };
    render(<App />);
    fireEvent.click(await screen.findByText("Check my own PC"));
    expect(await screen.findByText("Programs recorded near a game session")).toBeTruthy();
    expect(screen.getByText("experimental")).toBeTruthy();
    expect(
      screen.getByText(
        "its file is no longer at the recorded path (a self-deleting installer, Storage Sense, a removed USB drive)",
      ),
    ).toBeTruthy();
    expect(
      screen.getByText("it ran from Temp or Downloads (anything downloaded and run)"),
    ).toBeTruthy();
    expect(
      screen.getByText("recorded during a session (overlays, recording tools, a browser)"),
    ).toBeTruthy();
    expect(screen.getByText("30 min before · 1")).toBeTruthy();
    expect(screen.getByText("during · 2")).toBeTruthy();
    expect(screen.getByText("30 min after · 0")).toBeTruthy();
    expect(screen.getByText("before this scan · 4")).toBeTruthy();
  });

  it("shows a clock change with its old and new times, and says when the clock history is not known", async () => {
    viewOverride = {
      ...selfView,
      game_windows: gameWindows({
        clock: {
          changes: [
            {
              changed_at: "2026-01-02T03:04:05Z",
              old_time: "2026-01-02T03:00:00Z",
              new_time: "2026-01-02T03:04:00Z",
            },
          ],
          history: "known",
        },
      }),
    };
    render(<App />);
    fireEvent.click(await screen.findByText("Check my own PC"));
    expect(
      await screen.findByText(
        "The clock was changed at 2026-01-02T03:04:05Z (from 2026-01-02T03:00:00Z to 2026-01-02T03:04:00Z); times before and after may not be on the same clock.",
      ),
    ).toBeTruthy();
    cleanup();

    viewOverride = {
      ...selfView,
      game_windows: gameWindows({ clock: { changes: [], history: "not_known" } }),
    };
    render(<App />);
    fireEvent.click(await screen.findByText("Check my own PC"));
    expect(
      await screen.findByText(
        "Whether the clock was changed is not known: the System event log does not reach back to the compared span, or could not be read.",
      ),
    ).toBeTruthy();
  });

  it("shows whether the latest session loaded files from outside the usual folders", async () => {
    viewOverride = { ...selfView, game_windows: gameWindows() };
    render(<App />);
    fireEvent.click(await screen.findByText("Check my own PC"));
    expect(await screen.findByText("loaded from outside the usual folders: 2 files")).toBeTruthy();
    cleanup();

    const [latest] = gameWindows().sessions;
    if (!latest) throw new Error("the test view has no session");
    viewOverride = {
      ...selfView,
      game_windows: gameWindows({
        sessions: [{ ...latest, l1: { fact: "false" }, loaded_outside: null }],
      }),
    };
    render(<App />);
    fireEvent.click(await screen.findByText("Check my own PC"));
    expect(
      await screen.findByText(
        "of the files Prefetch recorded for it, none with a program's extension is outside Windows, Program Files and FiveM's folders",
      ),
    ).toBeTruthy();
    expect(screen.queryByText("loaded from outside the usual folders: 2 files")).toBeNull();
  });

  it("says a time fact that is not known, with its reason, in Self mode", async () => {
    const [candidate] = gameWindows().candidates;
    if (!candidate) throw new Error("the test view has no candidate");
    viewOverride = {
      ...selfView,
      game_windows: gameWindows({
        candidates: [
          {
            ...candidate,
            t1: {
              fact: "not_known",
              reason: { reason: "before_trace_age", source: "prefetch" },
            },
            t4: { fact: "not_known", reason: { reason: "scan_time_not_recorded" } },
          },
        ],
      }),
    };
    render(<App />);
    fireEvent.click(await screen.findByText("Check my own PC"));
    expect(
      await screen.findByText(
        "recorded in the 30 minutes before a session: not known: prefetch does not reach back that far",
      ),
    ).toBeTruthy();
    expect(
      screen.getByText(
        "recorded between the session and this scan: not known: the scan's time is not recorded",
      ),
    ).toBeTruthy();
  });

  // ADR 0086 (J3): the change journal's fact, I5, with its cause when it holds and its reason when not.
  it("shows the change-journal fact with its causes when the journal recorded the file", async () => {
    viewOverride = { ...selfView, game_windows: withFile({ i5: { fact: "true" } }) };
    render(<App />);
    fireEvent.click(await screen.findByText("Check my own PC"));
    expect(
      await screen.findByText(
        "the change journal recorded it being deleted or renamed near the latest session (updates, the Recycle Bin, antivirus quarantine)",
      ),
    ).toBeTruthy();
  });

  it("says the change journal is not known, with its reason, when it is on another drive", async () => {
    viewOverride = {
      ...selfView,
      game_windows: withFile({
        i5: { fact: "not_known", reason: { reason: "journal_other_drive" } },
      }),
    };
    render(<App />);
    fireEvent.click(await screen.findByText("Check my own PC"));
    expect(
      await screen.findByText(
        "the change journal recorded it being deleted or renamed near the latest session: not known: the file is on another drive, whose change journal this program does not read",
      ),
    ).toBeTruthy();
  });

  it("names the change journal by its words when the journal does not reach back that far", async () => {
    viewOverride = {
      ...selfView,
      game_windows: withFile({
        i5: { fact: "not_known", reason: { reason: "before_trace_age", source: "usn" } },
      }),
    };
    render(<App />);
    fireEvent.click(await screen.findByText("Check my own PC"));
    expect(
      await screen.findByText(
        "the change journal recorded it being deleted or renamed near the latest session: not known: NTFS change journal does not reach back that far",
      ),
    ).toBeTruthy();
  });

  it("shows the journal's deletion times in the file details, with the more marker", async () => {
    viewOverride = {
      ...selfView,
      game_windows: withFile({
        file: {
          read: "read",
          journal_deleted: ["2026-10-27T20:40:00Z"],
          journal_more: true,
        },
      }),
    };
    render(<App />);
    fireEvent.click(await screen.findByText("Check my own PC"));
    await openFileDetails();
    expect(screen.getByText("Deleted at: 2026-10-27T20:40:00Z + more")).toBeTruthy();
    expect(screen.queryByText(/Renamed away from this name/)).toBeNull();
    expect(screen.queryByText(/Renamed to this name/)).toBeNull();
  });

  it("gives an earlier session's start once, in its began line", async () => {
    const [latest] = gameWindows().sessions;
    if (!latest) throw new Error("the test view has no session");
    viewOverride = {
      ...selfView,
      game_windows: gameWindows({
        sessions: [
          latest,
          { edition: "legacy", start: "2026-10-18T19:00:00Z", end: null, latest: false },
        ],
      }),
    };
    render(<App />);
    fireEvent.click(await screen.findByText("Check my own PC"));
    expect(await screen.findByText("earlier session, began 2026-10-18T19:00:00Z")).toBeTruthy();
    const section = screen.getByText("Programs recorded near a game session").closest("section");
    if (!section) throw new Error("the game-window section is not rendered");
    const occurrences = (section.textContent ?? "").split("2026-10-18T19:00:00Z").length - 1;
    expect(occurrences).toBe(1);
  });

  it("shows the SS rule and the unnamed counts, and no window chips, in SS mode", async () => {
    viewOverride = { ...ssView, game_windows: gameWindows() };
    render(<App />);
    fireEvent.click(await screen.findByText("Screenshare check (SS mode)"));
    fireEvent.click(screen.getByText("I agree — show the SS view"));
    expect(
      await screen.findByText(
        "SS mode names a program only when a fact about its file holds; other programs are counted per window.",
      ),
    ).toBeTruthy();
    expect(
      screen.getByText(
        "Other programs, not named: 30 min before 0 · during 1 · 30 min after 0 · before this scan 3",
      ),
    ).toBeTruthy();
    expect(screen.queryByText("30 min before · 1")).toBeNull();
    expect(screen.queryByText("during · 2")).toBeNull();
    expect(screen.queryByText("30 min after · 0")).toBeNull();
    expect(screen.queryByText("before this scan · 4")).toBeNull();
  });

  it("shows no game-window section when the report carries none", async () => {
    expect(selfView).not.toHaveProperty("game_windows");
    render(<App />);
    fireEvent.click(await screen.findByText("Check my own PC"));
    expect(await screen.findByText("Overview Summary")).toBeTruthy();
    expect(screen.queryByText("Programs recorded near a game session")).toBeNull();
    expect(screen.queryByText("experimental")).toBeNull();
  });

  it("shows the game-window title in Thai", async () => {
    viewOverride = { ...selfView, game_windows: gameWindows() };
    await i18n.changeLanguage("th");
    render(<App />);
    fireEvent.click(await screen.findByText("ตรวจเครื่องตัวเอง"));
    expect(await screen.findByText("โปรแกรมที่ถูกบันทึกไว้ใกล้ช่วงเล่นเกม")).toBeTruthy();
  });

  it("shows the first words of the SS paragraph on the consent screen in English", async () => {
    render(<App />);
    fireEvent.click(await screen.findByText("Screenshare check (SS mode)"));
    expect(
      await screen.findByText(
        /In SS mode, programs recorded near your last game session are named only when/,
      ),
    ).toBeTruthy();
  });

  // ADR 0078 (P6b): each candidate's file details sit in a closed <details> under its card, opened by
  // a click on "File details". The hashes are synthetic (a repeated pattern, 64 hex characters), and
  // the signer and host are invented: no real person's or machine's name appears here.
  const FILE_SHA256 = "0123456789abcdef".repeat(4);
  const CERT_SHA256 = "fedcba9876543210".repeat(4);

  /** The game-window view with the file-detail fields set on its one candidate. */
  function withFile(fields: Partial<GameCandidate>): GameWindows {
    const [candidate] = gameWindows().candidates;
    if (!candidate) throw new Error("the test view has no candidate");
    return gameWindows({ candidates: [{ ...candidate, ...fields }] });
  }

  /** Opens the file details by their summary text and returns the <details> element. */
  async function openFileDetails(summaryText = "File details"): Promise<HTMLDetailsElement> {
    fireEvent.click(await screen.findByText(summaryText));
    const details = screen.getByText(summaryText).closest("details");
    if (!details) throw new Error("the file details are not a <details> element");
    return details;
  }

  it("folds a candidate's file details under its card and shows each line in Self mode", async () => {
    viewOverride = {
      ...selfView,
      game_windows: withFile({
        recorded_by: ["prefetch", "bam"],
        file: {
          read: "read",
          sha256: FILE_SHA256,
          signature: "no_embedded_signature",
          content_kind: "pe_executable",
          trailing_data: true,
          embedded_pe: false,
          original_filename: "helper.exe",
          zone_id: 3,
          download_host: "files.example.net",
        },
      }),
    };
    render(<App />);
    fireEvent.click(await screen.findByText("Check my own PC"));
    const summary = await screen.findByText("File details");
    expect(summary.closest<HTMLDetailsElement>("details")?.open).toBe(false);
    const details = await openFileDetails();
    expect(details.open).toBe(true);
    expect(FILE_SHA256).toHaveLength(64);
    expect(
      screen.getByText("Recorded by: Windows Prefetch, Background Activity Moderator (BAM)"),
    ).toBeTruthy();
    expect(screen.getByText(FILE_SHA256)).toBeTruthy();
    expect(screen.getByText("No embedded signature")).toBeTruthy();
    expect(screen.getByText("What the bytes are: a program (PE)")).toBeTruthy();
    expect(screen.getByText("It has data after the end of its format.")).toBeTruthy();
    expect(screen.getByText("Name in its version information: helper.exe")).toBeTruthy();
    expect(screen.getByText("Download zone Windows recorded: the Internet (3)")).toBeTruthy();
    expect(screen.getByText("Downloaded from: files.example.net")).toBeTruthy();
    expect(screen.queryByText("It holds a program (PE) inside.")).toBeNull();
  });

  it("says a file is no longer at its path, and that a standard scan does not read it", async () => {
    viewOverride = { ...selfView, game_windows: withFile({ file: { read: "missing" } }) };
    render(<App />);
    fireEvent.click(await screen.findByText("Check my own PC"));
    const missing = await openFileDetails();
    expect(
      screen.getByText("The file is no longer at this path, so it was not read."),
    ).toBeTruthy();
    expect(missing.textContent).not.toContain("SHA-256");
    cleanup();

    viewOverride = { ...selfView, game_windows: withFile({ file: { read: "not_run" } }) };
    render(<App />);
    fireEvent.click(await screen.findByText("Check my own PC"));
    const notRun = await openFileDetails();
    expect(screen.getByText("A standard scan does not read the file.")).toBeTruthy();
    expect(notRun.textContent).not.toContain("SHA-256");
  });

  it("shows a zone it does not name by its number, and a signer with its certificate hash", async () => {
    viewOverride = {
      ...selfView,
      game_windows: withFile({ file: { read: "read", zone_id: 7 } }),
    };
    render(<App />);
    fireEvent.click(await screen.findByText("Check my own PC"));
    await openFileDetails();
    expect(screen.getByText("Download zone Windows recorded: zone 7")).toBeTruthy();
    cleanup();

    viewOverride = {
      ...selfView,
      game_windows: withFile({
        file: { read: "read", signer: "Example Signer Ltd", signer_cert_sha256: CERT_SHA256 },
      }),
    };
    render(<App />);
    fireEvent.click(await screen.findByText("Check my own PC"));
    await openFileDetails();
    expect(screen.getByText("Signer: Example Signer Ltd")).toBeTruthy();
    expect(screen.getByText(CERT_SHA256)).toBeTruthy();
  });

  it("shows the download host as the core gives it, the placeholder included, in SS mode", async () => {
    viewOverride = {
      ...ssView,
      game_windows: withFile({
        recorded_by: ["bam"],
        file: { read: "read", download_host: "%DOWNLOAD_HOST%" },
      }),
    };
    render(<App />);
    fireEvent.click(await screen.findByText("Screenshare check (SS mode)"));
    fireEvent.click(screen.getByText("I agree — show the SS view"));
    await openFileDetails();
    expect(screen.getByText("Downloaded from: %DOWNLOAD_HOST%")).toBeTruthy();
  });

  it("shows no file details for a candidate that carries neither file nor recorded_by", async () => {
    viewOverride = { ...selfView, game_windows: gameWindows() };
    render(<App />);
    fireEvent.click(await screen.findByText("Check my own PC"));
    expect(await screen.findByText("Programs recorded near a game session")).toBeTruthy();
    expect(screen.queryByText("File details")).toBeNull();
  });

  it("shows a file's kind in Thai, inside the file details", async () => {
    viewOverride = {
      ...selfView,
      game_windows: withFile({ file: { read: "read", content_kind: "pe_executable" } }),
    };
    await i18n.changeLanguage("th");
    render(<App />);
    fireEvent.click(await screen.findByText("ตรวจเครื่องตัวเอง"));
    await openFileDetails("รายละเอียดไฟล์");
    expect(screen.getByText("ตัวไฟล์เป็น: โปรแกรม (PE)")).toBeTruthy();
  });

  it("adds the file-details sentence to the SS consent in English", async () => {
    render(<App />);
    fireEvent.click(await screen.findByText("Screenshare check (SS mode)"));
    expect(
      await screen.findByText(/For a program it names, it also shows the file's details/),
    ).toBeTruthy();
  });

  it("adds the file-details sentence to the SS consent in Thai", async () => {
    await i18n.changeLanguage("th");
    render(<App />);
    fireEvent.click(await screen.findByText("ตรวจระหว่างแชร์หน้าจอ (โหมด SS)"));
    expect(await screen.findByText(/สำหรับโปรแกรมที่แสดงชื่อ จะแสดงรายละเอียดของไฟล์ด้วย/)).toBeTruthy();
  });

  // ADR 0078 (P6b), owner's wording of 2026-10-23: the download-host option names both sources. The
  // option is offered only after a full scan, so the header is set to one.
  it("words the download-host option in full, in English and in Thai", async () => {
    headerOverride = { ...selfView.header, scan_tier: "full" };
    render(<App />);
    fireEvent.click(await screen.findByText("Screenshare check (SS mode)"));
    expect(
      screen.getByText(
        "Also show the name of each website a PowerShell command, or a recorded program's file, was downloaded from. Off: each name is shown as %DOWNLOAD_HOST%.",
      ),
    ).toBeTruthy();
    cleanup();

    headerOverride = { ...selfView.header, scan_tier: "full" };
    await i18n.changeLanguage("th");
    render(<App />);
    fireEvent.click(await screen.findByText("ตรวจระหว่างแชร์หน้าจอ (โหมด SS)"));
    expect(
      screen.getByText(
        "แสดงชื่อเว็บไซต์ที่คำสั่ง PowerShell หรือไฟล์ของโปรแกรมที่ถูกบันทึกไว้ ดาวน์โหลดมาด้วย ถ้าปิดไว้ แต่ละชื่อจะแสดงเป็น %DOWNLOAD_HOST%",
      ),
    ).toBeTruthy();
  });
});
