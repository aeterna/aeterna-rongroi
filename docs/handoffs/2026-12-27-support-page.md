<!--
SPDX-FileCopyrightText: 2026 aeterna-rongroi contributors
SPDX-License-Identifier: CC-BY-SA-4.0
Part of aeterna-rongroi, a cheat-detection tool. Using it to evade detection is out of scope — see AGENTS.md.
-->

# Support page and support button

**Live since:** 2026-12-27 · **Pull requests:** 353, 354, 355, 356 · **Decision:** ADR 0045, amendment of 2026-12-27
**Approved mockup:** https://claude.ai/artifact/Fx9es2nAabwATz716ES27Y
**Written by:** Claude Code - Claude Opus 5.6

## What is there

- `site/support/` and `site/en/support/`: three packs, sold on Tebex. The program stays free and complete; a pack
  is thanks to the people who make it.
- A support button in the header of every page, and a ticket on the support pages that shows what each pack
  includes.
- `docs/supporters.md` and `docs/supporters.th.md`: the names, added by hand and only when a supporter asks.

## Rules for the next change

- **The scripts come from nakara-oss.** `site/support.js` is its file after our 4 header lines, and
  `site/support-fx.js` after our 3. Change them there first. How they work is in that repository's
  `docs/handoffs/support-page.md`. Nothing checks that the copies stay equal.
- **The support button is the one motion on the site that repeats.** A test in `xtask/src/site.rs` names the
  selectors that may. The window is unchanged: its motion ends.
- **A new page needs the button**, and a changed pack needs both its card and the ticket's tab. Tests check both.
- **Supporters get no say** in rules, results or reports, and a listing is not an endorsement.
- The site deploys from `dev`, on a push that touches `site/`.

## Open

- GitHub Sponsors waits for GitHub's approval. Pull request 352, the repository's Sponsor button, stays a draft
  until then.
- No purchase with real money has been seen yet; the shop's test mode passed, with a refund.
- A real phone and older browsers have not been tried. Every page was measured in an emulated window at 11 widths.

## Going back

On both support pages set `data-support-open="false"` and take `hidden` off the `data-support-closed` notice. A test
pins the open state, so change it in the same commit.
