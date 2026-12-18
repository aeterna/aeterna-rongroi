# ADR 0099 — A way to ask after the report

- Status: proposed — needs the owner's decision before any code
- Date: 2026-12-18
- Author: Claude Code - Claude Opus 5.5
- Related: ADR 0002 (evidence, never a verdict), ADR 0003 (no network code), ADR 0045 (code links without a
  plugin), ADR 0027 (false positives beside a match)

## Context

Someone who scans their own PC reads the report and closes the window. If a row looks wrong, or they do not
understand it, nothing on that screen says where to ask. Reports of false positives are what make the rules
better, and the person who just saw one is the person who can report it.

Part of the answer exists. **About & code** shows the repository's address with a Copy button and a QR code
(ADR 0045 section 5), and the repository has a false-positive issue form and Discussions. But About & code is
about the code, it is another screen, and it does not say that a question is welcome.

What this must not do:

- add network code or a way for the window to open a browser (ADR 0003, ADR 0045);
- send, prefill or suggest posting anything from the report: the repository is public, and a Self Check report
  holds real paths and user names;
- read as a verdict, or as a hint that a row is probably wrong (ADR 0002);
- put anything new on the screen staff and player share during a screenshare.

## Decision

1. **One block at the end of the Self Check report**, after the last section and before the Back button. It
   has a heading, one sentence, and one address shown with the existing `CodeLink` component: selectable text,
   Copy, and a QR code for a phone.
2. **The address is `REPOSITORY_URL/discussions`**, built in Rust next to the other links (`CodeLinks` gains
   `discussions`). It is the same for every report. No version, rule id, hash or any other value from the
   scan is added to it, as text or in the QR code.
3. **The words** (final text is reviewed with the pull request):
   - Thai: "มีแถวไหนที่สงสัยหรือคิดว่าผิดไหม" · "ถามหรือแจ้งได้ที่หน้านี้บน GitHub หน้านี้เป็นสาธารณะ อย่าโพสต์รายงานทั้งฉบับ
     บอกแค่ชื่อ rule และโปรแกรมที่น่าจะเป็นต้นเหตุ"
   - English: "Is there a row you are unsure about, or think is wrong?" · "Ask or tell us on this GitHub page.
     The page is public: do not post the whole report. The rule's name and the program you think caused it are
     enough."
4. **It shows whatever the result is**, with the same words, when nothing was found as well. A block that
   appeared only beside matches would say something about the matches.
5. **SS mode does not show it.** The screenshare guide already tells both sides where to ask.
6. **The CLI does not change.** Its report already ends with the code link.

## Consequences

- One engineer run: `CodeLinks` and its test in the desktop crate, the block in `Report.tsx`, two locale files,
  and UI tests that the block is in Self Check, is absent in SS mode, and carries exactly the fixed address.
- `PRIVACY.md` does not change: nothing new is read, kept or sent.
- A person needs a GitHub account to post. Some will not make one. The address still leads them to the README,
  the releases and the answers others were given.
- Nothing measures how many people use it. The tool cannot count, and this ADR does not change that.

## Alternatives considered

- **A button that opens the browser.** Rejected by ADR 0003 and ADR 0045.
- **A prefilled issue link.** Fewer steps for the reporter, but values from the scan would end up in a URL and
  then in a public issue. Rejected.
- **The false-positive issue form as the address.** It asks for an SS-mode export and a hash, which is right
  for a confirmed false positive and too much for "what does this row mean?". Someone answering in Discussions
  can point to the form.
- **The project's website as the address.** Friendlier, but it adds a step before the person can ask.
- **Doing nothing.** About & code stays the only way back. This costs nothing and loses the reports.
