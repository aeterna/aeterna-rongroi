# ADR 0102 — A page for each rule, and a page that checks a downloaded file

- Status: accepted (owner, 2027-01-02)
- Date: 2027-01-02
- Author: Claude Code - Claude Opus 5.6
- Related: ADR 0002 (evidence, never a verdict), ADR 0045 (the site's look), ADR 0084 (nothing vouches)

## Context

A report row raises one question: what does this row mean? The answer is already written in `rules/`, but the only
place to read it is `docs/rules-reference*.md`, one file of more than 3,600 lines per language. Staff cannot send a
player the part that matters. A player who downloads the program has to open Command Prompt and compare a hash by eye.

## Decision

1. **The site gets one page per rule in Thai and in English**, at `/rules/<path>/` and `/en/rules/<path>/`, and an index
   page with a search box in each language. `<path>` is the rule's folder under `rules/`, because the last folder name
   alone is not unique (nine names repeat).
2. **The pages are written by `cargo xtask site` from the released rules** (`--rules`), never from the working tree:
   `dev` can hold a rule that no release ships. Nothing is committed under `site/rules/`.
3. **The page says what the rule's own text says.** Title, description, look-back, ordinary causes, reasons for "not
   measured", related rules, sources, strength and status. No sentence is added about a person. Where a Thai text is
   missing, the English one is shown and marked, as in `docs/rules-reference.th.md`.
4. **Each page carries one fixed sentence**: a row is evidence for a person to weigh and does not say that anyone
   cheated. There is no score, no colour for "good", and no word such as clean, safe or trusted.
5. **A removed or moved rule keeps its address when we know it moved.** A later change that moves a folder adds a redirect
   page in the same pull request.
6. **`/check-file/` and `/en/check-file/` compare a file with the latest release.** The browser computes SHA-256 on the
   person's PC. The hashes are written into the page when the site is built. The page sends nothing: its
   Content-Security-Policy has `connect-src 'none'` and `form-action 'none'`.
7. **A match says only which file of which release it equals.** It never says the file is safe. No match says that it
   is not a file of the latest release, that an older release is one ordinary reason, and that the person should not
   open it before checking.
8. **Hard rule 1 is unchanged.** It covers the program and its window. These are pages of the website.

## Left out

- A way to run one collector alone, and a browser reader for Windows files: both would shorten the test loop of someone
  who wants to avoid a check. They need their own ADR.
- A reader for a saved report: it needs a `PRIVACY.md` change first.

## Consequences

- Merging to `dev` publishes the site, so the owner reads the page texts before the merge.
- The rule texts are already public. The pages make them easier to find, for everyone.
