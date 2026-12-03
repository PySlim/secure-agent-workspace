---
name: logbook
description: Project logbook (bitácora) kept in the repository under docs/logbook/ - a short INDEX.md plus one detail file per unit of work. Use it to recover project context cheaply - at the start of work in a repo that has docs/logbook/INDEX.md read ONLY the index and open just the entries relevant to the task - and to record what was done, decided and left pending when a unit of work ends, or when the user asks to log, note down or "anotar en la bitácora".
---

# Project logbook (docs/logbook/)

Goal: the next session (yours, or a teammate's) gets the project's history by reading **a few dozen lines**,
not the whole history. The index is cheap to read; detail is read only on demand.

## Layout
```
docs/logbook/
  INDEX.md                    # always short: current state + one line per entry, newest first
  2026/2026-11-27-short-slug.md   # one file per unit of work (YYYY/YYYY-MM-DD-slug.md)
  ARCHIVE-2026.md             # optional: index lines moved out of INDEX.md when it grows
```

## Reading (start of a task)
1. If `docs/logbook/INDEX.md` exists, read **only that file**. Do not read the entry files up front.
2. Open an entry only when its index line is clearly related to the current task. Prefer
   `rg -l 'keyword' docs/logbook` and then read the matching entry, over browsing.
3. Do not read `ARCHIVE-*.md` unless the task needs history older than the index covers.
4. The logbook says what was true when written: verify against the code before relying on a detail
   (file names, flags, states may have changed).

## Writing (end of a unit of work)
Write an entry when a meaningful unit of work ends: a feature, a fix, an investigation with a conclusion,
a decision, a migration, a deploy. Not for trivial edits, and not per message. If the user asks to log
something, do it.

Entry file (`docs/logbook/YYYY/YYYY-MM-DD-slug.md`), **at most ~40 lines**:
```markdown
# <Title>
Date: YYYY-MM-DD · Branch/PR: <branch or #PR> · Status: done | in progress | blocked

## Context
Why this was done (1-3 lines).
## Done
- What changed, with paths (`dir/file.go`) and commits/PRs. No code dumps.
## Decisions
- Decision — **why** (alternatives discarded, constraints). This is the most valuable part.
## Pending
- Concrete next steps or open questions (or "none").
```
- Same topic, same day: update the existing entry instead of creating another one.
- Record the **why** and the non-obvious; do not repeat what `git log`, the diff or the code already say.
- Write in the language the logbook already uses; if it is new, in the user's language.

Then update `INDEX.md`:
```markdown
# Logbook
## Current state
<= 15 lines: what works, what is in progress, open threads, known risks. Rewrite it, do not append.
## Entries
- 2026-11-27 · [Short title](2026/2026-11-27-short-slug.md) — one-line summary · tags
```
- Entries newest first, **one line each**. Keep "Current state" current: it is what the next session reads first.
- When `INDEX.md` passes ~150 lines, move the oldest entry lines to `ARCHIVE-<year>.md` (same format) and leave
  one line pointing to it.

## Rules
- **Never** write secrets, passwords, tokens, connection strings, hostnames of private systems you were not
  told are fine to share, personal or customer data, or query results with real rows. The logbook is committed
  and the whole team (and git history) keeps it forever. Summaries and counts only.
- The first time in a repo without `docs/logbook/`, **ask the user** before creating it (it adds files to
  their repository). After that, keep it up to date without asking.
- Commit logbook changes together with the work they describe (same branch / PR). Never push directly to a
  protected or default branch just to update the logbook.
- This is the project's shared history. Personal preferences about how to work with this user belong in your
  own memory, not here.
