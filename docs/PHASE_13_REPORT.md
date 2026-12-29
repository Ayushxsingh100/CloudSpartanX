# Phase 13 Report: Website Pages (`web/`)

> **Correction after the review of 29 December 2026:** All eight pages show **built-in example data** and are not linked in the menu. No page reads the API yet, so the note "Example data" is always visible.

**Branch:** `feature/phase-13` (base: `feature/phase-12` at `b41dd50`, PR #12)
**Status:** DONE (`web` CI build verified on GitHub Actions; Playwright visual screenshot pass NOT RUN locally).

## What works

- Single data module `web/lib/platformData.ts` with `NEXT_PUBLIC_API_URL` detection, clearly marked `"Example data"` banner (`web/components/ExampleBanner.tsx`), CSV formula neutralization (`csvCell` prefixes `=`, `+`, `-`, `@`), `https:`-only link check (`safeHttpsUrl`), and in-memory token state only (never `localStorage`).
- Eight App Router pages added without touching `/`, `/runs`, or `/login`: `/dashboard`, `/resources`, `/findings`, `/map` (SVG + accessible list view, dashed amber for unknown edges), `/guard`, `/approvals` (Approve/Reject disabled for viewers), `/history`, and `/settings`.
- Not checked and unknown states are explicitly labelled in text (never green / "all good").
