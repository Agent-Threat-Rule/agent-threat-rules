# Retired: the ATR Lab page (2026-12-22)

The long page that was served at `/en/lab` and `/zh/lab` until the lab got its
own website, https://rhosecuritylab.org. `/lab` is now a short page that hands
readers over to Rho Security Lab (`app/[locale]/lab/page.tsx`, copy in
`lib/rho-lab.ts`).

Nothing here is built, type-checked or linted (`tsconfig.json` and
`eslint.config.mjs` exclude `retired/`). Do not copy from it: it uses the
old name "ATR Lab", lists a paper under a title that carries withdrawn
figures, and describes method drafts by version numbers that are out of date.

| Here | Was at |
|---|---|
| `app-lab/page.tsx` | `app/[locale]/lab/page.tsx` |
| `components-lab/*` | `components/lab/*` |
| `lib/lab.ts`, `lib/lab-review.ts` | `lib/` |
| `public/og-lab-en.png`, `public/og-lab-zh.png` | `public/` |

Still in use, moved out before retiring: the precedents timeline
(`components/PrecedentTimeline.tsx`, data in `lib/precedents.ts`), shown on
the community page.
