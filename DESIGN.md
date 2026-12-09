# VibeAgent design system

**World: survey flagging, in pink and white.** A scan's scope is a staked boundary, and the
agent never crosses the tape. White surfaces sit on a blush ground; one confident pink marks
boundaries, the current selection and primary actions. Text is a deep plum-black, never pink,
except large headings and `--flag-strong` for small labels. Severity colours are a separate
scale used only for state.

All tokens live in `assets/theme.css`; icons live in `assets/icons.svg` (24px grid,
1.5px stroke, round caps). Every page links both. The light palette is the default for
everyone; the dark peer applies only when `<html data-theme="dark">` is set explicitly.

## Modes

| Page | Mode | Notes |
|---|---|---|
| `/` landing | Persuade | Hero plat (staked parcel + route traverse + undeclared sibling host), pink "boundary rules" field |
| `/scan` | Operate | Six numbered steps + sticky "This run" summary with per-target proof state |
| `/thread` | Operate | Evidence log on a dashed traverse rail; sticky findings index sorted by severity |
| `/app` | Operate | Runs table, severity-sorted findings list, reports table |
| `/settings` | Operate | Tab-scoped keys; show/hide toggles |
| `/deploy` | Read/Operate | Numbered setup traverse (the order matters) |

## Colour

| Token | Light (default) | Dark (opt-in) | Use |
|---|---|---|---|
| `--ground` | `#fff6f9` | `#170b11` | page background (blush white) |
| `--surface` / `--surface-2` | `#ffffff` / `#fde9f1` | `#20111a` / `#2a1621` | panels / secondary panels |
| `--line` / `--line-strong` | `#f6d5e2` / `#eaaac4` | `#3b2230` / `#55324a` | dividers / control borders, traverse rails |
| `--ink` / `--ink-2` / `--ink-3` | `#2b0d1b` / `#5e2f45` / `#86566c` | `#fdf0f5` / `#e3c3d2` / `#c19aac` | text tiers (all ≥4.5:1 on ground, surface and surface-2) |
| `--flag` / `--flag-strong` | `#d6246e` / `#b0154f` | `#ff5c9d` / `#ff86b5` | brand, primary buttons, selection, focus, boundaries / small pink text, hover |
| `--flag-tint` | `#fde4ee` | pink 16% | active nav item, hover, focus ring |
| `--shell` | `#ffffff` | `#20111a` | app header (white with a pink rule) |
| `--code-*` | pale pink well, plum text | — | logs, JSON samples |
| `--ok` | `#1f7a4d` | `#4fc98a` | verified / completed |
| `--sev-crit/high/med/low/info` | `#b3261e` `#b54708` `#8a6100` `#2e5aac` `#86566c` | `#ff6b5e` `#f59a4a` `#e2b84a` `#7fa8ff` `#c19aac` | severity only, each with a `-tint` |

White on `--flag` is 4.8:1; `--flag` as text is only for large type (it is 4.0:1 on tints).

Colour strategy: **Committed** on the landing page (the full-bleed pink rules field),
**Restrained** on working screens (white header, pink only for action, selection
and focus). Shape: buttons, segmented controls, badges and tags are pills; panels use
`--radius-lg` (14px).

## Type

- **Archivo** (variable, `wdth` 62–125) for everything in prose and UI. Headings set at
  `font-stretch: 110–112%` for a technical-lettering width; product screens use a fixed rem
  scale.
- **JetBrains Mono** only for data: hostnames, job and finding IDs, tool names, evidence,
  env-var names. Never as decoration.

## Components

`.btn` (+ `-primary`, `-quiet`, `-danger`, `-sm`, `-lg`), `.input` / `.select` /
`.textarea`, `.segmented` (active segment underlined in flag pink), `.check`, `.badge`
(+ `.running`, `.error`, `.neutral`, `.model`), `.sev .sev-{critical|high|medium|low}`,
`.tag`, `.note` (+ `.warn`), `.table-wrap` + `table.data`, `.shell`, `.foot`.

## Motion

One authored moment: the landing traverse draws and the two finding pins drop
(`--ease-out`). On working screens motion only signals state: log entries settle in,
running badges pulse, and loading uses skeletons. `prefers-reduced-motion` removes
durations **and** delays, so nothing stays hidden.

## Rules

- No eyebrow labels, gradient text, glass, or emoji/unicode icons; use the SVG sprite.
- Section numbers appear only where the order carries meaning (scan steps, deploy setup, run steps).
- Synthetic examples (landing plat, sample finding) are labelled as such.
- Model output is rendered with `textContent` / DOM nodes only, never `innerHTML`.
