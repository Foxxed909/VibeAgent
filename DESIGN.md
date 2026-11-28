# VibeAgent design system

**World: survey flagging.** A scan's scope is a staked boundary, and the agent never crosses
the tape. Flagging-tape pink marks boundaries, the current selection and primary actions.
Graphite carries the app shell. Severity colours are a separate scale used only for state.

All tokens live in `assets/theme.css`; icons live in `assets/icons.svg` (24px grid,
1.5px stroke, round caps). Every page links both. Light and dark are full peers: dark
follows `prefers-color-scheme`, or `data-theme="dark"|"light"` on `<html>` to force one.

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

| Token | Light | Dark | Use |
|---|---|---|---|
| `--ground` | `#eff1ec` | `#111315` | page background (mineral, not cream) |
| `--surface` / `--surface-2` | `#ffffff` / `#e6e9e3` | `#191c1f` / `#202427` | panels / secondary panels, code wells |
| `--line` / `--line-strong` | `#d3d7d0` / `#b5bbb2` | `#2d3236` / `#41474c` | dividers / control borders, traverse rails |
| `--ink` / `--ink-2` / `--ink-3` | `#15181b` / `#464c52` / `#5f666d` | `#eceee9` / `#b7bcc0` / `#9399a0` | text tiers (all ≥4.5:1 on ground and surface) |
| `--flag` | `#c8175f` | `#ff4f91` | brand, primary buttons, selection, focus, boundaries |
| `--shell` | `#15181b` | `#0a0b0c` | app header |
| `--ok` | `#1f7a4d` | `#4fc98a` | verified / completed |
| `--sev-crit/high/med/low/info` | `#b3261e` `#b54708` `#8a6100` `#2e5aac` `#5f666d` | `#ff6b5e` `#f59a4a` `#e2b84a` `#7fa8ff` `#9399a0` | severity only, each with a `-tint` |

Colour strategy: **Committed** on the landing page (the full-bleed pink rules field),
**Restrained** on working screens (graphite shell, pink only for action, selection
and focus).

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
