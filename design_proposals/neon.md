# Crypto Canary Redesign Spec (Neon Proposal)

## 1. Brutal Diagnosis of the Current 4 Captures

All four themes (`Swiss Paper`, `Bloomberg Desk`, `Editorial Broadsheet`, `Clinical Slate`) swap CSS color tokens while leaving the same structural, typographic, and information-hierarchy defects intact:

1. **Boxed-in card soup with zero visual hierarchy.** Seven separate modules share the exact same `1px` bordered rectangle, identical `.panel-head` bar, and uniform `14px` gutter. The primary global quantum-safety readout has the same visual weight as the simulator form and methodology notes.
2. **Theme switcher bloat in the topbar.** Four segmented theme buttons consume ~45% of the right header width, visually overpowering the live registry tip, status pill, and alerts button.
3. **Generic, mismatched typography.** `styles.css` declares `Inter, system-ui, sans-serif` without loading Inter, falling back to default OS system fonts. KPI values use `letter-spacing: -0.045em` on monospace (`2.68M BTC + 1.039M ETH`), cramping glyphs and degrading scan speed. In `Bloomberg Desk`, all-monospace tables hurt prose readability; in `Editorial Broadsheet`, serif headings feel pasted onto a generic wireframe.
4. **Monotonous KPI strip with a marketing filler tile.** Four equal-width tiles put `"Free Real-Time / SSE & Push"` (marketing copy already communicated by `"SSE live"` and `"Push Alerts"` in the header) at equal prominence with `"64.10% Secure"`. The lead security metric lacks a semantic status accent or directional delta.
5. **Left-aligned numeric tables.** `table { text-align: left }` leaves `EXPOSED BTC`, `EXPOSED / TOTAL ADDRS.`, `SHARE OF EXPOSED BTC`, `AMOUNT`, `P(BREAK)`, `COUNT`, `BALANCE`, and `USD` ragged on the left instead of aligned by decimal/unit.
6. **Heatmap layout friction and washed-out risk coding.**
   - The 3-item supply legend wraps awkwardly onto two uneven lines (`Structural P2PK + P2TR + P2MS` orphaned alone on line 2).
   - `Wealth Tiers | Script Types` sits orphaned inside the card body instead of right-aligned in the header.
   - Multi-line uppercase column headers (`EXPOSED\n%`, `SECURE\n%`) add vertical clutter.
   - `color-mix()` tinting on only the `EXPOSED %` cell turns 11.95% through 37.33% into indistinct pastel washes without proportional visual encoding.
7. **Chart redundancy and awkward readout geometry.**
   - `64.10% / 35.90%` is repeated four times above the fold (KPI strip, Heatmap legend, History readout box, History footer).
   - `.history-readout` is a bordered full-width box with right-aligned items, leaving ~45% empty void on the left.
   - The SVG renders heavy full-opacity horizontal and vertical gridlines (graph-paper noise), bare `1.8px` polylines with no area grounding, and two-line X-axis labels (`2010 / #100,000`).
8. **Wallet Quantum Safety Check clutter and nested-box inception.**
   - Before any input, five competing elements crowd the module: a bordered trust pill, three sample links, an input plus three full-weight buttons, a verbose consent checkbox sentence, and a second disclosure paragraph.
   - On result render (`wallet_safety_checker.png`), four nested border layers stack up: `.wallet-panel` -> `.wallet-result` -> shaded sections -> three bordered sub-cards under `Your Practical Options`.
   - Two competing live-check CTAs appear simultaneously (`Check via mempool.space` in the top bar and `Run Live Check Now via mempool.space` inside the result box), while local-only checks display noisy `Unknown` telemetry cells.
9. **Dev-sandbox leakage and duplicate search surfaces.**
   - `Simulate Signal` (`NUMS Key-Path Break` select + button) sits at full production prominence in the `Live Triage & Verdict Feed` header, undermining institutional authority.
   - Three separate address/search bars exist across the page (`Wallet Check`, standalone `Address Lookup`, and `Registry Search`).
10. **Registry `ETH-0` column wrapping.** `.tier-button` and `.registry-table td:first-child` lack `white-space: nowrap` and a minimum width, allowing `ETH-0`, `ETH-1`, and `ETH-2` to break across lines at the hyphen.

---

## 2. Single Definitive Look: "Precision Observatory Daylight"

Drop the 4-theme switcher completely. Ship one unmistakable, daylight-first institutional aesthetic modeled on scientific and monetary observatories (BIS, NIST, Swiss National Bank, Chaincode Labs). Dark neon templates signal retail trading terminals; crisp daylight precision with surgical semantic color signals an authoritative global cryptographic standard.

### 2.1 Exact Color Palette

| Role | CSS Token | Hex | Usage |
| :--- | :--- | :--- | :--- |
| Page Ground | `--bg-canvas` | `#F6F7F8` | Cool mineral alabaster workspace ground |
| Primary Surface | `--bg-surface` | `#FFFFFF` | Cards, sticky topbar, active controls, dialogs |
| Recessed Surface | `--bg-subtle` | `#F0F2F5` | Table header bands, scrubber strip, hover states |
| Hairline Border | `--border-subtle` | `#E3E7ED` | Default panel edges, row dividers, control borders |
| Strong Rule | `--border-strong` | `#CBD2DC` | Focus/hover borders, vertical stat dividers, key rules |
| Primary Ink | `--ink-primary` | `#0F172A` | Headings, primary metrics, active labels |
| Secondary Ink | `--ink-secondary` | `#475569` | Body labels, subtitles, table metadata |
| Tertiary Ink | `--ink-muted` | `#64748B` | Captions, axis labels, footers, placeholders |
| Safe / Clear | `--sem-safe` | `#0A7A58` | Quantum-safe series, All Clear badge, live SSE dot |
| Safe Tint | `--sem-safe-bg` | `#EBF7F2` | Clear badges, safe chart area wash, normal control band |
| Safe Border | `--sem-safe-bd` | `#B8E3D2` | Subtle badge ring for Clear/Owner states |
| Reuse / Watch | `--sem-warn` | `#B45309` | Operational reuse series, Watch/Exposed-in-registry badge |
| Reuse Tint | `--sem-warn-bg` | `#FEF6E7` | Watch badges, mid-exposure heatmap tint |
| Reuse Border | `--sem-warn-bd` | `#F6D7A3` | Subtle badge ring for Watch states |
| Structural / Break | `--sem-danger` | `#BE123C` | Structural exposure series, Break/Code Black alerts |
| Structural Tint | `--sem-danger-bg` | `#FDF0F2` | High-exposure heatmap cells, Break badges |
| Structural Border | `--sem-danger-bd` | `#F5C2CC` | Subtle badge ring for Break states |
| Observatory Accent | `--accent` | `#163A5F` | Deep maritime navy for primary CTAs, active tabs, puzzle bars |
| Accent Hover | `--accent-hover` | `#0F2A47` | Primary button hover state |
| Interactive Link | `--link` | `#1D4ED8` | Sample links, Ed25519 proof triggers, inline actions |

**Signature Institutional Detail:** Add a `3px` full-bleed status rail along the very top edge of `.topbar` bound to system status (`#0A7A58` for `ALL CLEAR`, `#B45309` for `WATCH`, `#BE123C` for `CODE BLACK`). At a glance from across a room, the observatory communicates global posture without banners or alarms.

### 2.2 Exact Typography Pairing

Load **IBM Plex Sans** and **IBM Plex Mono** from Google Fonts (with crisp local system fallbacks). Both families share identical geometric DNA, stroke contrast, and x-height, giving mixed prose-and-data layouts an engineered precision that generic system fonts lack.

```html
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500;600&family=IBM+Plex+Sans:wght@400;500;600;700&display=swap" rel="stylesheet">
```

- **UI / Headings / Table Text:** `--font-sans: "IBM Plex Sans", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;`
- **Numerals / Hashes / Addresses / Axes:** `--font-mono: "IBM Plex Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;`
- **Type Scale & Discipline:**
  - Brand wordmark (`h1`): `13px`, weight `700`, tracking `0.12em`, uppercase, paired with a `14x14` crisp geometric SVG canary/shield mark.
  - Lead KPI (`Global BTC Security`): `24px` (`clamp(20px, 1.8vw, 26px)`), weight `600`, `--font-mono`, `letter-spacing: -0.02em`, `font-variant-numeric: tabular-nums`.
  - Secondary KPIs: `20px` (`clamp(17px, 1.45vw, 22px)`), weight `600`, `--font-mono`, `letter-spacing: -0.02em`.
  - Panel titles (`h2`): `14px`, weight `600`, tracking `-0.01em`, `--ink-primary`.
  - Table headers (`th`): `10.5px`, weight `600`, uppercase, tracking `0.05em`, `--ink-muted`, single-line (`white-space: nowrap`).
  - Table body (`td`): `12.5px` (`12px` in dense analytics tables), line-height `1.4`. Every numeric column uses `.num { text-align: right; font-family: var(--font-mono); font-variant-numeric: tabular-nums; white-space: nowrap; }`.

---

## 3. Layout & Information Hierarchy Upgrades

### 3.1 Sticky Topbar (De-cluttered)
- **Left:** `3px` status rail on top edge -> geometric SVG glyph + `CRYPTO CANARY` -> semantic status pill (`ALL CLEAR`) -> vertical divider -> `Registry Tip #978,792` (mono).
- **Right:** Remove the 4-theme switcher entirely. Show only the live stream indicator (`SSE Live` with subtle static/soft-pulse emerald dot) and the `Push Alerts` button. Height: `48px`, `max-width: 1440px`.

### 3.2 Above-the-Fold Flow (1440x900 Desktop)
Establish a clear 3-tier vertical rhythm so the user sees posture, evidence, and action in one viewport:

1. **Band 1: Telemetry Strip (Height ~76px).** Replace the 4th marketing filler tile (`Free Real-Time / SSE & Push`) with real live data: **YTD Exposure Shift** (`+435.3k BTC` / `+1.91 pp exposed YTD`, drawn from `exposure.global_summary`). Give the 1st column (`Global BTC Security: 64.10% Secure`) a `3px` left accent border in `--sem-safe` and a subtle emerald delta/subline (`35.90% Exposed · 7.22M BTC`) so it visually anchors the strip. Keep subtle `0 1px 2px rgb(15 23 42 / 0.04)` elevation instead of heavy outlines.
2. **Band 2: Observatory Core (2-column 50/50 grid).**
   - **Left (`Global Bitcoin Security Heatmap`):**
     - Move `Wealth Tiers | Script Types` segmented toggle into the right side of `.panel-head`.
     - Replace the wrapping inline legend with a clean **3-column aligned metric bar** directly above a `10px` rounded supply bar (`border-radius: 3px`, `2px` white gaps between segments):
       - Col 1: Emerald dot `Quantum-Safe` / `64.10%` (`12.90M BTC`)
       - Col 2: Ochre dot `Operational Reuse` / `26.30%` (`5.29M BTC`)
       - Col 3: Crimson dot `Structural (P2PK/TR/MS)` / `9.60%` (`1.93M BTC`)
     - Shorten column headers so zero headers wrap: `BTC Tier`, `Exposed`, `Secure`, `Exposed BTC`, `Exposed / Total`, `Share`. Right-align all 5 numeric columns.
     - In the `Exposed` column, render a subtle proportional background progress fill (`linear-gradient(to left, tint pct%, transparent pct%)`) or a crisp `32px` inline micro-bar beside the right-aligned percentage. This makes `100.00%` vs `11.95%` readable in 100ms without muddy cell backgrounds.
     - Keep `Methodology & Accounting (v1.2)` as a slim collapsible disclosure footer (`#F8FAFC`).
   - **Right (`Bitcoin Quantum-Safe Supply Over Time`):**
     - Move `% Secure vs Exposed | Reuse vs Structural | 2025-2026 Zoom` into the right side of `.panel-head`.
     - Replace the awkwardly right-aligned boxed `.history-readout` with a **full-width recessed telemetry strip** (`background: var(--bg-subtle); border-bottom: 1px solid var(--border-subtle); display: grid; grid-template-columns: repeat(6, auto); justify-content: space-between; padding: 8px 16px;`) showing `Block`, `Date`, `Secure`, `Exposed`, `Exposed BTC`, `Exposed Addrs`.
     - Remove the duplicate bottom summary strip (`Secure 64.10% | Exposed 35.90% | YTD...`) since KPI #1 and KPI #4 already display those live values. Put the compact series legend inline on the top-left of the SVG or right-aligned in the readout header.
3. **Band 3: Wallet Quantum Safety Check (Calm, High-Trust Action Bar).**
   - Header: `Wallet Quantum Safety Check` + plain muted micro-copy (`Read-only · Zero signatures · No storage`, no bordered pill) on the left; compact monospace sample chips (`ETH 0x2B6e…`, `BTC 34xp4v…`, `ETH 0xB376…`) on the right.
   - Control row: Clean wide address input (`height: 36px`) + primary navy button (`Check Address`) + subtle secondary outline buttons (`Connect ETH`, `Connect BTC`).
   - Single compact consent line underneath: Checkbox `Live balance check via mempool.space / publicnode.com` + muted inline text `Uncheck for local registry only.` (cuts prose by ~60%).
   - **Result layout (zero nested card soup):**
     - Single clean container with a `3px` semantic left border (`--sem-safe`, `--sem-warn`, or `--sem-danger`).
     - Top verdict bar: Semantic status badge (`EXPOSED IN REGISTRY`) + short 1-sentence plain summary on the right + `Clear` text button.
     - Compact horizontal telemetry strip (subtle hairline dividers, no inner boxes): show `Chain`, `Script`, `Public Key`, `Source`, and for local-only checks show `Balance / Activity: Local check only` with an inline link `Fetch live via mempool.space` (eliminating the duplicate second CTA button and redundant `Unknown` fields).
     - `Practical Options`: 3-column horizontal grid separated by subtle `1px` vertical hairlines (`border-left`), NOT three separate bordered boxes. Concise 1-line guidance per option.
     - Single 1-line security footnote (`Never enter a seed phrase or sign a "quantum-upgrade" transaction.`).
4. **Band 4: Live Triage & Verdict Feed.**
   - Keep the header authoritative: `Live Triage & Verdict Feed` on the left. Demote the `Simulate Signal` form into a low-contrast muted control group (`font-size: 11px`, subtle hairline border, label `Test:`) so it reads clearly as a verification utility rather than a primary operational control.
   - Right-align `Amount` and `P(Break)`. Style fingerprint tags as crisp `#F1F5F9` pills with `#475569` text and `border: 1px solid #E2E8F0`.
5. **Band 5: Canary Registry Matrix + Integrated Address Lookup.**
   - Dock `#address-lookup` directly as the top utility band of the Canary Registry section (or share a unified visual container separated by a crisp `1px` divider) so users do not see two disconnected search panels.
   - Fix `ETH-0` / `ETH-1` / `ETH-2` wrapping permanently via `white-space: nowrap` and `min-width: 84px` on the Tier column.
   - Right-align `Count`, `Balance`, and `USD`. Give `Status` badges consistent sizing (`min-width: 72px; justify-content: center;`).
6. **Band 6: Lower Analytics (`Exposed vs. Hidden Control Index` + `Bitcoin Puzzle Speedometer`).**
   - Unify SVG chart styling with the Supply Over Time chart (horizontal dashed hairlines only, crisp `#0A7A58` band wash, `#163A5F` ratio line with `2px` stroke and white-ringed data points).
   - In Puzzle Speedometer, right-align `GPU-years`, `GPU cost`, and `Bounty`; round the difficulty bar (`rx="2"`, `height="6"`).

---

## 4. Exact CSS & SVG Upgrade Snippets

### 4.1 Core Design Tokens & Base Styles (`styles.css`)

```css
:root {
  color-scheme: light;
  --bg-canvas: #f6f7f8;
  --bg-surface: #ffffff;
  --bg-subtle: #f0f2f5;
  --border-subtle: #e3e7ed;
  --border-strong: #cbd2dc;
  --ink-primary: #0f172a;
  --ink-secondary: #475569;
  --ink-muted: #64748b;

  --sem-safe: #0a7a58;
  --sem-safe-bg: #ebf7f2;
  --sem-safe-bd: #b8e3d2;
  --sem-warn: #b45309;
  --sem-warn-bg: #fef6e7;
  --sem-warn-bd: #f6d7a3;
  --sem-danger: #be123c;
  --sem-danger-bg: #fdf0f2;
  --sem-danger-bd: #f5c2cc;

  --accent: #163a5f;
  --accent-hover: #0f2a47;
  --accent-ink: #ffffff;
  --link: #1d4ed8;
  --status-rail: var(--sem-safe);

  --font-sans: "IBM Plex Sans", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  --font-mono: "IBM Plex Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;

  --radius-sm: 4px;
  --radius-md: 6px;
  --shadow-card: 0 1px 2px rgb(15 23 42 / 0.04);
  --shadow-float: 0 6px 20px rgb(15 23 42 / 0.10);
  --gutter: 16px;
  --panel-x: 16px;
  --panel-y: 11px;

  font-family: var(--font-sans);
  font-size: 13px;
  -webkit-font-smoothing: antialiased;
}
```

### 4.2 Signature Status Rail & Clean Header

```css
.topbar {
  position: sticky;
  top: 0;
  z-index: 10;
  background: rgb(255 255 255 / 0.94);
  backdrop-filter: blur(8px);
  border-top: 3px solid var(--status-rail);
  border-bottom: 1px solid var(--border-subtle);
}
/* Dynamically toggle status rail on #system-status state or body[data-status] */
body[data-status="watch"] { --status-rail: var(--sem-warn); }
body[data-status="break"] { --status-rail: var(--sem-danger); }
```

### 4.3 Lead Metric Accent & Right-Aligned Tabular Tables

```css
.panel {
  background: var(--bg-surface);
  border: 1px solid var(--border-subtle);
  border-radius: var(--radius-md);
  box-shadow: var(--shadow-card);
  min-width: 0;
}

.metrics > div:first-child {
  border-left: 3px solid var(--sem-safe);
  border-top-left-radius: var(--radius-md);
  border-bottom-left-radius: var(--radius-md);
}
.metrics > div:first-child .metric-value {
  font-size: clamp(20px, 1.8vw, 25px);
  color: var(--ink-primary);
}
.metric-value {
  font-family: var(--font-mono);
  font-variant-numeric: tabular-nums;
  font-size: clamp(17px, 1.45vw, 21px);
  font-weight: 600;
  letter-spacing: -0.02em;
  line-height: 1.2;
}

/* Right-align all numeric headers and cells */
.num,
.heatmap-table th:nth-child(n+2),
.heatmap-table td:nth-child(n+2),
.feed-table th:nth-child(3),
.feed-table th:nth-child(5),
.registry-table th:nth-child(4),
.registry-table th:nth-child(5),
.registry-table th:nth-child(6),
.puzzle-table th:nth-child(n+3) {
  text-align: right;
}

/* Permanently fix ETH-0 / ETH-1 / ETH-2 column wrapping */
.registry-table th:first-child,
.registry-table td:first-child {
  width: 88px;
  min-width: 88px;
  white-space: nowrap;
}
.tier-button {
  white-space: nowrap;
  flex-shrink: 0;
}
```

### 4.4 Supply Legend Grid, Header-Docked Segments, and Heatmap Micro-Bars

```css
/* Dock segments cleanly inside .panel-head instead of floating in card body */
.panel-head .segments {
  margin: 0;
  max-width: none;
  background: var(--bg-subtle);
  padding: 2px;
  border: 1px solid var(--border-subtle);
  border-radius: var(--radius-sm);
}
.panel-head .segments button {
  border: 0;
  border-radius: 3px;
  background: transparent;
  padding: 3px 9px;
  min-height: 24px;
  font-size: 11px;
  font-weight: 500;
  color: var(--ink-secondary);
}
.panel-head .segments button[aria-pressed="true"] {
  background: var(--bg-surface);
  color: var(--ink-primary);
  font-weight: 600;
  box-shadow: 0 1px 2px rgb(15 23 42 / 0.08);
}

/* 3-column aligned supply summary above bar (no line wrap) */
.supply-legend {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 8px;
  padding: 10px 0 8px;
}
.supply-bar {
  display: flex;
  gap: 2px;
  height: 10px;
  border-radius: 3px;
  overflow: hidden;
  background: var(--bg-subtle);
}
.supply-bar .swatch + .swatch {
  box-shadow: none;
}

/* Proportional heatmap cell fill instead of flat pastel wash */
.heatmap-exposed-cell {
  background-image: linear-gradient(
    to left,
    var(--heat-tint) var(--heat-pct, 0%),
    transparent var(--heat-pct, 0%)
  );
  font-weight: 500;
}
```

### 4.5 SVG Chart Polish (`Supply Over Time` & `Control Index`)

1. **Horizontal dashed hairlines only:** Remove vertical gridlines (`x1 === x2` inside `renderHistory()`); style horizontal gridlines as `stroke: var(--border-subtle); stroke-dasharray: 2 3;` with a solid `1px` bottom baseline at `0%`.
2. **Subtle area gradient under Secure curve:** Add `<defs><linearGradient id="secure-wash" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#0A7A58" stop-opacity="0.10"/><stop offset="100%" stop-color="#0A7A58" stop-opacity="0.0"/></linearGradient></defs>` and render a closed area path beneath the `secure` line.
3. **Sharper strokes and active points:** Increase `.history-line` stroke-width from `1.8` to `2.2` with `stroke-linecap: round; stroke-linejoin: round;`. Keep `exposed` / `reuse` dashed (`stroke-dasharray: 5 3`), `structural` solid crimson. Increase active dot radius to `r="4"` with `stroke-width: 2` and white core fill.
4. **Full-width scrubber strip:** Replace `.history-readout` bordered box with a borderless recessed strip spanning `100%` of the panel width directly under `.panel-head`, evenly distributing the 6 checkpoint values (`justify-content: space-between`).
5. **Single-line X-axis labels:** Render `2010`, `2014`, `2019`, `2023`, `2026` cleanly in `10px` `--ink-muted` mono (moving block height into the interactive scrubber readout so the axis never stacks two lines).

### 4.6 Calm Wallet Result Styling

```css
.wallet-result {
  border: 1px solid var(--border-subtle);
  border-left: 3px solid var(--sem-safe);
  border-radius: var(--radius-md);
  background: var(--bg-surface);
}
.wallet-result[data-tone="watch"] { border-left-color: var(--sem-warn); }
.wallet-result[data-tone="break"] { border-left-color: var(--sem-danger); }

.wallet-options ul {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 0;
  margin-top: 8px;
}
.wallet-options li {
  border: 0;
  border-radius: 0;
  padding: 2px 14px 2px 0;
}
.wallet-options li + li {
  border-left: 1px solid var(--border-subtle);
  padding-left: 14px;
}
```

---

## 5. Summary of High-Impact Wins

- **Zero theme clutter:** Dropping the 4-theme switcher immediately recovers topbar clarity and establishes one memorable institutional identity.
- **Instant posture recognition:** `3px` live status rail + anchored emerald lead KPI + real YTD exposure delta (replacing marketing filler).
- **Scannable financial precision:** `IBM Plex Sans` + `IBM Plex Mono`, right-aligned tabular numerals across every table, single-line headers, `ETH-0` no-wrap fix, and proportional heatmap cell bars.
- **Calm clarity on Wallet Check:** Cuts pre-action prose by ~60%, collapses 4 nested border layers into 1 clean left-accented verdict sheet, and removes duplicate live-check buttons.
- **Publication-grade charts:** Header-docked mode toggles, full-width recessed scrubber readout, horizontal-only dashed gridlines, and subtle area wash under the Secure supply trajectory.
