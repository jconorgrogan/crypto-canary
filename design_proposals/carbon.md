# Crypto Canary Single-Look Redesign Spec: Carbon Observatory

## 1. Visual Critique of the 5 Live Captures

Across `vibe1_swiss_paper.png`, `vibe2_bloomberg_desk.png`, `vibe3_editorial_broadsheet.png`, `vibe4_clinical_slate.png`, and `wallet_safety_checker.png`, the underlying data is authoritative, yet the interface reads like an internal admin template wearing four interchangeable CSS skins:

1. **Theme Switcher Identity Dilution:** Dedicating ~380px of prime sticky-header real estate to `[Swiss Paper | Bloomberg Desk | Editorial Broadsheet | Clinical Slate]` signals "style demo" rather than a canonical global observatory. Supporting four incompatible idioms (`0px` to `8px` radius, Palatino serif vs monospace vs system sans, warm cream vs dark slate) forced every module into generic 4-sided card containers.
2. **Box-Inside-Box Border Fatigue:** In the flagship analytics row, the eye crosses 9 to 12 horizontal rules in 420px of height: outer `.panel` border -> `.panel-head` bottom border -> floating `.segments` 4-sided box -> floating `#history-readout` 4-sided box (35% empty whitespace on the left) -> SVG top/bottom/vertical cage gridlines -> `.exposure-foot` top border -> `.exposure-methodology` top border. Every control is fenced off from the data it governs.
3. **Mis-Weighted KPI Strip & Cramped Numerals:**
   - All four KPI cells use `ui-monospace` at `21px` with `letter-spacing: -0.045em`, squeezing fixed-width glyphs together while `h2` panel titles sit at `14px` (`vibe1`), flattening hierarchy.
   - Cell 4 (`Live Feed: Free Real-Time / SSE & Push`) wastes 25% of the top KPI strip on static marketing copy that duplicates `SSE live` and `Push Alerts` 30px above it in the header.
   - Primary buttons (`Run live check`) borrow semantic data colors (`#0f766e` green in `vibe1`, `#f59e0b` amber in `vibe2`), colliding visually with `ALL CLEAR`, `WATCH`, and chart series colors.
4. **Spreadsheet-Grade Heatmap (`Global Bitcoin Security Heatmap`):**
   - **Left-aligned numbers:** `table` sets `text-align: left` and `.num` only sets `white-space: nowrap`. Decimal points and thousands separators in `Exposed BTC` (`711,336.06` above `1,486,919.06`), `Share of Exposed BTC`, `Amount`, and `Balance` zig-zag down every table on the page.
   - **Wrapping inline legend:** `.supply-legend` wraps unevenly onto 1.5 lines beneath a thin `9px` bar, stranding `Structural P2PK + P2TR + P2MS` on line two with tiny `9px x 3px` dashes.
   - **Weak visual encoding:** Only column 2 (`Exposed %`) gets a washed-out full-cell tint, while `Share of Exposed BTC` (where `10-100 BTC` holds `29.04%` / `2.10M BTC`) has zero visual weight.
5. **Un-Screenshottable 75-Block SVG Chart (`Bitcoin Quantum-Safe Supply Over Time`):**
   - Vertical and horizontal gridlines form a spreadsheet cage around two thin `1.8px` lines with zero tonal area anchor.
   - Readers must bounce between the lines, a tiny bottom-left `#history-legend`, a half-empty top-right `#history-readout` box, and a bottom `#history-summary` bar. There are no direct end-of-line labels at the 2026 right edge.
6. **Anxious, Cluttered Wallet Checker (`wallet_safety_checker.png`):**
   - **Input overload:** Five competing horizontal controls (`input` + `Check via mempool.space` + `Connect ETH Wallet` + `Connect BTC Wallet`) sit above two separate stacked lines of small-print disclaimers.
   - **Duplicate & alarming result state:** `Result ready · EXPOSED IN REGISTRY` prints as raw text directly above an identical `EXPOSED IN REGISTRY` badge. The verdict banner lacks a plain-English headline. `Balance: Unknown` and `Prior Outgoing Spends: Unknown` read as errors rather than an expected result of an offline local check. Three nested option boxes sit inside the result box, and `Run Live Check Now via mempool.space` is wedged into the bottom-left corner against the border.
7. **Below-the-Fold Fragmentation & Wrapping Bugs:**
   - Three separate search inputs (`Wallet Check`, `Address Lookup`, `Search registry`) compete without clear structural grouping.
   - In `Canary Registry Matrix`, `ETH-0`, `ETH-1`, and `ETH-2` can wrap awkwardly inside `.tier-button` unless `white-space: nowrap` is enforced on the tier trigger cell.

---

## 2. Single Definitive Look: "Carbon & Stone" Observatory

Drop the 4-theme switcher completely (`index.html` `#theme`, `styles.css` `[data-theme]` blocks, `app.js` `applyTheme`). Commit to **one high-contrast daylight institutional aesthetic** inspired by Financial Times Visual Journalism, Our World in Data, and Swiss central-bank statistical bulletins.

In a crypto landscape saturated with dark-navy neon terminals, a crisp warm-stone ground (`#F5F4F0`), pure paper data surfaces (`#FFFFFF`), structural Carbon Ink top rules (`#141619`), and neutral UI chrome make Crypto Canary immediately recognizable, calm under stress, and legible at thumbnail size when screenshotted on X or pasted into executive briefings.

### 2.1 Exact Hex Palette

```css
:root {
  color-scheme: light;

  /* Ground & Surfaces */
  --bg-canvas:   #F5F4F0; /* Warm mineral stone page background */
  --bg-surface:  #FFFFFF; /* Crisp paper surface for primary modules & charts */
  --bg-subtle:   #FAF9F6; /* Recessed alabaster for readout strips & expanded drawers */
  --bg-tint:     #EFECE6; /* Hover states, active segment pill, micro-bar tracks */

  /* Architectural Rules */
  --rule-heavy:    #141619; /* 2px top structural anchor rule on flagship modules */
  --rule-strong:   #CFCBC2; /* Input borders, table header bottom rule, button outlines */
  --rule-hairline: #E6E4DD; /* 1px subtle row dividers & internal cell splits */

  /* Ink Hierarchy (WCAG AAA / AA verified on #FFFFFF and #FAF9F6) */
  --ink-primary:   #141619; /* Carbon black (16.4:1) - headlines, primary figures */
  --ink-secondary: #4A4F57; /* Graphite (8.2:1) - labels, prose, table headers */
  --ink-tertiary:  #6B717B; /* Slate (4.9:1) - axis ticks, unit suffixes, sublines */

  /* Neutral Interactive Chrome (reserves color strictly for semantic data/status) */
  --action-bg:     #141619; /* Primary button fill */
  --action-hover:  #2A2E35; /* Primary button hover */
  --action-ink:    #FFFFFF; /* Primary button label */
  --link-ink:      #1E4E79; /* Interactive text links & Ed25519 proof triggers */
  --focus-ring:    #1D4ED8; /* 2px keyboard focus ring */

  /* Semantic Security & Data Series Palette (Deuteranopia-safe luminance separation) */
  --sig-secure:      #0D6E57; /* Viridian pine - Quantum-Safe / ALL CLEAR / INTACT */
  --sig-secure-bg:   #E6F4F0; /* Soft viridian tint for badges & chart area gradient */
  --sig-reuse:       #B45309; /* Burnt ochre text - Operational Reuse / WATCH */
  --sig-reuse-bar:   #D97706; /* Crisp amber-ochre for supply & heatmap bars */
  --sig-reuse-bg:    #FDF3E1; /* Soft ochre badge fill */
  --sig-danger:      #B91C1C; /* Oxide crimson - Structural Exposure / BREAK / HIGH */
  --sig-danger-bar:  #C82829; /* Structural exposure bar & line stroke */
  --sig-danger-bg:   #FCECEB; /* Soft crimson badge fill */
  --sig-info:        #1E4E79; /* Prussian slate - Informational / Reference */
  --sig-info-bg:     #EBF2F9;
}
```

### 2.2 Font Stack & Strict Typographic Hierarchy

Load `IBM Plex Sans` (`400, 500, 600, 700`) and `IBM Plex Mono` (`400, 500, 600`) as self-hosted `.woff2` subsets in `/static/fonts/` (zero external tracking requests, zero FOUT, strict privacy alignment), backed by crisp system metrics:

```css
:root {
  --font-sans: "IBM Plex Sans", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  --font-mono: "IBM Plex Mono", "SF Mono", ui-monospace, Menlo, Consolas, monospace;
}
```

**Key Craft Rule - Separate Display Numerals from True Monospace:**
Stop setting `21px` headline KPIs in cramped `ui-monospace` (`letter-spacing: -0.045em`). Set large KPI figures in `--font-sans` (`600`, `font-variant-numeric: tabular-nums`, `letter-spacing: -0.02em`) and reserve `--font-mono` strictly for **addresses, block heights, SHA-256/Ed25519 proofs, script opcodes, and right-aligned tabular ledger cells**.

| Element | Font | Size / Weight | Tracking / Alignment | Ink |
|---|---|---|---|---|
| Masthead Wordmark (`h1`) | `--font-mono` | `12px` / `700` | `+0.12em`, uppercase | `--ink-primary` |
| Flagship Section Title (`h2`) | `--font-sans` | `15.5px` / `600` | `-0.015em`, left | `--ink-primary` |
| KPI Primary Figure (`.metric-value`) | `--font-sans` (`tabular-nums`) | `26px` / `600` | `-0.025em`, `line-height: 1.15` | `--ink-primary` (units `15px` `--ink-secondary`) |
| KPI Overline (`dt`) & Table `th` | `--font-sans` | `10.5px` / `600` | `+0.055em`, uppercase | `--ink-secondary` |
| Numeric Cells (`.num`) | `--font-mono` (`tabular-nums`) | `12px` / `500` | `0`, **`text-align: right`** | `--ink-primary` |
| Addresses, Hashes, Blocks (`.mono`) | `--font-mono` | `12px` / `400` | `0`, left | `--ink-primary` |
| Prose & Explanations | `--font-sans` | `13px` / `400` | `0`, `line-height: 1.5`, max `65ch` | `--ink-secondary` |

### 2.3 Border, Grid & Rhythm Architecture (Breathe vs. Tighten)

- **Eliminate Box Soup via Top-Rule Hierarchy:**
  - Primary observatory modules (`.metrics`, `.exposure-card`, `.wallet-panel`) use **sharp `0px` top corners**, `background: var(--bg-surface)`, `border: 1px solid var(--rule-hairline)`, and a **signature `border-top: 2px solid var(--rule-heavy)`** editorial anchor rule.
  - Lower reference modules (`Live Triage`, `Registry Explorer`, `Control Index`, `Puzzle Speedometer`) use `border: 1px solid var(--rule-hairline)` with `border-top: 1px solid var(--rule-strong)` so visual gravity stays above the fold.
  - Controls (`button`, `input`, `select`, `.segments`) use crisp `border-radius: 2px`.
- **What Tightens:**
  - **Dock view toggles into `.panel-head`:** Move `#heatmap-modes` and `#history-modes` from standalone rows inside the card body directly into `.panel-head` (`justify-content: space-between`), recovering `38px` of dead vertical space per card and removing two floating boxes.
  - **Drop shaded `thead` backgrounds:** Replace heavy gray `thead th { background: var(--shade) }` with clean transparent headers anchored by `border-bottom: 1px solid var(--rule-strong)`.
  - **Table density:** `6px 12px` cell padding (`5px 10px` on heatmap/puzzle tables) with `1px solid var(--rule-hairline)` row dividers and `text-align: right` enforced on every quantitative `th.num, td.num`.
- **What Breathes:**
  - **Workspace container:** `max-width: 1440px`, `padding: 20px 28px 48px`, with a `20px` vertical rhythm between major functional bands (tightened to `0px` / shared border where `Address Lookup` docks onto `Canary Registry Matrix`).
  - **KPI strip cells:** `16px 20px` internal padding so `26px` headline figures command calm authority.
  - **Chart canvas:** Generous right-hand label gutter (`88px`) and breathing room above the `100%` gridline.

---

## 3. Masthead & 4-KPI Telemetry Strip

### 3.1 Clean Telemetry Masthead (`44px` Sticky Bar)
- **Left:** `CRYPTO CANARY` (`12px` bold mono) + `#system-status` pill (`ALL CLEAR` with `6px` solid `--sig-secure` dot) + subtle vertical hairline + `BTC Tip #978,792` (`#tip`).
- **Right:** **Delete `#theme` completely.** Keep only `#stream-status` (`SSE live` with `6px` live pulse dot) and `#header-action` (`Push Alerts` compact outline button).

### 3.2 Quantitative 4-Column KPI Strip (`.metrics`)
Replace the static 4th filler cell (`Live Feed: Free Real-Time / SSE & Push`) with real empirical exposure telemetry already fetched from `/api/exposure` (while keeping all existing IDs `#metric-btc-security`, `#metric-btc-exposed`, `#metric-value`, `#metric-value-sub`, `#metric-proof`, `#metric-proof-sub` intact):

1. **Global BTC Security:** **`64.10%`** `Secure` · subline (`#metric-btc-exposed`): `12.90M BTC unexposed · 35.90% exposed`
2. **Exposed BTC Breakdown** *(replaces static "Live Feed" card)*: **`7.22M`** `BTC` (`#metric-exposed-total`) · subline (`#metric-exposed-split`): `5.29M reuse · 1.93M structural · +435.3k YTD`
3. **Monitored Canaries:** **`2.68M`** `BTC` `+` **`1.04M`** `ETH` (`#metric-value`) · subline (`#metric-value-sub`): `162,740 indexed records`
4. **Tier 6 Proof Canaries:** **`81`** `Active` (`#metric-proof`) · subline (`#metric-proof-sub`): `0 recorded break events · Ed25519 signed`

Style unit tokens (`Secure`, `BTC`, `ETH`, `Active`) inside `.metric-value` with a `.unit` span (`15px`, weight `500`, `--ink-secondary`) so numbers lead cleanly.

---

## 4. Flagship Visual 1: Global Bitcoin Security Heatmap

Designed to read like an FT / Our World in Data graphic that communicates Bitcoin's entire quantum exposure distribution in 3 seconds:

1. **Header Row:** `Global Bitcoin Security Heatmap` on the left; compact `[Wealth Tiers | Script Types]` segmented toggle (`#heatmap-modes`) flush right inside `.panel-head`.
2. **14px Proportional Supply Bar + 3-Column Callout Ledger (replaces wrapping `.supply-legend`):**
   - Render `.supply-bar` at `height: 14px`, `gap: 2px`, `border-radius: 2px` across full card width (`padding: 14px 16px 0`):
     - **64.10%** `--sig-secure` (`#0D6E57`)
     - **26.30%** `--sig-reuse-bar` (`#D97706`)
     - **9.60%** `--sig-danger-bar` (`#C82829`)
   - Directly below the bar, replace inline wrapping text with a **3-column aligned mini-grid** (`display: grid; grid-template-columns: 1.1fr 1fr 1fr; gap: 12px; padding: 10px 0 12px; border-bottom: 1px solid var(--rule-hairline)`):
     - Each item has a `3px` vertical left accent rule in its series color, a `10.5px` category label (`Quantum-Safe`, `Operational Reuse`, `Structural P2PK/TR/MS`), and a crisp tabular figure (`12.90M BTC · 64.10%`, `5.29M BTC · 26.30%`, `1.93M BTC · 9.60%`). Zero mid-sentence line wraps.
3. **Crisp Inline Micro-Bars + Right-Aligned Tabular Columns (`#heatmap-table`):**
   - Single-line headers with right alignment on numeric columns:
     `BTC Tier` (left) | `Exposed %` (right + bar) | `Secure %` (right, muted) | `Exposed BTC` (right) | `Exposed / Funded` (right) | `Share of Exposed` (right + bar).
   - **Drop muddy full-cell pastel backgrounds (`wealthRisk`).** Instead, render two high-precision inline visual encodings:
     - **`Exposed %` cell:** Right-aligned numeral (`100.00%`, `67.06%`, `37.33%`) beside a `44px x 6px` inline bar (`--bg-tint` track; fill `--sig-danger-bar` for `>=50%`, `--sig-reuse-bar` for `25-49.99%`, `--sig-secure` for `<25%`).
     - **`Share of Exposed` cell:** Subtle proportional horizontal data-bar behind the right-aligned percentage (`background: linear-gradient(90deg, transparent calc(100% - var(--share)), #EFE6D5 calc(100% - var(--share)))`), immediately spotlighting that `10-100 BTC` (`29.04%`) and `10k-100k BTC` (`20.59%`) hold half of all exposed Bitcoin.
   - In `Script Types` view, apply the same proportional data-bar to `% of Supply` and right-align `Exposed BTC` and `>=1 BTC Addresses`.
4. **Single Consolidated Footer:** Merge `#exposure-snapshot` (`Block #978,177 · -150 BTC Genesis/BIP-30 adj.`) and `<details class="methodology">` into a single compact footer band (`margin-top: auto`), eliminating double stacked bottom borders.

---

## 5. Flagship Visual 2: 75-Block SVG Supply Chart

Refined for instant X / institutional screenshot clarity:

1. **Header Row:** `Bitcoin Quantum-Safe Supply Over Time` on the left; `[% Secure vs Exposed | Reuse vs Structural | 2025-2026 Zoom]` (`#history-modes`) flush right in `.panel-head`.
2. **Borderless Inline Checkpoint Strip (`#history-readout`):**
   - Remove the floating half-empty 4-sided box. Style `#history-readout` as a full-width flush sub-header strip (`background: var(--bg-subtle); border-bottom: 1px solid var(--rule-hairline); padding: 7px 16px; display: flex; justify-content: space-between; align-items: center`).
   - Left side: `Block #978,177 · 2026-11-30` (updates live on hover/keyboard scrub).
   - Right side: `Secure 64.10%` (`--sig-secure`) · `Exposed 35.90%` (`--sig-danger`) · `7,222,124.85 BTC` · `18,833,847 addrs`.
3. **SVG Visual Craft (`renderHistory` in `app.js`):**
   - **Geometry:** `viewBox="0 0 ${width} 224"`, `left = 40`, `right = width - 96` (reserving a clean `96px` right margin for direct end-of-line labels), `top = 14`, `bottom = 186`.
   - **Remove vertical cage gridlines:** Keep **horizontal-only hairlines** (`stroke: #EAE8E1`, `1px`) at `25%, 50%, 75%, 100%` and a solid `--rule-strong` baseline at `0%` with short `4px` vertical X-axis ticks (`2010`, `2014`, `2018`, `2022`, `2026`).
   - **Subtle Viridian Area Fill:** In `% Secure vs Exposed` mode, render an SVG `<linearGradient>` area polygon beneath the `Secure` path (`#0D6E57` at `10%` opacity at top to `0.5%` at baseline), grounding the dominant 64.1% safe share visually.
   - **Crisp Stroke Contrast:** `Secure` = `2.25px` solid `#0D6E57` (`stroke-linejoin="round"`, `stroke-linecap="round"`); `Exposed` = `1.85px` dashed (`5 3`) `#C82829`; in `Reuse vs Structural` mode, `Reuse` = `2.1px` solid `#D97706`, `Structural` = `1.85px` solid `#C82829`.
   - **Direct End-of-Line Labels (replaces `#history-legend`):** At `x = right + 8`, place terminal `<circle r="3.5">` endpoints and direct `<text>` labels (`64.1% Secure`, `35.9% Exposed`) in `11px` weight `600` `--font-mono` matched to each series color, enforcing a `14px` minimum vertical gap so labels never collide even if series converge. Hide the redundant bottom `#history-legend`.
4. **Aligned Card Footer (`#history-summary`):** Flush bottom bar matching the left card's height: `Secure 64.10% (12.90M BTC)  |  Exposed 35.90% (7.22M BTC)  |  2026 YTD Exposed +435.3k BTC (+1.91 pp)`.

---

## 6. Wallet Quantum Safety Check: Calm, Trustworthy Diagnostic

Redesigned around emotional de-escalation, clinical transparency, and zero clutter for a worried holder:

1. **Calm Header:**
   - Left: `Wallet Quantum Safety Check` + subtle shield pill `Read-only · Zero signatures · No storage`.
   - Right (`#wallet-samples`): Human-readable sample triggers instead of raw hex prefixes: `Sample: Unexposed ETH` · `Sample: Reused BTC` · `Sample: Reused ETH`.
2. **Focused Single-Row Input Bar:**
   - Primary action group (`flex: 1`): `38px`-tall monospace input (`#wallet-address`) + neutral Carbon Ink `Check Address` button (`#wallet-submit`, `background: var(--action-bg)`).
   - Quiet secondary group (separated by a `1px` vertical divider): subtle outline buttons `Connect ETH` and `Connect BTC`.
   - **Single-line privacy & RPC control:** Consolidate the checkbox and `#wallet-disclosure` into one calm `12px` line beneath the input:
     `[x] Include live balance & spend check via mempool.space (BTC) or ethereum.publicnode.com (ETH). Uncheck for offline local-registry check only.`
3. **Clinical Diagnostic Result Card (`.wallet-result`):**
   - **Suppress duplicate status text:** Keep `#wallet-status` visually hidden (`.sr-only`) once `.wallet-result` renders so `Result ready · EXPOSED IN REGISTRY` never prints twice.
   - **3px Semantic Left Accent Border:** `--sig-secure` (`SAFE_AT_REST`), `--sig-reuse-bar` (`EXPOSED_REUSE`, `EXPOSED_INDEXED`), `--sig-danger-bar` (`EXPOSED_STRUCTURAL`), or `--sig-info` (`CONTRACT_CHECK_SIGNERS`).
   - **Verdict Header Bar:** Semantic badge (`EXPOSED IN REGISTRY`) + calm one-line summary (`Public key is visible on-chain; no private key break has been observed.`) + if `live_lookup_requires_approval` is true, place the **`Verify Live Balance via mempool.space`** button flush right inside the verdict header (eliminating the orphaned bottom-left button).
   - **2-Column Diagnostic Body (`grid-template-columns: 1.15fr 1fr` on `>860px`):**
     - **Left Column (Telemetry + Meaning):** Compact 3x2 definition grid where unqueried offline fields render `Not queried (offline)` in `--ink-tertiary` instead of alarming `Unknown`, followed by `What This Means` in calm `13px` prose.
     - **Right Column (Practical Next Steps):** Clean numbered rows (`01`, `02`, `03`) separated by `1px` hairlines (`border-top: 1px solid var(--rule-hairline)`), eliminating nested bordered boxes inside the result card.
   - **Quiet Anti-Phishing Footer:** Recessed `--bg-subtle` strip pairing the single essential rule (`Never enter your 12 or 24-word seed phrase or sign any transaction claiming to "quantum-upgrade" your wallet.`) with `Clear Result`.

---

## 7. Lower Observatory Sections: Live Triage, Unified Registry & Benchmarks

1. **Live Triage & Verdict Feed:**
   - Right-align `Amount` and `P(Break)` (`th.num, td.num`).
   - Frame `#simulate` in `.panel-head` inside a subtle `Sandbox` pill container (`background: var(--bg-subtle); border: 1px dashed var(--rule-strong); padding: 3px 6px`) with label `Test Signal:` and `Simulate` outline button so visitors immediately distinguish fault-injection tests from live SSE verdicts.
2. **Unified Registry & Address Explorer (`Address Lookup` + `Canary Registry Matrix`):**
   - Visually dock `#address-lookup` directly onto the top of `Canary Registry Matrix` (`border-bottom: 0` on lookup bar, `0px` gap between the two sections) so global `162,740`-address search and tier browsing form one cohesive **Canary Registry & Address Index** module while preserving all DOM IDs (`#address-lookup`, `#lookup-results`, `#registry-rows`, `#filters`, `#registry-search`).
   - **Fix `ETH-0` column wrap:** Enforce `.registry-table td:first-child, .tier-button { white-space: nowrap; }` and `min-width: 76px` on column 1 so `ETH-0`, `ETH-1`, `ETH-2` never break across lines.
   - Right-align `Count`, `Balance`, and `USD`; style expanded `.drawer-cell` with `background: var(--bg-subtle)` and `border-left: 3px solid var(--rule-heavy)` so paginated tier records read like a clean inset ledger.
3. **Control Index & Bitcoin Puzzle Speedometer:**
   - Apply the same horizontal-only hairline rule and `--font-mono` axis discipline to `#control-chart` (`Exposed vs. Hidden Control Index`), using `--sig-secure-bg` for the `0.5x - 2.0x` normal band, `--ink-primary` (`2px`) for the observed ratio line, and `--sig-danger-bar` dashed line for the `3.0x` break threshold.
   - Right-align `GPU-years`, `GPU cost`, and `Bounty` in `.puzzle-table`; widen `.difficulty svg` to `72px x 6px` using `--action-bg` (`#141619`) bars on `--bg-tint` tracks.

---

## 8. Implementation & Test Invariants

- **Zero literal em dashes (`U+2014`)** anywhere in `index.html`, `styles.css`, or `app.js` (verified by `tests/test_wallet_checker.py:60`). Use middle dots (`·`), colons, or standard hyphens/en-dashes.
- **Zero `HTML string insertion`** in `app.js` or `sw.js` (keep pure DOM constructors `el()`, `svg()`, `append()`).
- **Preserve all functional DOM IDs & ARIA contracts:** `#system-status`, `#tip`, `#stream-status`, `#header-action`, `#metric-btc-security`, `#metric-btc-exposed`, `#metric-value`, `#metric-value-sub`, `#metric-proof`, `#metric-proof-sub`, `#supply-map`, `#heatmap-modes`, `#heatmap-table`, `#exposure-snapshot`, `#exposure-methodology-notes`, `#history-modes`, `#history-readout`, `#supply-history`, `#history-legend`, `#history-summary`, `#wallet-check`, `#wallet-address`, `#wallet-live`, `#wallet-submit`, `#wallet-result`, `#wallet-notices`, `#wallet-clear`, `#simulate`, `#feed-rows`, `#address-lookup`, `#lookup-results`, `#filters`, `#registry-search`, `#registry-rows`, `#control-chart`, `#puzzle-rows`, `#alerts-dialog`, `#proof-dialog`.
- **Remove cleanly:** `#theme` button group in `index.html`, `:root[data-theme=...]` overrides in `styles.css`, and `themes` / `applyTheme` / `canary-theme` localStorage binding in `app.js`.
