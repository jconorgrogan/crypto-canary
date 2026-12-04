# Astra | Crypto Canary

**Choose Swiss Paper and rebuild it as a light, ruled ledger.** White supports thin rules and dark figures without the Desk and Slate themes’ luminous controls or Broadsheet’s heavy title hierarchy. Set a single canary-yellow tab into the wordmark’s left edge. Use color elsewhere for data and actions.

## What the five views reveal

| View | What costs attention |
| --- | --- |
| Swiss Paper | The theme selector takes more header space than the system verdict. A promotional “Free Real-Time” occupies a quarter of the KPI band. The composition legend wraps Structural onto its own line. Long labels and exact BTC amounts bury the three percentages the bar is meant to compare. |
| Bloomberg Desk | More of the feed fits on screen, but monospace headings, controls and figures have nearly identical texture. Amber marks both an ordinary submit action and exposure by reuse. The selected theme gets the strongest outline on the page. |
| Editorial Broadsheet | The serif titles and black top rules give the page character. Repeating that treatment on every panel makes the wallet form as prominent as the security trend. The cream field also competes with the heatmap’s pale risk tints. |
| Clinical Slate | Rounded frames surround panels, mode buttons and the readout inside the chart panel. Padding pushes the wallet consent toward the fold. Cyan draws the eye to the selected skin and submit button before the data. |
| Wallet result | “Result ready,” the verdict badge and Public Key Status repeat the finding. “What This Means” and “Your Practical Options” introduce more boxes. Two live-check buttons name the same provider, while the decisive qualification, “Local registry,” sits in the last telemetry column. |

## Visual system

| Role | Exact specification |
| --- | --- |
| Surfaces and rules | Ground `#F5F7F5`, surface `#FFFFFF`, selected row `#EEF2EF`, decorative hairline `#D5DEDA`, interactive boundary `#73837E`. |
| Ink and signals | Primary `#182725`, secondary `#495B58`, safe `#116657`, warning/reuse `#895211`, danger/structural `#A33B32`, action/focus `#244F75`. Use `#E1B83C` only for the 4 × 18 px masthead tab. |
| Type | Use local `system-ui, sans-serif` for reading and `ui-monospace, SFMono-Regular, Consolas, monospace` for measures, dates, tiers and addresses. Use tabular lining figures. Sizes below are font size/line height in px. |
| Hierarchy | Wordmark 14/20, 750, +0.08em. Section titles 17/24, 650, −0.015em. KPI values 28/32, 600, −0.035em. Body and controls 14/20, 400 and 600. Tables 13/18, 400. Headers, axes and metadata 12/16, 500. Use sentence case and zero tracking outside the wordmark, titles and KPIs. |

## Layout and behavior

**Masthead and metrics.** Use one 48 px sticky masthead. Group wordmark and system verdict at left, registry tip, stream state and Alerts at right. Keep connection status separate from the security verdict. Align header and body to a 1440 px maximum canvas with 32 px side padding. Replace four KPI boxes with one three-column band and a bottom rule. Lead with secure BTC share, then monitored BTC and ETH on separate unit-bearing spans, then active proof canaries with recorded breaks beneath. Keep indexed count under monitored holdings.

**Exposure by tier.** Align the two analytics sections at the top with a 52:48 split and 24 px gap. Under a 10 px supply bar, use three equal columns labeled “Unexposed 64.10%”, “Reuse 26.30%” and “Structural 9.60%”. Put exact BTC below each label. On narrow screens stack the three captions as label/value rows. Keep full script definitions and the accounting correction in Methodology. Show “Exposure snapshot #978,177” there to distinguish it from registry tip #978,792.

**Heatmap table.** Keep Wealth tiers and Script types as plain buttons with a 2 px active underline. In wealth mode label the first percentages “Addresses exposed” and “Addresses secure” to distinguish them from the supply-weighted bar. Align tier names left and numeric headers and values right. Tint only the exposed-percentage cell and keep its number in primary ink. Preserve the exposed/total count and share-of-exposed-BTC denominators.

**Supply history.** The six-field strip leaves its left half empty. The legend, two rows of x-axis ticks and bottom summary make the reader identify the series three times. Reclaim that space for a 220 px plot with year ticks, horizontal quarter-scale rules and an 8% to 0% safe-color fill under the solid secure line. Keep exposed dashed. Reserve 124 px on the right for endpoint labels such as “Secure 64.10%”. Separate colliding labels by 16 px with short leader lines. At plot-container widths below 480 px, place the two labeled endpoints directly below the plot. Keep only the YTD change in the footer and label it “Exposed YTD” with BTC and percentage points.

On hover, focus or tap, show one compact readout at the selected checkpoint with date, block, the two visible series values, exposed BTC and address count. Keep estimated dates marked. Use Reuse and Structural values in mechanisms mode and omit the secure fill there. Preserve the zoom view’s labeled scale, gaps for missing observations and slider keyboard controls. Keep the readout inside the panel and clear of the selected point. Escape dismisses it.

**Wallet safety check.** Give the address field a visible “Public BTC or ETH address” label and one primary submit. Put Examples and Connect wallet in compact native disclosures containing the existing choices. Start with the Crypto Canary registry check. Uncheck `#wallet-live` by default. Its label should explain that a live check sends the address to mempool.space (BTC) or ethereum.publicnode.com (ETH) for balance and activity. Keep sample checks registry-only and retain connected-wallet confirmation. In results, put verdict and verification source on one line, then the explanation and a flat facts list. Preserve “Unknown” for missing balance or activity. Collapse guidance under “Practical options”, keep the seed-phrase warning visible and use the form’s single submit for a subsequent live check.

**Live triage and registry.** Use 32 px minimum rows, one horizontal separator and no boxed fingerprint tags. Align amount, P(break), count, balance and USD with their headers on the right. Keep currency units attached to values. Let fingerprint text and classification wrap. Give tier cells 9ch minimum and apply `white-space: nowrap` to the tier button and feed tier so `ETH-0` stays with its chevron. Use text verdicts, retain the Simulated label, and underline the proof action. Keep filters and search above the registry and preserve focus on its expanded row.

## One-pass implementation checklist

- **index.html**. Remove `data-theme` and `#theme`, set the color scheme to light, delete the static feed KPI and simplify the section headings. Move `#history-readout` beside the chart in a positioned wrapper, remove `#history-legend`, and regroup the existing wallet controls under their current IDs.
- **styles.css**. Replace the theme overrides and switcher rules with one token block. Reuse the existing grid, panels and table wrappers. Use 1 px section rules, 3 px control radii and flat section surfaces. Stack analytics below 1100 px. At 620 px, use 16 px gutters, allow masthead groups and KPIs to reflow, and scroll wide tables within their own regions.
- **app.js**. Remove `themes`, `applyTheme`, the theme binding and theme URL/storage initialization. Keep `bindModes` for analytics and the storage helpers for push. Update `renderSupply`, `renderHeatmap`, `renderHistory` and `renderHistorySummary` in place. In `renderWalletCheck`, remove the generated second live button and duplicate visible completion line. Preserve status announcements, errors and cancellation. Use the existing SVG and ResizeObserver.
- **Acceptance**. Secondary ink on white is 7.19:1. All specified text colors exceed 4.5:1 on the ground, surface and selected row. White on the action fill is 8.57:1. Interactive boundaries exceed 3:1 on all three surfaces. Use a 2 px offset focus ring, text plus line patterns, and minimum 24 × 24 px action targets. Check keyboard inspection, focus visibility below the sticky header, both heatmap modes, all three chart modes and wallet local/live/error states at 1440 px and 320 CSS px. At 320 px, contain horizontal scrolling within the tables.
