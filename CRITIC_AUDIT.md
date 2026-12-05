# Crypto Canary audit | 2026-12-04

**44/44 unit and integration tests passed. Both JavaScript syntax checks passed.** The six supplied sources support the curated BTC total, the P11 reconciliation and the corrected exposure figure. The public residual Tier 7 listing still permits inference of withheld membership. This audit does not certify that privacy invariant.

## Registry reconciliation

All 15 registry file hashes matched the manifest. Independently aggregated the JSON and compressed JSONL records, joined addresses to the P11 CSV, then paginated all 160,740 publicly browsable BTC and ETH records through FastAPI TestClient. The index has 162,740 distinct entries including 2,000 withheld rows.

| Tier | Expected count from source / API count | Expected native balance / API balance | Result |
|---|---:|---:|---|
| BTC 0 | 7,996 / 7,996 | 6,228.28189702 BTC | PASS |
| BTC 1 | 29 / 29 | 91,362.11637527 BTC | PASS |
| BTC 2 | 11 / 11 | 458.16821652 BTC | PASS |
| BTC 3 | 21,915 / 21,915 | 1,095,752.49000000 BTC | PASS |
| BTC 4 | 2,656 / 2,656 | 870,943.87416721 BTC | PASS, 656 public rows |
| BTC 5 | 12,375 / 12,375 | 611,795.11112768 BTC | PASS |
| BTC 6 | 81 / 81 | 2,547.27839128 BTC | PASS |
| BTC 7 residual | 115,423 / 115,423 | 4,823,932.64360780 BTC | PASS |
| ETH-0 | 2,246 / 2,246 | 665,167.273938 ETH | PASS |
| ETH-1 | 2 / 2 | 285,000.201044 ETH | PASS |
| ETH-2 | 6 / 6 | 88,854.7328 ETH | Sum matches supplied target. Source limitation below. |

- **PASS, curated total.** Raw rows and status both give 45,063 records and 2,679,087.32017498 BTC. Of these, 7,157 have unknown balances. At $49,342.39/BTC the aggregate rounds to $132,192,571,396.13. Summing individually rounded source dollars gives $132,192,571,396.92. All curated tier and subtier aggregate valuations matched the manifest convention.
- **PASS, P11 overlap.** 115,423 residual + 36,319 distinct curated overlaps = 151,742 CSV addresses holding at least 1 BTC. **FIXED** indexed valuations now round decimal currency amounts half-up and value aggregate native units once. Residual Tier 7 USD is $238,024,365,834.63.
- **PASS, ETH.** The loss CSV has 2,833 lines of data, 2,248 distinct addresses and 947,446.174 ETH after first-entry deduplication. Checked all 124 audit rows at block 26,559,597. Rain Lohmus resolves to `0x2B6eD29A95753C3Ad948348e3e7b1A251080Ffb9`, 250,000.201044 ETH, nonce 0. Indexed WETH loss is 654.29 ETH and Beacon loss is 35,000 ETH. Their separate protocol balances are 2,303,095.96465 and 94,212,121.97383 ETH respectively.
- **PASS arithmetic only, ETH-2.** 83,017.2166 + 5,735.3424 + 101.8089 + 0.2069 + 0.0838 + 0.0742 = 88,854.7328 ETH. The six addresses are absent from the supplied live audit. The application embeds the balances and nonces. Independent RPC evidence for those six accounts was unavailable.
- **FIXED, dashboard KPIs.** 2,246 + 2 + 6 = 2,254 ETH rows. Status and the dashboard use 1,039,022.207782 ETH, displayed as 1.039M ETH with the full total available. Removed static KPI figures and the synthetic ETH-2 fallback. The registry tip is 978,792. The Tier 6 break-event count comes from stored, non-simulated events.

## Exposure and puzzles

| Check | Raw expectation | API result |
|---|---|---|
| Block 978,177 exposure | 7,222,274.84715729 minus 150 BTC | 7,222,124.84715729 BTC in components, 7,222,124.85 headline. PASS |
| Scheduled supply excluding Genesis | 20,119,256.25 BTC | 20,119,256.25 BTC. PASS |
| Census supply reference | 20,121,146 BTC at block 978,775 | Both reference fields exposed. The supplied census gives no same-height measurement supporting 20,118,987.5 BTC at block 978,177. |
| Secure / exposed | 12,897,131.40284271 BTC secure | 64.10% / 35.90%. PASS |
| Supply map | 20,119,256.25 BTC, 100% within 0.05 points | 20,119,256.25000000 BTC and 100.002%. FIXED a 0.01 BTC component-rounding excess. |
| Mechanisms | Structural 1,932,092.37539784 BTC, reuse 5,290,032.47175945 BTC | Both match. Single-key core is 5,284,566.96 BTC. PASS |
| YTD from first 2026 snapshot | Block 930,989 on Jan 5 to 978,177 on Nov 30 | +435,319 BTC and +1.91 percentage points. PASS |
| Address census | 58,574,646 funded estimate, 18,833,847 exposed, 151,742 exposed at least 1 BTC | All three match. Exposed address share is 32.15%. PASS |

**History, FIXED.** All 75 heights and dates increase strictly. Recomputed every scheduled subsidy, corrected exposure, secure balance, exposed address count and percentage. Block 100,000 is dated 2010-12-29 with 5,000,000 BTC scheduled and 3,381,119.88 BTC exposed. Nine milestone dates use historical anchors and 66 dates use snapshot timestamps. All 75 secure/exposed pairs now sum to 100.00%, and all 75 structural/reuse pairs sum to exposed percentage. Previously 19 mechanism pairs differed by 0.01 points. Reuse takes the displayed rounding remainder, including 26.30% at the latest checkpoint.

**Heatmaps, PASS.** Compared each of seven wealth and seven script buckets to integer census satoshis and counts, and each script count to the CSV. Both raw sums equal 7,222,274.84715729 BTC. The only adjustments are 150 BTC in the under-1 wealth bucket and 150 BTC in P2PK in the separate script breakdown. Both adjusted sums equal 7,222,124.84715729 BTC. The API now includes raw satoshis alongside adjusted BTC.

**Puzzle ladder, PASS.** All seven addresses, bit lengths, exposure flags and available balances match the Tier 6 source. The local puzzle corpus marks #135 solved. The registry has null balances for #71 and #135. Bounties for #140 through #160 in five-bit steps are 14.00002880, 14.50000600, 15.00001600, 15.50011600 and 16.00123082 BTC. Modeled GPU-years are 468.75, 2,651.65, 15,000, 84,852.81 and 480,000. The unrounded multiplier is 2^2.5, approximately 5.65685. Cost arithmetic uses $3,000 per GPU-year. The #135 reference calculation gives 83.33 GPU-years. These cost and hardware figures are modeling assumptions.

## Integration and privacy

- **FIXED, wallet checker.** The UI discarded successful responses because it read `verdict`. Verified rendering of `safety_status`, indexed exposure, public-key flag, provider, balance and spend count. The checked live option names both recipients and the purpose. Submission sends the chain-specific provider string, unchecked submissions and samples stay local, and the local result offers a provider-labeled one-click retry. Connected-wallet confirmation names the destination. Exercised BTC and ETH local, approved, denied, failure and retry paths with mocked transports. No provider received an audit request.
- **FIXED, wallet accuracy and storage.** Aligned address-format checks, classified positive sub-micro-ETH balances from exact wei, and preserved documented exposure when a provider reports zero spends. Wallet lookups now use exact address searches on a read-only SQLite connection. Both database data versions stayed unchanged for local and approved checks. Alert database permissions are owner-only. Cross-origin browser mutations are rejected.
- **PASS for direct redaction. OPEN for inference.** No withheld address appeared in the paginated tier records. All 2,000 withheld addresses also occur in public P11. Exact lookup returned only generic P11 fields for those 2,000 supplied inputs, and local wallet checks exposed no private membership. Tagged private events omit addresses, transaction IDs, fingerprints and oracle payloads in both HTTP and SSE. Their public IDs are now keyed pseudonyms. The complete public *residual* list still depends on private membership. Guaranteeing non-inference requires changing that listing/search contract. A public P11 view independent of membership can coexist with the residual KPI.
- **PASS, API integration.** Checked routes and payloads for status, exposure, tiers, lookup, puzzles, control index, events, SSE, simulations, oracle verification, alert profile/preferences, VAPID key, push subscribe/remove/test and wallet checks. Six seeded backtests (19,701, 3,900, 5,908, 20, 2,000 and 909 BTC) verified under the local oracle key. They are historical fixtures. The six supplied files do not independently document every backtest. Five simulation paths passed. Notification transport was mocked. Test alerts now work with webhook-only or ntfy-only settings and identify the configured recipients before sending.
- **FIXED, presentation.** Methodology entries render the API summary once per entry. Historical month-only events display month precision, unknown blocks are labeled, and the control series is labeled as a reference. A local JS DOM harness exercised status, tables, lookup, pagination, oracle verification, theme selection and wallet submissions using TestClient payloads. Headless Chrome exited before rendering, so there is no visual browser sign-off. Static palette checks found minimum text contrast of 4.70 (Swiss), 5.19 (Desk), 5.14 (Broadsheet) and 5.29 (Slate) across the tested pairs after two contrast fixes. CSS variables resolve and SVG series use theme colors.
- **PASS, source scans.** No billing module, active payment routes, Stripe references, literal em dashes in backend/frontend/report, or `HTML string insertion` in either frontend script. Legacy event migration still reads obsolete lock fields to remove them when opening old databases.

## Operational scope

The app reads snapshots at startup. Browser polling and SSE refresh the dashboard. This repository includes no live Bitcoin mempool/ZMQ ingestion daemon or scheduled upstream data refresh. The 12 quarterly control points from 2024 Q1 to 2026 Q4 are model inputs, with a final ratio of 1.04, a reference band of 0.5 to 2 and a threshold of 3. Each ratio matched exposed rate divided by hidden rate. A full age-matched UTXO indexer is still required for observations.
