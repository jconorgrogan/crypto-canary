# Crypto Canary Web v2 — Global Exposure, Multi-Tier SQLite DB & Lost-ETH Contract

## Purpose
Upgrade `/Users/computer/crypto-canary-web` into the de facto global tracker for Bitcoin & Ethereum quantum exposure + working multi-tier SQLite canary database (from Tier 0 physics/burns all the way down to Tier 7 any non-quantum-secure exposed BTC address, plus real `Lost-ETH` tiers).

## Ground-Truth Data Sources on Disk
1. `/Users/computer/btc-quantum-canaries/registry/` (v2.0 manifest + Tiers 0 through 6: `45,063` records, `2,679,087.32017498 BTC`)
2. `/Users/computer/btc-quantum-exec-analysis/data/p11_risq_addresses_ge1btc_2026-12-04.csv` (`151,742` non-quantum-secure exposed BTC addresses `>=1 BTC` -> lowest BTC tier `Tier 7`)
3. `/Users/computer/btc-quantum-exec-analysis/data/p11_risq_metrics_2026-12-04.json` (`75` historical block checkpoints from Block `100,000` to Block `978,177`)
4. `/Users/computer/btc-quantum-exec-analysis/data/bitcoin_address_census.json` (wealth-tier & script-type quantum exposure census across `58.57M` funded BTC addresses / `18.83M` exposed)
5. `/Users/computer/btc-quantum-exec-analysis/data/lost-eth-repo/Lost Eth.csv` (`2,248` unique Lost-ETH addresses, `947,446.17 ETH` CSV snapshot; `912,296.82 ETH` README excluding text-formatted `35,000 ETH` Beacon Deposit row; fix row-3 Rain Lohmus 38-hex typo -> live-verified `0x2B6eD29A95753C3Ad948348e3e7b1A251080Ffb9`, `250,000.2010 ETH`, `nonce=0`, block `26,559,525`; ETH/USD ref `1511.39`).

## Real SQLite Multi-Tier Database (`data/canary_index.db` or tables inside `data/canary.db`)
Create an indexed SQLite table `canary_addresses` (built deterministically on startup if empty or stale via source fingerprint, <3 seconds ingest with `executemany` inside a single transaction!):
- Columns: `address TEXT PRIMARY KEY`, `address_lower TEXT NOT NULL`, `chain TEXT NOT NULL` (`'BTC'`|`'ETH'`), `tier TEXT NOT NULL` (`'0'`..`'7'`, `'ETH-0'`, `'ETH-1'`), `subtier TEXT NOT NULL`, `label TEXT`, `script_type TEXT`, `exposure_class TEXT`, `balance_native REAL`, `balance_usd REAL`, `status TEXT`, `is_private INTEGER NOT NULL DEFAULT 0`, `source TEXT`, `notes TEXT`
- Indexes: `idx_canary_addr_lower(address_lower)`, `idx_canary_tier(tier, is_private, balance_native DESC)`, `idx_canary_chain(chain, tier)`
- **Precedence rule on BTC overlap:** Curated Tiers `0`–`6` ALWAYS win over `Tier 7` (P11 `>=1 BTC` general exposed list). So if an address is in Tier `3` (Patoshi) or Tier `4B` (private stealth ladder), it keeps its higher tier (and `is_private=1` for `4B`!). Remaining P11 `>=1 BTC` addresses not in Tiers `0`–`6` are inserted as `tier='7'`, `subtier='7A'`, `exposure_class='EXPOSED_NON_QUANTUM_SAFE'`.
- **STRICT OPSEC RULE:** Rows with `is_private=1` (Tier `4B`) MUST NEVER be returned by `/api/tiers/*` OR `/api/lookup` for `free` or `pro` viewers (if a `free`/`pro` viewer queries an exact `4B` address on `/api/lookup`, treat it strictly as a generic `Tier 7` non-quantum-secure exposed BTC address if it's in P11 `>=1 BTC`, or not found — NEVER leak its `4B` stealth-ladder membership!). Only `desk` and `enterprise` viewers see `4B` private records.

## Exact Tier Taxonomy (Returned in `GET /api/status` -> `tiers` + `GET /api/tiers/{tier}`)
- `0`: Physics & Hash Burns (`0A`, `0B`, `0C`, `7,996` records, `6,228.28 BTC`)
- `1`: Confirmed Lost & Stolen (`1A` 3 live exposed, `1B` 24 hash-protected, `1C` 2 stolen/defunct, `29` records, `91,362.12 BTC`)
- `2`: Satoshi Canonical Blocks 0-10 (`2A`, `11` records, `458.17 BTC`)
- `3`: Patoshi Unmoved Coinbases (`3A`, `3B`, `21,915` records, `1,095,752.49 BTC`)
- `4`: Dormant Whales, Seized, Casascius & Private Stealth (`4A`, `4B [redacted]`, `4C`, `4D`, `4P`, `2,656` records, `870,943.87 BTC`)
- `5`: Non-Patoshi Early P2PK (`5A`, `12,375` records, `611,795.11 BTC`)
- `6`: Math Proof Canaries (`6A` NUMS Taproot, `6B` Bitcoin Puzzles, `81` records, `2,547.28 BTC`)
- `7`: **General Non-Quantum-Secure Exposed BTC (Lowest Tier)** (`7A` indexed `>=1 BTC` residual P11 rows not already in Tiers 0-6, PLUS census metadata: `151,742` total `>=1 BTC` exposed, `18,833,847` total exposed BTC addresses globally, `7,222,124.85 BTC` corrected global exposed supply!)
- `ETH-0`: **Lost-ETH Burns, Frozen Contracts & Typos** (`2,246` unique addresses from `Lost Eth.csv`: `7` burns `26,814.16 ETH`, `185` Parity/Buggy/wETH contracts `599,876.93 ETH`, `2,054` typos `35,755.08 ETH`; note PrimeTrust `23,777.73 ETH` verified live as contract at block `26,559,525`)
- `ETH-1`: **Lost-ETH Key Losses** (`2` canonical cases: Rain Lohmus `0x2B6eD29A95753C3Ad948348e3e7b1A251080Ffb9` `250,000.2010 ETH` live-verified `nonce=0` at block `26,559,525` [CSV 38-hex typo corrected], plus `35,000 ETH` StakeHound/Celsius/Fireblocks lost validator keys noted at Beacon Deposit Contract)

## New Endpoints

### 1. `GET /api/exposure`
Returns complete global Bitcoin quantum-security data for the Heatmap and `% Secure Over Time` chart:
```json
{
  "snapshot_block": 978177,
  "snapshot_utc": "2026-11-30T10:23:46.344Z",
  "circulating_supply_btc": 20118987.5,
  "btc_usd_reference": 49342.39,
  "correction_note": "Adjusted by -150 BTC for Genesis (50 BTC) and BIP-30 duplicate coinbases (100 BTC).",
  "global_summary": {
    "secure_btc": 12896862.65,
    "secure_pct": 64.10,
    "exposed_btc": 7222124.85,
    "exposed_pct": 35.90,
    "exposed_single_key_core_btc": 5284616.96,
    "exposed_single_key_core_pct": 26.27,
    "exposed_reuse_btc": 5290032.47,
    "exposed_reuse_pct": 26.29,
    "exposed_structural_btc": 1932092.38,
    "exposed_structural_pct": 9.60,
    "total_funded_addresses_est": 58574646,
    "exposed_addresses_total": 18833847,
    "exposed_addresses_ge1btc": 151742,
    "exposed_addresses_pct": 32.15,
    "ytd_delta_exposed_btc": 435319.0,
    "ytd_delta_exposed_pp": 1.91
  },
  "supply_map": [
    { "id": "secure_unexposed", "label": "Quantum-Safe (Unexposed Hash)", "category": "secure", "btc": 12896862.65, "pct": 64.10, "mechanism": "Hash-locked until first spend", "risk": "SAFE" },
    { "id": "p2wpkh_reuse", "label": "P2WPKH Reuse", "category": "reuse", "btc": 2194785.21, "pct": 10.91, "mechanism": "Operational reuse", "risk": "HIGH" },
    { "id": "p2pk", "label": "P2PK (Satoshi / Early)", "category": "structural", "btc": 1714776.98, "pct": 8.52, "mechanism": "Structural pubkey in script", "risk": "CRITICAL" },
    { "id": "p2pkh_reuse", "label": "P2PKH Reuse", "category": "reuse", "btc": 1158098.91, "pct": 5.76, "mechanism": "Operational reuse", "risk": "HIGH" },
    { "id": "p2sh_reuse", "label": "P2SH Reuse", "category": "reuse", "btc": 1144234.10, "pct": 5.69, "mechanism": "Operational reuse (often multisig)", "risk": "MEDIUM" },
    { "id": "p2wsh_reuse", "label": "P2WSH Reuse", "category": "reuse", "btc": 792914.26, "pct": 3.94, "mechanism": "Operational reuse (often multisig)", "risk": "MEDIUM" },
    { "id": "p2tr", "label": "P2TR Taproot", "category": "structural", "btc": 216905.87, "pct": 1.08, "mechanism": "Structural tweaked x-only pubkey", "risk": "HIGH" },
    { "id": "p2ms", "label": "Bare Multisig (P2MS)", "category": "structural", "btc": 409.53, "pct": 0.002, "mechanism": "Structural pubkeys in script", "risk": "MEDIUM" }
  ],
  "wealth_heatmap": [
    {
      "tier_btc": ">=100,000",
      "exposed_addresses": 4,
      "network_addresses_est": 4,
      "exposed_addr_pct": 100.0,
      "secure_addr_pct": 0.0,
      "exposed_btc": 711336.06,
      "share_of_exposed_btc_pct": 9.85,
      "risk_level": "CRITICAL"
    }
  ],
  "script_heatmap": [
    {
      "script_type": "P2PK",
      "mechanism": "Structural",
      "exposed_btc": 1714776.98,
      "supply_pct": 8.52,
      "ge1_addresses": 36001,
      "risk_level": "CRITICAL"
    }
  ],
  "history": [
    {
      "block_height": 100000,
      "date_est": "2010-12-29",
      "circulating_btc": 5000000.0,
      "exposed_btc": 3381219.88,
      "secure_btc": 1618780.12,
      "secure_pct": 32.38,
      "exposed_pct": 67.62,
      "structural_pct": 52.84,
      "reuse_pct": 14.78,
      "exposed_addresses": 53345
    }
  ]
}
```
Note on `history`: compute exact `circulating_btc` from Bitcoin's deterministic halving subsidy schedule at each of the `75` block heights in `p11_risq_metrics_2026-12-04.json` (blocks `0..209999`: `50`, `210000..419999`: `25`, `420000..629999`: `12.5`, `630000..839999`: `6.25`, `840000+`: `3.125`, minus `50` Genesis unspendable; subtract `150` from P11 `total_btc` for blocks `>=91880`, or `50` for blocks `<91880` to remove Genesis+BIP-30 bookkeeping duplicates). Use exact timestamp for blocks with real 2025/2026 weekly snapshots or deterministic era date from block height for historical pre-2025 blocks (`100000..880000`), and explicitly tag `date_basis: "snapshot" | "halving_interpolated"`!

### 2. `GET /api/lookup?q=<query>&chain=<optional BTC|ETH>&limit=<default 25>`
- Searches indexed SQLite `canary_addresses` by exact address (case-insensitive), prefix (`q%`), or label match!
- Returns `{"query": q, "total_indexed": int, "matches": [...], "note": str}`.
- STRICT OPSEC: If viewer is `free` or `pro` and searches an address in Tier `4B` (`is_private=1`), NEVER return `tier='4'`/`subtier='4B'`. Instead, if that address is in P11 `>=1 BTC` (`also_in_p11=1`), return it strictly as `tier='7'`, `subtier='7A'`, `label='Non-Quantum-Secure Exposed BTC (>=1 BTC)'`; otherwise omit it!

### 3. `GET /api/tiers/{tier}` (Updated)
- Now queries the real SQLite `canary_addresses` table directly (supports `tier` in `0..7`, `ETH-0`, `ETH-1`, and subtiers `0A`, `1A`, `4B`, `6A`, `6B`, `7A`, etc., plus pagination `limit` & `offset` and search `q`)!
- Keeps `4B` strictly redacted (`redacted: true`, `items: []`) for `free`/`pro` viewers.
