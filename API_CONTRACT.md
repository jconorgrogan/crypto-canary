# Crypto Canary Web: Shared Architecture & API Contract

## Design & Product Mandate
- **Visual style:** Clean, restrained, minimal prose, high information density (Swiss/financial terminal aesthetic). Light mode default (`#FAFAFA` page, `#FFFFFF` panels, `1px solid #E4E4E7` borders, `#111315` ink, tabular monospace numbers), optional quiet dark toggle. Zero hero fluff, zero hype copy, zero emojis, zero em dashes.
- **Core wedge:** Give the raw movement alarm + 30-minute status snapshot away for **Free**. Charge for **real-time push notifications, mempool alerts, and instant Verdict (`P(break)` vs `P(owner)` + spend fingerprints)** (Pro `$29/mo`), **Desk streams + private Tier 4B stealth ladder** (`$799/mo`), and **Enterprise signed Ed25519 Oracle feeds** (`Custom`).
- **OpSec rule:** Public / Free / Pro responses MUST NEVER expose individual Tier `4B` stealth-ladder addresses (only aggregate counts/BTC + `redacted: true`). Only `desk` and `enterprise` tokens may view private `4B` entries.

## Runtime & Environment
- Python runtime: `/Users/computer/miniconda3/bin/python3` (`fastapi`, `uvicorn`, `pywebpush`, `cryptography`, `aiohttp`, stdlib `sqlite3`). Zero extra packages required.
- Registry source dir: env `CANARY_REGISTRY_DIR` defaulting to `/Users/computer/btc-quantum-canaries/registry`.
- App data dir: `data/` (SQLite `data/canary.db`, auto-generated VAPID + Ed25519 keys `data/keys.json`).
- Stripe env vars (optional): `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`, `STRIPE_PRICE_PRO`, `STRIPE_PRICE_DESK`. When unset, billing operates in explicit `sandbox` mode so subscriptions + real-time push notifications work end-to-end immediately on `localhost`.

## Module Boundaries (Strict Disjoint Ownership)

### Module A (`backend/config.py`, `backend/registry_loader.py`, `backend/verdict_engine.py`, `backend/seed_events.py`)
1. `backend/config.py`:
   - `Settings` dataclass / object (`registry_dir`, `data_dir`, `db_path`, `keys_path`, `free_delay_seconds=1800`, `stripe_secret_key`, `stripe_webhook_secret`, `stripe_price_pro`, `stripe_price_desk`, `vapid_subject="mailto:alerts@cryptocanary.local"`, `billing_mode` -> `"stripe"` if `STRIPE_SECRET_KEY` set else `"sandbox"`).
   - `load_or_create_keys(keys_path)` -> returns dict with:
     - `vapid_private_pem` (PEM string, ECDSA P-256)
     - `vapid_public_b64url` (uncompressed 65-byte EC point `0x04||X||Y`, base64url without padding, ready for browser `PushManager.subscribe`)
     - `oracle_private_pem` (Ed25519 PEM string)
     - `oracle_public_b64` (raw 32-byte Ed25519 pubkey, base64)
     - `oracle_key_id` (first 16 hex chars of SHA-256 of raw Ed25519 pubkey)

2. `backend/registry_loader.py`:
   - `RegistryStore(registry_dir: Path)`:
     - Loads `manifest.json` and tier JSON files (`tier0_physics_burns.json`, `tier1_confirmed_lost.json`, `tier2_satoshi_canonical.json`, `tier4_dormant_singlesig.json`, `tier6_math_canaries.json`, plus `.summary.json` files).
     - `get_summary() -> dict`:
       ```json
       {
         "status": "ALL_CLEAR",
         "tip_height": 978792,
         "btc_usd_reference": 49342.39,
         "total_records": 45063,
         "total_btc": 2679087.32017498,
         "total_usd": 132192571396.13,
         "proof_canaries_count": 81,
         "control_ratio": { "current": 1.04, "band_low": 0.5, "band_high": 2.0, "status": "NORMAL" },
         "manifest_schema_version": 2,
         "eth_watch": {
           "label": "Lost-ETH (EOA & Burns)",
           "status": "READY_FOR_IMPORT",
           "exposed_eoa_rule": "Any EOA with >=1 outgoing tx exposes secp256k1 pubkey",
           "tracked_burns": 4,
           "sample_addresses": [ ... ]
         },
         "tiers": [
           {
             "tier": "0",
             "label": "Physics & Hash Burns",
             "proof_strength": "PROVEN_IMPOSSIBLE",
             "exposure_class": "NONE_OR_HASH_LOCKED",
             "count": 7996,
             "btc": 6228.28189702,
             "usd": 307318314.39,
             "status": "INTACT",
             "redacted": false,
             "subtiers": [ ... ]
           }
         ]
       }
       ```
     - `get_tier_records(tier: str, include_private: bool = False, limit: int = 50, q: str = "") -> dict`:
       - Returns `{"tier": tier, "redacted": bool, "total": int, "items": [ ... ]}`.
       - Every item: `{"id", "tier", "subtier", "label", "address", "script_type", "exposure", "btc", "usd", "status", "source", "notes"}`.
       - For `subtier == "4B"` (stealth ladder): if `not include_private`, return `redacted: true`, `items: []`, `note: "Private anti-evasion cohort (Desk / Enterprise only)"`. If `include_private`, return up to `limit` records from `tier4_stealth_ladder.jsonl.gz`.
     - `get_puzzle_ladder() -> list[dict]`:
       - Exact Bitcoin Puzzle speedometer rows (`#71`, `#135` [SOLVED], `#140`, `#145`, `#150`, `#155`, `#160`) with `number`, `bits`, `address`, `pubkey_exposed`, `bounty_btc`, `classical_gpu_years`, `est_gpu_cost_usd`, `status` (`SOLVED` or `INTACT`), `signal_note`.
     - `get_control_index() -> dict`:
       - Quarterly / rolling Exposed-vs-Hidden same-age cohort wake-up ratio series (2024 Q1 through 2026 Q4) showing `period`, `exposed_rate_bps`, `hidden_rate_bps`, `ratio`, plus `band_low: 0.5`, `band_high: 2.0`, `alert_threshold: 3.0`, `current_ratio: 1.04`, `methodology`.

3. `backend/verdict_engine.py`:
   - `score_event(payload: dict, keys: dict) -> dict`:
     - Inputs: `tier` (`"0A"`, `"1A"`, `"1B"`, `"1C"`, `"2A"`, `"3A"`, `"4A"`, `"4B"`, `"4C"`, `"4P"`, `"5A"`, `"6A"`, `"6B"`, `"ETH"`), `btc_amount`, `chain` (`"BTC"` | `"ETH"`), `block_height` (int or None for mempool), `txid`, `address`, `label`, `fingerprints` (dict of booleans/strings: `taproot_key_path`, `taproot_script_path`, `patoshi_overlap`, `ny_lawsuit_overlap`, `doj_notice`, `mixed_unrelated_owners`, `size_order_sweep`, `skipped_test_send`, `modern_sweep_on_2010`, `puzzle_single_solve`, `puzzle_mass_move`, `p2wsh_consolidation`, `rbf_key_snipe`, `pubkey_exposed_at_rest`).
     - Deterministic Bayesian/rule odds scoring -> outputs:
       - `verdict`: `"OWNER"` | `"CUSTODY"` | `"CREATOR"` | `"WATCH"` | `"HIGH"` | `"BREAK"`
       - `severity`: `"INFO"` | `"WATCH"` | `"HIGH"` | `"CODE_BLACK"`
       - `p_break`: float in `[0.0001, 0.9999]`
       - `p_owner`: float `round(1.0 - p_break, 4)`
       - `reason_short`: concise <=120-char factual summary (no hype, no em dashes)
       - `fingerprint_tags`: list[str] (short badges, e.g. `["0/15 Patoshi", "NY Suit Match", "P2WSH Target"]`)
       - `oracle`: `{"key_id", "algorithm": "Ed25519", "payload_sha256", "signature_b64", "signed_at"}`
   - `verify_oracle_envelope(event: dict, public_key_b64: str) -> bool`

4. `backend/seed_events.py`:
   - `build_seed_events(keys: dict) -> list[dict]`: returns 6 verified historical + Dec 4, 2026 events scored via `score_event` (all verified `OWNER` or `CUSTODY` backtests):
     1. Dec 4, 2026 (`#978,787`): Tier `6A` NUMS Taproot vaults (`19,701 BTC` rotation, `SCRIPT_PATH` witness -> `CUSTODY`, `p_break <= 0.005`)
     2. Dec 4, 2026 (`#978,770-774`): Tier `5A` Non-Patoshi `P2PK` wave (`3,900 BTC`, `0/15 Patoshi`, NY `153119/2026` overlap -> `OWNER`, `p_break <= 0.01`)
     3. Jul 2026: 2017 Dormant Cohort (`5,908 BTC`, hidden-key P2PKH wake-up -> `OWNER`)
     4. May 2026: 2010 Era Wallet (`20 BTC`, single-owner test-send then sweep -> `OWNER`)
     5. Jan 2026: 2010 Era Cluster (`2,000 BTC`, SegWit consolidation -> `OWNER`)
     6. Jan 19, 2026: 13.2y Dormant Whale (`909 BTC`, single owner -> `OWNER`)

### Module B (`backend/db.py`, `backend/billing.py`, `backend/push_service.py`, `backend/app.py`)
Must import `backend.config`, `backend.registry_loader`, `backend.verdict_engine`, `backend.seed_events` cleanly.
**REST & SSE Endpoints (Exact Contract for Frontend):**
- `GET /` -> serves `frontend/index.html`
- `GET /sw.js` -> serves `frontend/sw.js` with `Content-Type: application/javascript` and `Service-Worker-Allowed: /`
- `GET /static/{path}` -> serves `frontend/styles.css`, `frontend/app.js`
- `GET /api/health` -> `{"ok": true, "billing_mode": "sandbox"|"stripe", "tip_height": 978792}`
- `GET /api/status` -> full summary from `RegistryStore.get_summary()` PLUS:
  - `server_time_utc`, `next_free_snapshot_utc`, `seconds_to_next_snapshot`
  - `billing_mode`, `vapid_public_key`
  - `oracle_key_id`, `oracle_public_key_b64`
  - `viewer_plan` (`"free"` | `"pro"` | `"desk"` | `"enterprise"` based on optional `X-API-Key` header or `cc_token` cookie)
- `GET /api/tiers/{tier}` -> `RegistryStore.get_tier_records(...)` (`include_private` true ONLY for `desk`/`enterprise`)
- `GET /api/puzzles` -> `{"items": RegistryStore.get_puzzle_ladder()}`
- `GET /api/control-index` -> `RegistryStore.get_control_index()`
- `GET /api/events` -> list of recent triage events. **CRITICAL FREE-VS-PAID GATE:**
  - Every event has `created_at_ts` (epoch seconds) and `verdict_unlock_at_ts = created_at_ts + 1800` (seed historical events are already unlocked).
  - If viewer is `free` AND `now < verdict_unlock_at_ts`: return the raw **alarm** (`id`, `created_at`, `chain`, `tier`, `btc_amount`, `address`, `label`, `block_height`, `txid`, `alarm_only: true`, `verdict_locked: true`, `unlock_in_seconds: int`) with `verdict: "DELAYED_30M"`, `p_break: null`, `p_owner: null`, `fingerprint_tags: []`, `reason_short: "Verdict unlocks in 30m on Free. Pro gets instant verdict + push."`, `oracle: null`.
  - If viewer is `pro` / `desk` / `enterprise` (or `now >= verdict_unlock_at_ts`): return the full event with `verdict_locked: false`, `verdict`, `p_break`, `p_owner`, `fingerprint_tags`, `reason_short`, `oracle`.
- `GET /api/plans` -> 4 plans (`free` `$0`, `pro` `$29/mo`, `desk` `$799/mo`, `enterprise` `Custom`) with exact features and `billing_mode`.
- `POST /api/subscribe/checkout` -> body `{"email": str, "plan": "pro"|"desk", "min_severity": "INFO"|"WATCH"|"HIGH"|"CODE_BLACK", "webhook_url": str|null}`:
  - In `stripe` mode: creates real Stripe Checkout Session, returns `{"mode": "stripe", "checkout_url": "..."}`.
  - In `sandbox` mode: creates active subscriber in SQLite immediately, sets HttpOnly `cc_token` cookie AND returns `{"mode": "sandbox", "token": "...", "subscriber": {...}}`.
- `POST /api/subscribe/webhook/stripe` -> verifies `Stripe-Signature` HMAC-SHA256 when `STRIPE_WEBHOOK_SECRET` set, activates/updates subscription.
- `GET /api/me` -> returns current viewer subscription status (`authenticated`, `email`, `plan`, `min_severity`, `webhook_url`, `push_devices_count`, `token_preview`, `billing_mode`).
- `POST /api/me/preferences` -> updates `min_severity`, `webhook_url`, or `plan` (sandbox downgrade/cancel -> `"free"`).
- `POST /api/me/logout` -> clears cookie.
- `GET /api/push/vapid-public-key` -> `{"public_key": "..."}`
- `POST /api/push/subscribe` -> requires paid plan (`pro`/`desk`/`enterprise`); body `{"endpoint": str, "keys": {"p256dh": str, "auth": str}, "user_agent": str|null}`; stores PushSubscription in SQLite, returns `{"ok": true, "id": int, "push_devices_count": int}`.
- `DELETE /api/push/subscribe` -> removes subscription by endpoint (or all for current subscriber).
- `POST /api/push/test` -> requires paid plan; sends real Web Push via `pywebpush` to subscriber's registered devices (catching endpoint errors cleanly into `delivery_results`) AND emits an SSE `push_test` event so browser shows live toast even without OS push permission.
- `GET /api/stream` -> **Server-Sent Events (`text/event-stream`)**:
  - Paid viewers receive real-time `event` and `push_test` frames immediately (`<1s`).
  - Free viewers receive raw `alarm` frames with `verdict_locked: true` (never leaking the verdict early!).
- `POST /api/simulate` -> body `{"scenario": "nums_keypath_break" | "p2pk_benign_rotation" | "puzzle_150_solve" | "puzzle_creator_sweep" | "eth_lost_eoa_move"}`:
  - Generates a synthetic event (`is_simulated: true`), scores it through `verdict_engine.score_event`, saves to SQLite, broadcasts on SSE (gating free vs paid!), and dispatches real Web Push + signed Webhooks to eligible paid subscribers! Returns the event (gated according to caller's plan!).
- `GET /api/oracle/pubkey` -> `{"key_id", "algorithm": "Ed25519", "public_key_b64"}`
- `POST /api/oracle/verify` -> body `{"event": {...}}` -> `{"valid": bool, "key_id": str}`
