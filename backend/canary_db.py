"""Transactional address index for the curated registry, P11, and Lost ETH."""

import csv
import gzip
import json
import os
import re
import sqlite3
from contextlib import closing
from decimal import Decimal, ROUND_HALF_UP

P11_LABEL = "Non-Quantum-Secure Exposed BTC (>=1 BTC)"
P11_EXPOSURE = "EXPOSED_NON_QUANTUM_SAFE"
P11_SOURCE = "p11_risq_addresses_ge1btc_2026-12-04.csv"
ETH_SOURCE = "Lost Eth.csv"
ETH_USD = Decimal("1511.39")
ETH_LEGACY_BLOCK = 26559525
ETH_EXPOSED_BLOCK = 26559597
ETH_EXPOSED_CLASS = "EXPOSED_EOA_PUBKEY"
ETH_EXPOSED_PROOF = "HIGH_SIGNAL_EXPOSED_EOA"
ETH_EXPOSED_LABEL = "Exposed-Pubkey Dormant/Stolen ETH EOAs"
ETH_EXPOSED_ROWS = (
    ("0xB3764761E297D6f121e79C32A65829Cd1dDb4D32", "Parity Multisig Hacker 1 (2017)", "83017.2166", 14),
    ("0x59ABf3837Fa962d6853b4Cc0a19513AA031fd32b", "FTX Accounts Drainer", "5735.3424", 84),
    ("0x098B716B8Aaf21512996dC57EB0615e2383E2f96", "Ronin Bridge Exploiter (OFAC DPRK)", "101.8089", 38),
    ("0x47666Fab8bd0Ac7003bce3f5C3585383F09486E2", "Bybit Exploiter (DPRK 2025)", "0.2069", 62),
    ("0x0d043128146654C7683Fbf30ac98D7B2285DeD00", "Harmony Horizon Exploiter (OFAC)", "0.0838", 35),
    ("0x56D8B635A7C88FD1104D23d632AF40c1C3Aac4e3", "Nomad Bridge Exploiter", "0.0742", 81),
)
RAIN_LOHMUS = "0x2B6eD29A95753C3Ad948348e3e7b1A251080Ffb9"
RAIN_LOHMUS_TYPO = "0x2b6ed29a957c3ad948348e3e7b1a251080ffb9"
PRIME_TRUST = "0xf4e11b89519eccd988a56749f1c64ad9bfe0298f"
ETH_SHARED_CONTRACTS = {
    "0x00000000219ab540356cbb839cbe05303d7705fa",
    "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2",
}
ETH_LEGACY_BALANCES = {
    RAIN_LOHMUS.lower(): "250000.2010",
    PRIME_TRUST: "23777.7274",
    "0x0000000000000000000000000000000000000000": "14157.9601",
    "0x000000000000000000000000000000000000dead": "12642.9229",
    "0x3bfc20f0b9afcace800d73d2191166ff16540258": "306276.6355",
    "0x1e143b2588705dfea63a17f2032ca123df995ce0": "67317.2580",
}
ETH_LABELS = {
    "Parity Wallet": ("FROZEN_CONTRACT", "CONTRACT"),
    "Buggy Contract": ("FROZEN_CONTRACT", "CONTRACT"),
    "wETH contract": ("FROZEN_CONTRACT", "CONTRACT"),
    "Burn Address": ("BURN", "BURN"),
    "Typo": ("TYPO", "UNKNOWN"),
    "Lost Keys": ("LOST_KEYS", "UNKNOWN"),
}
P11_SCRIPTS = {
    "pubkey": "P2PK", "pubkeyhash": "P2PKH", "scripthash": "P2SH",
    "witness_v0_keyhash": "P2WPKH", "witness_v0_scripthash": "P2WSH",
    "witness_v1_taproot": "P2TR", "multisig": "P2MS",
}

SCHEMA_VERSION = 4
SCHEMA = """
CREATE TABLE canary_addresses (
    address TEXT NOT NULL PRIMARY KEY,
    address_lower TEXT NOT NULL,
    chain TEXT NOT NULL CHECK (chain IN ('BTC', 'ETH')),
    tier TEXT NOT NULL,
    subtier TEXT NOT NULL,
    record_id TEXT NOT NULL,
    label TEXT NOT NULL,
    script_type TEXT NOT NULL,
    exposure_class TEXT NOT NULL,
    exposure INTEGER,
    balance_native REAL,
    balance_usd REAL,
    status TEXT NOT NULL,
    source TEXT NOT NULL,
    notes TEXT NOT NULL,
    is_private INTEGER NOT NULL DEFAULT 0,
    also_in_p11 INTEGER NOT NULL DEFAULT 0,
    p11_balance_native REAL,
    p11_balance_usd REAL,
    p11_script_type TEXT,
    balance_block_height INTEGER,
    nonce INTEGER,
    crypto_class TEXT,
    live_eth REAL,
    live_block INTEGER,
    proof_strength TEXT
)
"""
INDEXES = (
    "CREATE INDEX idx_canary_addr_lower ON canary_addresses(address_lower)",
    "CREATE INDEX idx_canary_tier ON canary_addresses(tier, is_private, balance_native DESC, address)",
    "CREATE INDEX idx_canary_chain ON canary_addresses(chain, tier)",
    "CREATE INDEX idx_canary_subtier ON canary_addresses(subtier, balance_native DESC)",
    """CREATE INDEX idx_canary_p11_overlap ON canary_addresses(p11_balance_native DESC, address)
       WHERE is_private = 1 AND also_in_p11 = 1""",
)
INSERT = """
INSERT INTO canary_addresses (
    address, address_lower, chain, tier, subtier, record_id, label, script_type,
    exposure_class, exposure, balance_native, balance_usd, status, source, notes,
    is_private, balance_block_height, nonce, crypto_class, live_eth, live_block, proof_strength
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
"""
INSERT_P11 = INSERT + """
ON CONFLICT(address) DO UPDATE SET
    also_in_p11 = CASE WHEN canary_addresses.tier = '7' THEN 0 ELSE 1 END,
    p11_balance_native = excluded.balance_native,
    p11_balance_usd = excluded.balance_usd,
    p11_script_type = excluded.script_type
"""

PUBLIC_COLUMNS = """
address, chain, tier, subtier, record_id, label, script_type, exposure_class,
exposure, balance_native, balance_usd, status, source, notes, balance_block_height, nonce,
crypto_class, live_eth, live_block, proof_strength
"""

# Public curated rows take precedence. Private overlaps use only the P11 snapshot fields.
PUBLIC_VIEW = f"""
CREATE VIEW public_canary_addresses AS
SELECT {PUBLIC_COLUMNS}, address_lower FROM canary_addresses WHERE is_private = 0
UNION ALL
SELECT address, 'BTC', '7', '7A', address, '{P11_LABEL}', p11_script_type, '{P11_EXPOSURE}',
       1, p11_balance_native, p11_balance_usd, 'EXPOSED', '{P11_SOURCE}', '', NULL, NULL,
       NULL, NULL, NULL, NULL, address_lower
FROM canary_addresses WHERE is_private = 1 AND also_in_p11 = 1
"""


def _row(address, chain, tier, subtier, record_id, label, script_type, exposure_class,
         exposure, balance, usd, status, source, notes, private=False, block=None, nonce=None,
         crypto_class=None, live_eth=None, live_block=None, proof_strength=None):
    return (address, address.lower(), chain, tier, subtier, record_id, label, script_type,
            exposure_class, exposure, balance, usd, status, source, notes, private, block, nonce,
            crypto_class, live_eth, live_block, proof_strength)


def _curated_rows(registry):
    for item in registry.curated_items():
        exposure_class = "EXPOSED" if item["exposure"] else "NONE_OR_HASH_LOCKED"
        yield _row(item["address"], "BTC", item["tier"], item["subtier"], item["id"],
                   item["label"], item["script_type"], exposure_class, item["exposure"],
                   item["btc"], item["usd"], item["status"], json.dumps(item["source"]), item["notes"],
                   private=item["subtier"] == "4B")


def _usd(balance, price):
    return float((balance * price).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP))


def _indexed_total(row, price):
    native = Decimal(row["units"] or 0).scaleb(-8)
    return dict(count=row["count"], native=float(native), usd=_usd(native, price))


def _p11_rows(path, usd_reference):
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", newline="", encoding="utf-8-sig") as stream:
        for item in csv.DictReader(stream):
            address = item["address"].strip()
            btc = Decimal(item["balance_btc"])
            if btc >= 1:
                yield _row(address, "BTC", "7", "7A", address, P11_LABEL,
                           P11_SCRIPTS[item["script_type"]], P11_EXPOSURE, True, float(btc),
                           _usd(btc, usd_reference), "EXPOSED", P11_SOURCE, "")


def _eth_audit(path):
    try:
        audit = json.loads(path.read_bytes(), parse_float=Decimal)
    except FileNotFoundError:
        return None, {}
    return audit["eth_block"], {row["address"].lower(): row for row in audit["records"]}


def _eth_rows(path, audit_path):
    audit_block, audit = _eth_audit(audit_path)
    seen = set()
    with path.open(newline="", encoding="utf-8-sig") as stream:
        for item in csv.DictReader(stream, skipinitialspace=True):
            address = item["Address"].strip()
            corrected = address.lower() == RAIN_LOHMUS_TYPO
            if corrected:
                address = RAIN_LOHMUS
            key = address.lower()
            if key in seen:
                # The CSV is ordered by loss amount and contains repeat entries for typos.
                continue
            seen.add(key)
            if not re.fullmatch(r"0x[0-9a-f]{40}", key):
                raise ValueError(f"Invalid Ethereum address on CSV line {stream.line_num}")

            amount_text = item["ETH Balance as of March 2023"].strip()
            prefix = re.match(r"[\d,]+(?:\.\d+)?", amount_text)
            if prefix is None:
                raise ValueError(f"Invalid ETH balance on CSV line {stream.line_num}")
            balance = Decimal(prefix[0].replace(",", ""))
            note = (item["Comment"] or "").strip()
            annotation = amount_text[prefix.end():].strip()
            notes = [part.replace("\u2014", "-") for part in (note, annotation) if part]
            kind = item["Type"]
            label = note if note and kind != "Typo" else kind
            status, script = ETH_LABELS[kind]
            nonce = block = exposure = crypto_class = live_eth = live_block = None
            if key == RAIN_LOHMUS.lower():
                nonce, exposure, script, crypto_class = 0, False, "EOA", "HASH_LOCKED_EOA"
                if corrected:
                    notes.append("Corrected the source address typo.")
            elif key == PRIME_TRUST:
                label, status, script = "Prime Trust", "FROZEN_CONTRACT", "CONTRACT"
            elif status == "LOST_KEYS":
                label, script = "Beacon Deposit Contract", "CONTRACT"

            if key in audit:
                verified = audit[key]
                crypto_class = verified["crypto_class"]
                live_eth, live_block, nonce = verified["live_eth"], audit_block, verified["nonce"]
                if key in ETH_SHARED_CONTRACTS:
                    notes.append(f"Live protocol balance at Ethereum block {live_block:,}: {live_eth:,} ETH. "
                                 "The indexed balance is the CSV loss estimate.")
                else:
                    balance, block = live_eth, live_block
                    notes.append(f"Verified at Ethereum block {block:,}: {live_eth:,} ETH, nonce {nonce}.")
                if script != "BURN":
                    script = "CONTRACT" if crypto_class == "CONTRACT_LOCKED" else "EOA"
                if crypto_class == "HASH_LOCKED_EOA":
                    exposure = False
                    if status == "FROZEN_CONTRACT":
                        status = "REPORTED_LOSS"
            elif key in ETH_LEGACY_BALANCES:
                balance = live_eth = Decimal(ETH_LEGACY_BALANCES[key])
                block = live_block = ETH_LEGACY_BLOCK
                crypto_class = "CONTRACT_LOCKED" if script == "CONTRACT" else "HASH_LOCKED_EOA"
                notes.append(f"Verified balance at Ethereum block {block:,}.")

            tier = "ETH-1" if status == "LOST_KEYS" else "ETH-0"
            exposure_class = {"EOA": "UNEXPOSED_EOA", "CONTRACT": "CONTRACT",
                              "BURN": "BURN", "UNKNOWN": "UNKNOWN"}[script]
            yield _row(address, "ETH", tier, tier, address, label.replace("\u2014", "-"),
                       script, exposure_class, exposure, float(balance),
                       _usd(balance, ETH_USD), status, ETH_SOURCE,
                       " ".join(notes), block=block, nonce=nonce, crypto_class=crypto_class,
                       live_eth=float(live_eth) if live_eth is not None else None, live_block=live_block)


def _eth_exposed_rows():
    for address, label, amount, nonce in ETH_EXPOSED_ROWS:
        balance = Decimal(amount)
        notes = f"Outgoing transactions expose the public key. Nonce {nonce} at block {ETH_EXPOSED_BLOCK:,}."
        yield _row(address, "ETH", "ETH-2", "ETH-2A", address, label, "EOA", ETH_EXPOSED_CLASS,
                   True, float(balance), _usd(balance, ETH_USD), "WATCH",
                   "Ethereum RPC snapshot", notes, block=ETH_EXPOSED_BLOCK, nonce=nonce,
                   crypto_class=ETH_EXPOSED_CLASS, live_eth=float(balance), live_block=ETH_EXPOSED_BLOCK,
                   proof_strength=ETH_EXPOSED_PROOF)


def _item(row):
    is_btc = row["chain"] == "BTC"
    source = json.loads(row["source"]) if is_btc and row["tier"] != "7" else row["source"]
    item = dict(id=row["record_id"], address=row["address"], chain=row["chain"], tier=row["tier"],
                subtier=row["subtier"], label=row["label"], script_type=row["script_type"],
                exposure=bool(row["exposure"]) if row["exposure"] is not None else None,
                exposure_class=row["exposure_class"], balance_native=row["balance_native"],
                balance_usd=row["balance_usd"], btc=row["balance_native"] if is_btc else None,
                eth=None if is_btc else row["balance_native"], usd=row["balance_usd"],
                status=row["status"], source=source, notes=row["notes"],
                balance_block_height=row["balance_block_height"], nonce=row["nonce"])
    if not is_btc:
        item.update(crypto_class=row["crypto_class"], live_eth=row["live_eth"],
                    live_block=row["live_block"], proof_strength=row["proof_strength"])
    return item


class CanaryIndex:
    def __init__(self, settings, registry):
        self.path = settings.canary_index_path
        self.usd_reference = Decimal(str(registry.manifest["btc_usd_reference"]))
        self.path.parent.mkdir(parents=True, exist_ok=True)
        os.close(os.open(self.path, os.O_CREAT | os.O_RDONLY, 0o600))
        sources = (*registry.index_sources(), settings.p11_addresses_path, settings.lost_eth_path)
        optional = (registry.private_archive_path, settings.lost_eth_audit_path)

        with closing(self._connect()) as connection, connection:
            signature = self._signature(sources, optional)
            totals = self._cached_totals(connection, signature)
            if totals is None:
                # Recheck in the write transaction in case another worker rebuilt the index.
                connection.execute("PRAGMA cache_size = -65536")
                connection.execute("PRAGMA temp_store = MEMORY")
                connection.execute("BEGIN IMMEDIATE")
                signature = self._signature(sources, optional)
                totals = self._cached_totals(connection, signature)
                if totals is None:
                    totals = self._build(connection, settings, registry)
                    if signature != self._signature(sources, optional):
                        raise RuntimeError("Canary index sources changed during ingestion")
                    connection.execute("INSERT INTO canary_index_metadata VALUES (?, ?)",
                                       (signature, json.dumps(totals)))
        self.totals = totals["tiers"]
        self.public_p11_total = totals["public_p11"]
        self.total_rows = sum(tier["count"] for tier in self.totals.values())

    @staticmethod
    def _signature(sources, optional):
        files = []
        for path in (*sources, *optional):
            try:
                stat = path.stat()
            except FileNotFoundError:
                if path in optional:
                    continue
                raise
            files.append((str(path.resolve()), stat.st_mtime_ns, stat.st_size))
        return json.dumps((SCHEMA_VERSION, files))

    @staticmethod
    def _cached_totals(connection, signature):
        tables = connection.execute("""
            SELECT count(*) FROM sqlite_master WHERE type = 'table'
            AND name IN ('canary_index_metadata', 'canary_addresses')
        """).fetchone()[0]
        if tables != 2:
            return None
        row = connection.execute(
            "SELECT totals FROM canary_index_metadata WHERE signature = ?", (signature,)
        ).fetchone()
        if row and connection.execute("SELECT 1 FROM canary_addresses LIMIT 1").fetchone():
            return json.loads(row["totals"])
        return None

    def _build(self, connection, settings, registry):
        connection.execute("DROP VIEW IF EXISTS public_canary_addresses")
        connection.execute("DROP TABLE IF EXISTS canary_addresses")
        connection.execute("DROP TABLE IF EXISTS canary_index_metadata")
        connection.execute(SCHEMA)
        connection.execute(PUBLIC_VIEW)
        connection.execute("CREATE TABLE canary_index_metadata (signature TEXT PRIMARY KEY, totals TEXT)")
        connection.executemany(INSERT, _curated_rows(registry))
        connection.executemany(INSERT, _eth_rows(settings.lost_eth_path, settings.lost_eth_audit_path))
        connection.executemany(INSERT, _eth_exposed_rows())
        connection.executemany(INSERT_P11, _p11_rows(settings.p11_addresses_path, self.usd_reference))
        for sql in INDEXES:
            connection.execute(sql)
        totals = {}
        for row in connection.execute("""
            SELECT tier, chain, count(*) AS count,
                   sum(CAST(round(balance_native * 100000000) AS INTEGER)) AS units
            FROM canary_addresses GROUP BY tier, chain
        """):
            price = ETH_USD if row["chain"] == "ETH" else self.usd_reference
            totals[row["tier"]] = _indexed_total(row, price)
        public_p11 = connection.execute("""
            SELECT count(*) AS count, sum(CAST(round(balance_native * 100000000) AS INTEGER)) AS units
            FROM public_canary_addresses WHERE tier = '7'
        """).fetchone()
        return dict(tiers=totals, public_p11=_indexed_total(public_p11, self.usd_reference))

    def _connect(self, *, read_only=False):
        target = self.path.resolve().as_uri() + "?mode=ro" if read_only else self.path
        connection = sqlite3.connect(target, uri=read_only, timeout=30)
        connection.row_factory = sqlite3.Row
        return connection

    def tier_records(self, tier, include_private, limit, q, offset):
        field = "tier" if len(tier) == 1 or re.fullmatch(r"ETH-\d+", tier) else "subtier"
        table = "canary_addresses" if include_private and tier not in {"7", "7A"} else "public_canary_addresses"
        where = f"{field} = :tier"
        query = q.strip().lower()
        if query:
            where += """ AND (
                instr(address_lower, :q) OR instr(lower(label), :q) OR
                instr(lower(record_id), :q) OR instr(lower(script_type), :q) OR
                instr(lower(subtier), :q)
            )"""
        params = dict(tier=tier, q=query, limit=max(0, limit), offset=max(0, offset))
        with closing(self._connect(read_only=True)) as connection:
            connection.execute("BEGIN")
            total = connection.execute(
                f"SELECT count(*) FROM {table} WHERE {where}", params
            ).fetchone()[0]
            if offset >= total:
                return total, []
            rows = connection.execute(f"""
                SELECT {PUBLIC_COLUMNS} FROM {table} WHERE {where}
                ORDER BY balance_native DESC, address LIMIT :limit OFFSET :offset
            """, params)
            return total, [_item(row) for row in rows]

    def lookup(self, query, chain, limit, *, exact_only=False):
        if not query:
            return []
        query_lower = query.lower()
        scope = "chain = :chain AND " if chain else ""
        params = dict(q=query_lower, end=query_lower + chr(0x10FFFF), chain=chain, limit=limit)
        with closing(self._connect(read_only=True)) as connection:
            connection.execute("BEGIN")
            exact = connection.execute(f"""
                SELECT {PUBLIC_COLUMNS} FROM public_canary_addresses
                WHERE {scope} address_lower = :q
                ORDER BY balance_native DESC, address LIMIT :limit
            """, params).fetchall()
            if exact:
                return [_item(row) for row in exact]
            if exact_only:
                return []
            rows = connection.execute(f"""
                SELECT {PUBLIC_COLUMNS} FROM public_canary_addresses WHERE {scope}
                ((address_lower >= :q AND address_lower < :end) OR instr(lower(label), :q))
                ORDER BY balance_native DESC, address LIMIT :limit
            """, params)
            return [_item(row) for row in rows]

