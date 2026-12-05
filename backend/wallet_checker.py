"""Classify public wallet addresses using the registry and approved live lookups."""

import asyncio
import re
from dataclasses import dataclass

import aiohttp


INVALID_ADDRESS = (
    "Invalid Bitcoin or Ethereum public address format. "
    "Never enter a seed phrase or private key."
)
REASSURANCE = "Exposure describes what is visible on-chain. It does not establish that anyone has recovered a private key."
SCAM_WARNING = (
    "Never enter your 12 or 24-word seed phrase on any website "
    "or sign a transaction claiming to 'quantum-upgrade' your wallet."
)
PRIVACY_GUARANTEE = "Crypto Canary checks the address read-only, requests no signature and does not save the submission. A live provider receives the address."

BTC_SCRIPTS = (
    (r"bc1p[02-9ac-hj-np-z]{58}", "P2TR"),
    (r"bc1q[02-9ac-hj-np-z]{38}", "P2WPKH"),
    (r"bc1q[02-9ac-hj-np-z]{58}", "P2WSH"),
)
BASE58_SCRIPTS = {"1": "P2PKH", "3": "P2SH"}
BTC_SOURCE = "mempool.space"
ETH_SOURCE = "ethereum.publicnode.com"
ETH_METHODS = ("eth_getBalance", "eth_getTransactionCount", "eth_getCode")
BTC_STATS = ("funded_txo_count", "spent_txo_count", "funded_txo_sum", "spent_txo_sum")
MATCH_FIELDS = ("tier", "subtier", "label", "exposure_class")


@dataclass(frozen=True)
class Assessment:
    safety_status: str
    risk_level: str
    pubkey_exposed: bool | None
    headline: str
    why_summary: str


def validate_address(value):
    if not isinstance(value, str):
        raise ValueError(INVALID_ADDRESS)
    address = value.strip()
    if not address or len(address) > 128 or not address.isascii():
        raise ValueError(INVALID_ADDRESS)
    if re.fullmatch(r"0x[0-9a-fA-F]{40}", address):
        return address.lower(), "ETH", None
    for pattern, script_type in BTC_SCRIPTS:
        if (address.islower() or address.isupper()) and re.fullmatch(pattern, address.lower()):
            return address.lower(), "BTC", script_type
    if re.fullmatch(r"[13][1-9A-HJ-NP-Za-km-z]{25,34}", address):
        return address, "BTC", BASE58_SCRIPTS[address[0]]
    raise ValueError(INVALID_ADDRESS)


def _registry_match(index, address, chain, script_type):
    for row in index.lookup(address, chain, 25, exact_only=True):
        candidate = row.get("address", "")
        if chain == "ETH" or script_type in {"P2TR", "P2WPKH", "P2WSH"}:
            candidate = candidate.lower()
        if row.get("is_private") or any(
            str(row.get(field, "")).strip().upper() == "4B" for field in ("tier", "subtier")
        ):
            continue
        if candidate == address:
            return {
                field: str(row[field]).replace("\u2014", "-")
                for field in MATCH_FIELDS
            }
    return None


async def _fetch_json(method, url, **kwargs):
    async with aiohttp.ClientSession(
        timeout=aiohttp.ClientTimeout(total=4),
        cookie_jar=aiohttp.DummyCookieJar(),
        skip_auto_headers={"User-Agent"},
    ) as session:
        async with session.request(method, url, allow_redirects=False, **kwargs) as response:
            if response.status != 200:
                raise ValueError("Wallet lookup unavailable")
            return await response.json()


def _btc_assessment(script_type, balance, outgoing, funded):
    if script_type == "P2TR":
        if balance > 0:
            return Assessment(
                "EXPOSED_STRUCTURAL", "HIGH", True, "Structurally Exposed (Taproot P2TR)",
                "Taproot outputs put a public key directly on-chain. This address has a positive balance.",
            )
        return Assessment(
            "EMPTY_DO_NOT_REUSE", "INFO", funded > 0, "Empty Taproot Address (Do Not Reuse)",
            f"The balance is zero and the total funded output count is {funded}. "
            "Receiving a payment at a Taproot address puts its output key on-chain.",
        )
    if outgoing > 0:
        if balance > 0:
            return Assessment(
                "EXPOSED_REUSE", "HIGH", True, "Exposed by Address Reuse",
                f"The spent output count is {outgoing}, and this address still holds a balance. "
                "Spending from this address can reveal its public key or spending script.",
            )
        return Assessment(
            "EMPTY_DO_NOT_REUSE", "INFO", True, "Empty Address (Previously Spent - Do Not Reuse)",
            f"The spent output count is {outgoing}, and the balance is zero. "
            "Previous spends can reveal its public key or spending script.",
        )
    return Assessment(
        "SAFE_AT_REST", "SAFE", False, "Hidden at Rest (Until Spent)",
        f"This {script_type} address has zero spent outputs. Its output commits to a hash. "
        "Spending reveals the public key in the mempool.",
    )


async def _check_btc(address, script_type):
    data = await _fetch_json("GET", f"https://{BTC_SOURCE}/api/address/{address}")
    confirmed, pending = (data[key] for key in ("chain_stats", "mempool_stats"))
    totals = []
    for key in BTC_STATS:
        values = confirmed[key], pending[key]
        if any(type(value) is not int or value < 0 for value in values):
            raise ValueError("Invalid Bitcoin output statistics")
        totals.append(sum(values))
    funded, outgoing, funded_sum, spent_sum = totals
    if outgoing > funded or spent_sum > funded_sum:
        raise ValueError("Inconsistent Bitcoin output statistics")
    balance = round((funded_sum - spent_sum) / 100_000_000, 8)
    return _btc_assessment(script_type, balance, outgoing, funded), {
        "script_type": script_type, "balance_btc": balance,
        "outgoing_count": outgoing, "funded_count": funded,
    }


def _eth_assessment(is_contract, nonce, balance):
    if is_contract:
        return Assessment(
            "CONTRACT_CHECK_SIGNERS", "INFO", False, "Smart Contract Address",
            "There is bytecode at this address. Review the contract's authorization rules and signer exposure.",
        )
    if nonce > 0:
        if balance > 0:
            return Assessment(
                "EXPOSED_REUSE", "HIGH", True, "Public Key Exposed On-Chain (EOA)",
                f"The account nonce is {nonce} and it holds ETH. "
                "Signed outgoing transactions allow recovery of the public key.",
            )
        return Assessment(
            "EMPTY_DO_NOT_REUSE", "INFO", True, "Empty EOA (Public Key Previously Revealed)",
            f"The account nonce is {nonce} and its ETH balance is zero. "
            "Signed outgoing transactions allow recovery of the public key.",
        )
    return Assessment(
        "SAFE_AT_REST", "SAFE", False, "Hidden at Rest (Zero Outgoing Transactions)",
        "The account has no bytecode and its nonce is zero. Its address is derived from a public key hash. "
        "An outgoing transaction signature reveals enough information to recover the public key.",
    )


async def _check_eth(address):
    batch = [
        {"jsonrpc": "2.0", "id": index, "method": method, "params": [address, "latest"]}
        for index, method in enumerate(ETH_METHODS, start=1)
    ]
    data = await _fetch_json("POST", f"https://{ETH_SOURCE}", json=batch)
    if not isinstance(data, list) or len(data) != len(batch):
        raise ValueError("Invalid Ethereum RPC batch")
    results = {}
    for item in data:
        if item.get("error") is not None or item["id"] in results:
            raise ValueError("Invalid Ethereum RPC result")
        results[item["id"]] = item["result"]
    balance_hex, nonce_hex, code = (results[index] for index in range(1, 4))
    if not all(re.fullmatch(r"0x[0-9a-fA-F]+", quantity) for quantity in (balance_hex, nonce_hex)):
        raise ValueError("Invalid Ethereum RPC quantity")
    if not re.fullmatch(r"0x(?:[0-9a-fA-F]{2})*", code):
        raise ValueError("Invalid Ethereum bytecode")
    wei = int(balance_hex, 16)
    whole, fraction = divmod(wei, 10**18)
    exact = f"{whole}.{fraction:018d}".rstrip("0").rstrip(".")
    nonce = int(nonce_hex, 16)
    is_contract = len(code) > 2
    return _eth_assessment(is_contract, nonce, wei), {
        "script_type": "CONTRACT" if is_contract else "EOA",
        "balance_eth": round(wei / 10**18, 6), "balance_eth_exact": exact,
        "nonce": nonce, "is_contract": is_contract,
    }


def _offline_assessment(script_type, canary_match, live_approved):
    if script_type == "P2TR":
        return Assessment(
            "EXPOSED_STRUCTURAL", "HIGH", True, "Structurally Exposed (Taproot P2TR)",
            "Taproot puts the output public key on-chain when funded. The balance was not checked.",
        )
    if canary_match and canary_match["exposure_class"].startswith("EXPOSED"):
        return Assessment(
            "EXPOSED_INDEXED", "HIGH", True, "Public Registry Records Exposure",
            "The public registry classifies this address as exposed. The current balance and activity are unknown.",
        )
    why = "The address format was recognized. Live balance and activity are unavailable."
    if not live_approved:
        why = "The address format was recognized. A live balance and activity check requires your approval."
    return Assessment(
        "UNKNOWN_OFFLINE", "INFO", None, "Format Valid (Live Node Check Unavailable)", why,
    )


def _options(chain, assessment):
    alerts = ("Follow free alerts", "Subscribe to free real-time push alerts for canary movements while you wait.")
    if assessment.safety_status == "CONTRACT_CHECK_SIGNERS":
        options = [
            ("Review signer addresses", "Check the exposure of each owner or signer and review the signing threshold."),
            ("Check other ways funds can move", "Review recovery roles and upgrade permissions with the contract maintainers."),
        ]
    elif assessment.safety_status == "EMPTY_DO_NOT_REUSE":
        detail = (
            "Generate a fresh native SegWit bc1q address in your own wallet for new deposits."
            if chain == "BTC"
            else "Create a fresh address for new ETH deposits and keep its nonce at zero for cold storage."
        )
        options = [("Use a fresh receiving address", detail)]
        if chain == "ETH":
            options.append(("Review other assets", "Check for tokens, NFTs, and staked assets before retiring the address."))
    elif assessment.pubkey_exposed:
        if chain == "BTC":
            options = [("Plan a move to a fresh address",
                        "If you choose to move funds, sweep to a fresh native SegWit bc1q address in your own hardware wallet.")]
        else:
            options = [("Set up a fresh cold vault",
                        "If you choose to move assets, use a fresh address you control and keep its nonce at zero for cold storage.")]
        options.append(("Verify with your wallet", "Review balances and confirm any destination on your own device before signing."))
    elif assessment.safety_status == "SAFE_AT_REST":
        if chain == "BTC":
            options = [("Use a fresh receiving address", "Use a new receiving address for future deposits.")]
        else:
            options = [("Keep a zero-nonce cold vault", "Keep this address for receiving and use a separate account for outgoing transactions.")]
        options.append(("Plan post-quantum migration",
                        "Migrate to post-quantum signatures once available, before fast key breaks are possible."))
    else:
        options = [("Check activity in your wallet", "Use your own wallet or node to review the balance and outgoing activity.")]
    return [dict(title=title, detail=detail) for title, detail in (*options, alerts)]


async def check_wallet(index, address, chain, script_type, approve_live_lookup):
    canary_match = await asyncio.to_thread(_registry_match, index, address, chain, script_type)
    provider = BTC_SOURCE if chain == "BTC" else ETH_SOURCE
    approved = approve_live_lookup == provider
    live_checked = False
    details = {"script_type": script_type, f"balance_{chain.lower()}": None}
    if approved:
        try:
            if chain == "BTC":
                assessment, details = await _check_btc(address, script_type)
            else:
                assessment, details = await _check_eth(address)
            live_checked = True
        except (aiohttp.ClientError, TimeoutError, OSError, ValueError, LookupError,
                TypeError, AttributeError, OverflowError):
            pass
    if (live_checked and assessment.safety_status == "SAFE_AT_REST" and canary_match
            and canary_match["exposure_class"].startswith("EXPOSED")):
        assessment = Assessment(
            "EXPOSED_INDEXED", "HIGH", True, "Public Registry Records Exposure",
            "The provider reports no outgoing activity, but the public registry already records key exposure.",
        )
    if not live_checked:
        assessment = _offline_assessment(script_type, canary_match, approved)
    result = {
        "chain": chain, **details,
        "safety_status": assessment.safety_status, "risk_level": assessment.risk_level,
        "pubkey_exposed": assessment.pubkey_exposed, "headline": assessment.headline,
        "why_summary": assessment.why_summary, "options": _options(chain, assessment),
        "live_checked": live_checked, "live_source": provider if live_checked else "local_index_only",
        "live_lookup_requires_approval": not approved,
        "reassurance": REASSURANCE, "scam_warning": SCAM_WARNING, "privacy_guarantee": PRIVACY_GUARANTEE,
        "live_lookup_disclosure": {
            "recipient": provider,
            "information": "The submitted public wallet address.",
            "purpose": "Read current blockchain balance and activity for this safety check.",
            "approval_field": "approve_live_lookup",
            "approval_value": provider,
        },
    }
    if canary_match is not None:
        result["canary_match"] = canary_match
    return result
