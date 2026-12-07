"""Classify public wallet addresses using the registry and approved live lookups."""

import asyncio
import re
from dataclasses import dataclass

import aiohttp


INVALID_ADDRESS = (
    "Invalid Bitcoin or Ethereum public address format. "
    "Never enter a seed phrase or private key."
)
REASSURANCE = "This check reports where a public key is visible."
SCAM_WARNING = "Enter a public address. Keep recovery phrases and private keys in your wallet."
PRIVACY_GUARANTEE = "Crypto Canary receives the address for the registry check. If you approve a live lookup, the named provider also receives the address."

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
                field: str(row[field]).replace(chr(0x2014), "-")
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
                "EXPOSED_STRUCTURAL", "HIGH", True, "Taproot output key visible on-chain",
                "A funded Taproot output includes its public key.",
            )
        return Assessment(
            "EMPTY_DO_NOT_REUSE", "INFO", funded > 0,
            "Previously funded · zero BTC balance" if funded else "Empty · never funded",
            f"The provider reports {funded} funded outputs and a zero BTC balance.",
        )
    if outgoing > 0:
        script_hash = script_type in {"P2SH", "P2WSH"}
        evidence = ("The spend revealed a script. Individual keys were not checked." if script_hash
                    else "A previous spend revealed the public key.")
        detail = f"The provider reports {outgoing} spent outputs. {evidence}"
        exposed = None if script_hash else True
        if balance > 0:
            headline = "Previous spend found" if script_hash else "Public key revealed in a previous spend"
            return Assessment("EXPOSED_REUSE", "HIGH", exposed, headline, detail)
        return Assessment(
            "EMPTY_DO_NOT_REUSE", "INFO", exposed, "Previously spent · zero BTC balance", detail,
        )
    return Assessment(
        "SAFE_AT_REST", "SAFE", False, "No previous spend found at this address",
        "The provider reports zero spent outputs here.",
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
            "CONTRACT_CHECK_SIGNERS", "INFO", False, "Code found at this address",
            "The provider found code at this address. Signer exposure is unchecked.",
        )
    if nonce > 0:
        evidence = "A signed outgoing transaction from a key-controlled account can reveal its public key."
        if balance > 0:
            return Assessment("EXPOSED_REUSE", "HIGH", True, "Public key revealed in a previous send", evidence)
        return Assessment(
            "EMPTY_DO_NOT_REUSE", "INFO", True, "Zero ETH balance · other assets unchecked", evidence,
        )
    return Assessment(
        "SAFE_AT_REST", "SAFE", False, "No outgoing transactions recorded",
        "The provider reports an account transaction counter of zero.",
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
        "nonce": nonce, "nonce_exact": str(nonce), "is_contract": is_contract,
    }


def _offline_assessment(script_type, canary_match, live_approved):
    if canary_match and canary_match["exposure_class"].startswith("EXPOSED"):
        return Assessment(
            "EXPOSED_INDEXED", "HIGH", True, "Key exposure listed in the registry",
            "The registry records key exposure. The current balance and activity are unchecked.",
        )
    if script_type == "P2TR":
        return Assessment(
            "EXPOSED_STRUCTURAL", "HIGH", None, "Taproot address recognized. Funding history unchecked.",
            "A funded Taproot output includes its public key.",
        )
    why = "The live provider is unavailable." if live_approved else "Live lookup off."
    return Assessment("UNKNOWN_OFFLINE", "INFO", None, "Address format recognized", why)


def _burn_assessment(chain, script_type, live_checked, match):
    candidate = (any(word in match["label"].lower() for word in ("candidate", "message-encoded"))
                 or match.get("subtier") == "0C" or script_type in {"P2SH", "P2WSH"})
    if chain == "ETH":
        commitment = "Ethereum addresses are 160-bit Keccak-256 hashes of public keys."
    elif script_type == "P2SH":
        commitment = "Bitcoin P2SH addresses commit to a redeem script via HASH160, not a public-key hash."
    elif script_type == "P2WSH":
        commitment = "Bitcoin P2WSH addresses commit to a witness script via SHA-256, not a public-key hash."
    else:
        commitment = "Bitcoin P2PKH addresses commit to a public key via HASH160."
    evidence = ("This is a speculative burn candidate; an unknown spending key or script is not proof of unspendability."
                if candidate else "This address is tracked as a canonical burn with no known spending key.")
    why = f"{commitment} {evidence} An exposed-key ECC break alone does not establish spendability."
    if live_checked:
        why += " Live provider reports nonce 0." if chain == "ETH" else " Live provider reports 0 spent outputs."
    headline = "Hash-only burn candidate · spendability unproven" if candidate else "Hash-only burn address · no public key on-chain"
    return Assessment("HASH_ONLY_BURN", "INFO" if candidate else "SAFE", None if candidate else False, headline, why)


def _options(chain, assessment):
    status = assessment.safety_status
    review = dict(title="Check activity in your wallet",
                  detail="Use your own wallet or node to review the balance and outgoing activity.")
    if status == "HASH_ONLY_BURN":
        return [dict(title="Why Crypto Canary watches this address",
                     detail="Watched as a hash-preimage and protocol-bug control. "
                            "An exposed-key ECC break alone does not establish spendability.")]
    if status == "CONTRACT_CHECK_SIGNERS":
        return [dict(title="Review signer addresses",
                     detail="Use the contract's documentation to identify its signers and threshold.")]
    if status == "EMPTY_DO_NOT_REUSE" and chain == "ETH":
        return [review, dict(title="Review other assets",
                             detail="Check for tokens, NFTs, and staked assets in your wallet.")]
    if chain == "BTC" and status in {"EMPTY_DO_NOT_REUSE", "EXPOSED_REUSE", "EXPOSED_INDEXED", "SAFE_AT_REST"}:
        return [review, dict(title="Use a fresh receiving address",
                             detail="Generate an address in your own wallet for future deposits.")]
    return [review]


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
    if (live_checked and assessment.safety_status in {"SAFE_AT_REST", "EXPOSED_REUSE", "EMPTY_DO_NOT_REUSE"}
            and assessment.pubkey_exposed is not True and canary_match
            and canary_match["exposure_class"].startswith("EXPOSED")):
        if script_type == "P2TR":
            assessment = Assessment(
                assessment.safety_status, assessment.risk_level, True, assessment.headline,
                "The provider reports no funding. The registry records key exposure.",
            )
        else:
            observation = ("The provider reports no outgoing activity." if assessment.safety_status == "SAFE_AT_REST"
                           else assessment.why_summary)
            assessment = Assessment(
                "EXPOSED_INDEXED", "HIGH", True, "Key exposure listed in the registry",
                f"The registry records key exposure. {observation}",
            )
    if not live_checked:
        assessment = _offline_assessment(script_type, canary_match, approved)
    if script_type != "P2TR" and canary_match and (
            canary_match["exposure_class"] == "BURN" or canary_match["subtier"] == "0B"):
        if not details.get("is_contract"):
            outgoing = details.get("nonce" if chain == "ETH" else "outgoing_count", 0)
            if not live_checked or outgoing == 0:
                assessment = _burn_assessment(chain, script_type, live_checked, canary_match)
            else:
                headline = ("Public key revealed in a previous send" if chain == "ETH"
                            else "Previous spend found" if script_type in {"P2SH", "P2WSH"}
                            else "Public key revealed in a previous spend")
                assessment = Assessment("EXPOSED_REUSE", "HIGH", None if script_type in {"P2SH", "P2WSH"} else True, headline, assessment.why_summary)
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
            "purpose": "Read the address balance and transaction activity.",
            "approval_field": "approve_live_lookup",
            "approval_value": provider,
        },
    }
    if canary_match is not None:
        result["canary_match"] = canary_match
    return result
