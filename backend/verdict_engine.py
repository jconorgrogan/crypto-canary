"""Score transactions with fixed rules and sign the resulting event records."""
import base64
from datetime import datetime, timezone
import hashlib
import json
import math
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


# These weights produce rule scores. They have no measured error rate in this model.
SWEEP_EVIDENCE = (
    ("mixed_unrelated_owners", 16, "Mixed Owners"),
    ("size_order_sweep", 8, "Size-Ordered Sweep"),
    ("skipped_test_send", 2, "No Test Send"),
    ("modern_sweep_on_2010", 5, "Modern Sweep"),
    ("rbf_key_snipe", 32, "RBF Key Snipe"),
)


def _yes(value):
    return str(value).strip().lower() in {"true", "yes", "1"}


def _classify(event):
    tier = str(event["tier"]).upper()
    f = event.get("fingerprints", {})
    tags = [tag for key, _, tag in SWEEP_EVIDENCE if _yes(f.get(key))]
    if tier in {"0A", "0B"}:
        if _yes(f.get("burn_candidate")) or _yes(f.get("burn_uncorroborated")):
            return "OWNER", 0.02, "Speculative burn candidate or unverified burn spend; awaiting confirmation.", tags + ["Burn Candidate"]
        return "BREAK", 0.9999, "Spend of a registered burn output.", tags + ["Burn Spend"]
    if tier == "6A":
        witness = f.get("witness_len", event.get("witness_len"))
        path = str(f.get("spend_path", event.get("spend_path", ""))).upper()
        # Length refers to witness stack items after removal of an optional annex.
        if _yes(f.get("taproot_script_path")) or path == "SCRIPT_PATH" or (str(witness).isdigit() and int(witness) > 1):
            return "CUSTODY", 0.001, "The vault spend used its expected script rules.", tags + ["Script Path"]
        if _yes(f.get("witness_unverified")):
            return "CUSTODY", 0.001, "The vault moved funds; Taproot witness verification is still pending across providers.", tags
        if _yes(f.get("taproot_key_path")) or path == "KEY_PATH":
            return "BREAK", 0.9999, "A key signature was observed for a Taproot vault configured for script spending.", tags + ["Key Path"]
        return "CUSTODY", 0.001, "The vault moved funds; Taproot witness verification is still pending across providers.", tags

    if tier == "6B":
        if _yes(f.get("puzzle_mass_move")):
            return "CREATOR", 0.02, "Coordinated puzzle spends fit a creator rotation.", tags + ["Puzzle Mass Move"]
        number = f.get("puzzle_number", event.get("puzzle_number"))
        if number is None:
            match = re.search(r"(?:puzzle\s*#?\s*|#)(\d+)\b", event.get("label", ""), re.I)
            number = match[1] if match else None
        if _yes(f.get("puzzle_classical_range")) or (str(number).isdigit() and int(number) < 150):
            return "CREATOR", 0.02, "Sub-150 bit puzzle activity fits classical searches or creator moves.", tags
        if _yes(f.get("puzzle_single_solve")) and str(number).isdigit() and int(number) >= 150:
            return "HIGH", 0.95, "Isolated solve of a puzzle at or above 150 bits.", tags + ["Single Solve"]
        return "WATCH", 0.06, "Puzzle movement requires solver or creator attribution.", tags

    if tier in {"3A", "3B"} and _yes(f.get("nonce_unverified")):
        return "OWNER", 0.02, "Origin block nonce check pending.", tags + ["Nonce Unverified"]

    zero_patoshi = str(f.get("patoshi_overlap", "")).lower() in {"0", "0.0", "false", "none", "0/15"}
    if zero_patoshi:
        tags.append("0/15 Patoshi" if f.get("patoshi_overlap") == "0/15" else "Zero Patoshi")
    lawsuit = _yes(f.get("ny_lawsuit_overlap")) or f.get("ny_lawsuit_overlap") == "153119/2026"
    consolidation = _yes(f.get("p2wsh_consolidation"))
    if lawsuit:
        tags.append("NY Suit Match")
    if consolidation:
        tags.append("P2WSH Target")
    if _yes(f.get("doj_notice")):
        return "CUSTODY", 0.001, "Custody movement matches a DOJ notice.", tags + ["DOJ Notice"]
    if tier in {"1A", "1B", "3A", "5A"} and zero_patoshi and (consolidation or lawsuit):
        return "OWNER", 0.004, "The spend fits known owner activity and did not involve the watched early-mining outputs.", tags

    prior = {"1A": 0.92, "2A": 0.55, "3A": 0.15, "4A": 0.025, "4B": 0.025,
             "5A": 0.035, "ETH": 0.025}.get(tier, 0.015)
    odds = math.log(prior / (1 - prior))
    for key, multiplier, _ in SWEEP_EVIDENCE:
        if _yes(f.get(key)):
            odds += math.log(multiplier)
    if _yes(f.get("pubkey_exposed_at_rest")):
        odds += math.log(2)
        tags.append("Exposed Key")
    if _yes(f.get("single_owner")):
        odds -= math.log(20)
        tags.append("Single Owner")
    if _yes(f.get("test_send")) or consolidation:
        odds -= math.log(5)
    if _yes(f.get("non_patoshi_nonce_byte")):
        tags.append("Non-Patoshi Nonce Byte")
        odds -= math.log(5)
    p = round(min(0.9999, max(0.0001, 1 / (1 + math.exp(-odds)))), 4)
    if p >= 0.995:
        return "BREAK", p, "The recorded transaction features triggered the highest alert.", tags
    if p >= 0.5:
        reason = ("Funds linked to a reported key loss moved. The review found no matching custody record."
                  if tier == "1A" else "The recorded transaction features raised the rule score.")
        return "HIGH", p, reason, tags
    if p >= 0.05 or (tier in {"3A", "3B"} and _yes(f.get("in_band_patoshi"))):
        return "WATCH", p, "The available evidence does not identify who moved the funds.", tags
    return "OWNER", p, "Spend pattern is consistent with owner activity.", tags


def _canonical(event, metadata):
    # Signing the metadata binds the signing time and key ID to this event.
    return json.dumps({**event, "oracle": metadata}, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def score_event(payload: dict, keys: dict) -> dict:
    verdict, probability, reason, tags = _classify(payload)
    severity = {"OWNER": "INFO", "CUSTODY": "INFO", "CREATOR": "WATCH", "WATCH": "WATCH",
                "HIGH": "HIGH", "BREAK": "CODE_BLACK"}[verdict]
    event = dict(payload, verdict=verdict, severity=severity, p_break=probability,
                 p_owner=round(1 - probability, 4), reason_short=reason, fingerprint_tags=tags,
                 verdict_locked=False, alarm_only=False)
    return sign_event(event, keys)


def sign_event(event, keys):
    meta = dict(algorithm="Ed25519", key_id=keys["oracle_key_id"],
                signed_at=datetime.now(timezone.utc).isoformat())
    data = _canonical(event, meta)
    private = serialization.load_pem_private_key(keys["oracle_private_pem"].encode(), password=None)
    event["oracle"] = dict(meta, payload_sha256=hashlib.sha256(data).hexdigest(),
                           signature_b64=base64.b64encode(private.sign(data)).decode())
    return event


def _decode(value):
    raw = base64.b64decode(value, validate=True)
    if base64.b64encode(raw).decode() != value:
        raise ValueError("Noncanonical base64")
    return raw


def verify_oracle_envelope(event: dict, public_key_b64: str) -> bool:
    if not isinstance(event, dict) or not isinstance(event.get("oracle"), dict):
        return False
    try:
        body = dict(event)
        meta = dict(body.pop("oracle"))
        signature = _decode(meta.pop("signature_b64"))
        digest = meta.pop("payload_sha256")
        raw = _decode(public_key_b64)
        if (set(meta) != {"algorithm", "key_id", "signed_at"} or meta["algorithm"] != "Ed25519"
                or meta["key_id"] != hashlib.sha256(raw).hexdigest()[:16]):
            return False
        data = _canonical(body, meta)
        if digest != hashlib.sha256(data).hexdigest():
            return False
        Ed25519PublicKey.from_public_bytes(raw).verify(signature, data)
        return True
    except (TypeError, ValueError, KeyError, InvalidSignature, RecursionError):
        return False
