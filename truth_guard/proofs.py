# -*- coding: utf-8 -*-
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Дерево Меркла и автономная проверка криптографических квитанций прогнозов (Ed25519 + SHA-256)."""
from __future__ import annotations

import hashlib
import json
from typing import Any

from solders.pubkey import Pubkey
from solders.signature import Signature


def canonical_json(obj: dict[str, Any]) -> str:
    """Детерминированная JSON-сериализация для воспроизводимого SHA-256."""
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha256_hex(raw: bytes | str) -> str:
    data = raw.encode("utf-8") if isinstance(raw, str) else raw
    return hashlib.sha256(data).hexdigest()


def _hash_pair(left_hex: str, right_hex: str) -> str:
    # Отсортированная пара позволяет не зависеть от стороны листа при компактном доказательстве
    a, b = (left_hex, right_hex) if left_hex <= right_hex else (right_hex, left_hex)
    return hashlib.sha256(bytes.fromhex(a) + bytes.fromhex(b)).hexdigest()


def build_merkle_tree(leaves_hex: list[str]) -> tuple[str, dict[str, list[str]]]:
    """Построить корень Меркла и доказательства включения для списка SHA-256 хешей."""
    if not leaves_hex:
        empty = sha256_hex(b"")
        return empty, {}
    unique = sorted({h.lower() for h in leaves_hex})
    proofs: dict[str, list[str]] = {h: [] for h in unique}

    level: list[tuple[str, list[str]]] = [(h, [h]) for h in unique]
    while len(level) > 1:
        next_level: list[tuple[str, list[str]]] = []
        for i in range(0, len(level), 2):
            left_hash, left_members = level[i]
            if i + 1 < len(level):
                right_hash, right_members = level[i + 1]
            else:
                right_hash, right_members = left_hash, []
            parent = _hash_pair(left_hash, right_hash)
            if right_members:
                for m in left_members:
                    proofs[m].append(right_hash)
                for m in right_members:
                    proofs[m].append(left_hash)
            next_level.append((parent, left_members + right_members))
        level = next_level
    return level[0][0], proofs


def verify_merkle_proof(leaf_hex: str, merkle_root: str, siblings: list[str]) -> bool:
    """Проверяет включение листа SHA-256 в корень Меркла."""
    cur = leaf_hex.lower()
    for sib in siblings:
        cur = _hash_pair(cur, sib.lower())
    return cur == merkle_root.lower()


def verify_receipt_offline(receipt: dict[str, Any], expected_signer: str | None = None) -> dict[str, Any]:
    """Автономно проверяет экспортную квитанцию (SHA-256, Ed25519 подпись и опционально Merkle Proof)."""
    payload = receipt.get("payload")
    forecast = receipt.get("forecast") or {}
    if not isinstance(payload, dict) or not forecast:
        return {"valid": False, "error": "Receipt missing payload or forecast metadata"}

    canon = canonical_json(payload)
    expected_sha = sha256_hex(canon)
    recorded_sha = str(forecast.get("forecast_sha256") or "")
    sha_ok = bool(recorded_sha) and expected_sha == recorded_sha

    sig_ok = False
    try:
        pk = Pubkey.from_string(str(forecast.get("signer_pubkey") or ""))
        sig = Signature.from_string(str(forecast.get("signature_b58") or ""))
        sig_ok = sig.verify(pk, canon.encode("utf-8"))
    except Exception:
        sig_ok = False

    merkle_ok: bool | None = None
    merkle_root = receipt.get("merkle_root")
    merkle_proof = receipt.get("merkle_proof")
    if isinstance(merkle_root, str) and isinstance(merkle_proof, list):
        merkle_ok = verify_merkle_proof(expected_sha, merkle_root, [str(x) for x in merkle_proof])

    # Ключ в квитанции вписывает тот, кто её сделал: он доказывает целостность, но не автора. Автора подтверждает
    # только ключ, полученный отдельно, — expected_signer.
    signer_ok = None if not expected_signer else forecast.get("signer_pubkey") == expected_signer
    all_ok = sha_ok and sig_ok and (merkle_ok is not False) and (signer_ok is not False)
    return {
        "valid": all_ok,
        "sha256_match": sha_ok,
        "ed25519_valid": sig_ok,
        "merkle_valid": merkle_ok,
        "forecast_sha256": expected_sha,
        "signer_pubkey": forecast.get("signer_pubkey"),
        "signer_trusted": signer_ok,
        "note": None if signer_ok else ("signed by a different key than expected" if signer_ok is False else "content and signature are intact; the author is not confirmed: pass the signer key you trust"),
    }
