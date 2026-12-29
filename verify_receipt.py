#!/usr/bin/env python3
"""Verify a signed x402 call receipt — offline, verify-only.

Some x402 sellers attach a signed receipt to every paid response, in an
``X-MANTECLAW-RECEIPT`` header (base64-encoded JSON). The receipt binds,
under one Ed25519 signature:

  - the settlement transaction hash,
  - the SHA-256 digest of the exact response body bytes served,
  - a unique call ID,
  - plus rail / network / resource / amount / asset / payer / payTo /
    timestamp / payment fingerprint / signing key ID.

This tool is the buyer-side half: given the receipt header, the exact
response body bytes, and the seller's public key, it checks that the
receipt is genuine and that it describes the response you actually
received. It can only verify — there is deliberately no signing code
path here, and no private key is accepted, defaulted, or read from the
environment.

Canonical form: the receipt object WITHOUT the ``signature`` field,
serialised as JSON with sorted keys and separators (",", ":"),
UTF-8 encoded (ensure_ascii=False). The signature is Ed25519 over
those bytes, base64-encoded in the ``signature`` field.

The seller publishes verification material at ``/.well-known/receipt-key``
on the service origin: a JSON document with ``public_key`` (raw 32-byte
Ed25519 public key, base64), ``key_id``, the receipt format, and the
verify steps. Pass ``--key-url https://seller.example`` (or the full
URL of the key document) and this tool fetches it for you.

Usage:
    # Verify a receipt against a public key you already have:
    python3 verify_receipt.py --receipt '<base64 header value>' \\
        --body-file response.bin --pubkey '<base64 public key>'

    # Fetch the key from the seller, and also pin the settlement hash
    # to the payment you made:
    python3 verify_receipt.py --receipt-file receipt.txt \\
        --body-file response.bin --key-url https://seller.example \\
        --expect-settlement 0xabc123...

    # Replay check: refuse a receipt whose payment fingerprint already
    # appears in a seen-fingerprint file (one per line, or a JSONL
    # used-settlement registry with "fingerprint" fields):
    python3 verify_receipt.py ... --seen-file seen-fingerprints.txt

Exit codes: 0 = PASS, 1 = FAIL (verification did not hold),
2 = input/usage error (unparseable receipt, missing key, ...).

Dependencies: none required. If the ``cryptography`` or ``nacl``
package is importable it is used for the Ed25519 check; otherwise a
bundled pure-Python Ed25519 verifier (RFC 8032, verify-only) is used.
"""

import argparse
import base64
import hashlib
import json
import sys
import urllib.request

RECEIPT_HEADER = "X-MANTECLAW-RECEIPT"
KEY_WELL_KNOWN_PATH = "/.well-known/receipt-key"


# ---------------------------------------------------------------------
# Canonical form + key id (the spec, mirrored from the seller's docs)
# ---------------------------------------------------------------------

def canonical_form(receipt: dict) -> bytes:
    """Serialise a receipt for signature checking: drop ``signature``,
    JSON with sorted keys, compact separators, UTF-8."""
    unsigned = {k: v for k, v in receipt.items() if k != "signature"}
    return json.dumps(unsigned, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def key_id_for(public_key: bytes) -> str:
    """The key id is derived from the public key itself, so a receipt's
    claimed key id can be checked against the key you were given."""
    return "manteclaw-receipts-" + hashlib.sha256(public_key).hexdigest()[:12]


def decode_receipt(header_value: str) -> dict:
    """Base64-decode the header value and parse the receipt JSON."""
    raw = base64.b64decode(header_value.strip(), validate=True)
    receipt = json.loads(raw.decode("utf-8"))
    if not isinstance(receipt, dict):
        raise ValueError("receipt JSON is not an object")
    return receipt


# ---------------------------------------------------------------------
# Ed25519 verification: cryptography -> nacl -> pure-Python fallback
# ---------------------------------------------------------------------

def _verify_cryptography(pub: bytes, msg: bytes, sig: bytes) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PublicKey,
    )
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)
        return True
    except InvalidSignature:
        return False


def _verify_nacl(pub: bytes, msg: bytes, sig: bytes) -> bool:
    from nacl.exceptions import BadSignatureError
    from nacl.signing import VerifyKey
    try:
        VerifyKey(pub).verify(msg, sig)
        return True
    except BadSignatureError:
        return False


# --- Pure-Python Ed25519 verification (RFC 8032 reference maths). ----
# Verify-only: there is no signing or key-generation code here.
_Q = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_D * y * y + 1, _Q - 2, _Q) % _Q
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = (x * _I) % _Q
    if x % 2 != 0:
        x = _Q - x
    return x


_BY = (4 * pow(5, _Q - 2, _Q)) % _Q
_B = [_xrecover(_BY) % _Q, _BY]


def _edwards(P, Q):
    x1, y1 = P
    x2, y2 = Q
    denom = pow(1 + _D * x1 * x2 * y1 * y2, _Q - 2, _Q)
    x3 = (x1 * y2 + x2 * y1) * denom % _Q
    denom = pow(1 - _D * x1 * x2 * y1 * y2, _Q - 2, _Q)
    y3 = (y1 * y2 + x1 * x2) * denom % _Q
    return [x3, y3]


def _scalarmult(P, e: int):
    if e == 0:
        return [0, 1]
    Q = _scalarmult(P, e // 2)
    Q = _edwards(Q, Q)
    if e & 1:
        Q = _edwards(Q, P)
    return Q


def _decode_point(s: bytes):
    y = int.from_bytes(s, "little") & ((1 << 255) - 1)  # low 255 bits
    sign = (s[31] >> 7) & 1
    x = _xrecover(y)
    if (x & 1) != sign:
        x = _Q - x
    return [x, y]


def _encode_point(P) -> bytes:
    x, y = P
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    out = bytearray(32)
    for i in range(256):
        if bits[i]:
            out[i // 8] |= 1 << (i % 8)
    return bytes(out)


def _verify_pure_python(pub: bytes, msg: bytes, sig: bytes) -> bool:
    if len(sig) != 64 or len(pub) != 32:
        return False
    try:
        R = _decode_point(sig[:32])
        A = _decode_point(pub)
    except Exception:
        return False
    S = int.from_bytes(sig[32:], "little")
    if S >= _L:
        return False
    h = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(),
                       "little")
    return _scalarmult(_B, S) == _edwards(R, _scalarmult(A, h))


_BACKENDS = (_verify_cryptography, _verify_nacl, _verify_pure_python)


def verify_signature(public_key: bytes, message: bytes,
                     signature: bytes) -> bool:
    """Ed25519 verify via the first available backend. The pure-Python
    fallback always works, so this never fails for a missing package."""
    for backend in _BACKENDS:
        try:
            return backend(public_key, message, signature)
        except ImportError:
            continue
    return False  # pragma: no cover - the fallback cannot ImportError


# ---------------------------------------------------------------------
# Key material loading
# ---------------------------------------------------------------------

def parse_public_material(doc) -> tuple:
    """Accept a base64 public key string, or a /.well-known/receipt-key
    JSON document (dict or JSON text). Returns (pub_bytes, key_id|None).
    """
    if isinstance(doc, (bytes, bytearray)):
        doc = doc.decode("utf-8")
    if isinstance(doc, str):
        text = doc.strip()
        try:
            parsed = json.loads(text)
        except Exception:
            parsed = None
        if isinstance(parsed, dict):
            doc = parsed
        else:
            pub = base64.b64decode(text, validate=True)
            if len(pub) != 32:
                raise ValueError("public key is not 32 bytes")
            return pub, None
    if isinstance(doc, dict):
        pub_b64 = doc.get("public_key")
        if not pub_b64:
            raise ValueError("key document has no 'public_key' field")
        pub = base64.b64decode(pub_b64, validate=True)
        if len(pub) != 32:
            raise ValueError("public key is not 32 bytes")
        return pub, doc.get("key_id")
    raise ValueError("unrecognised public-key material")


def fetch_public_material(url: str) -> tuple:
    """Fetch the seller's key document. ``url`` may be the service
    origin (the well-known path is appended) or the document URL."""
    if "/.well-known/" not in url:
        url = url.rstrip("/") + KEY_WELL_KNOWN_PATH
    req = urllib.request.Request(
        url, headers={"User-Agent": "x402-signed-receipt-verifier"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return parse_public_material(resp.read())


# ---------------------------------------------------------------------
# The verification itself
# ---------------------------------------------------------------------

def load_seen_fingerprints(path: str) -> set:
    """Load already-seen payment fingerprints from a text file (one per
    line) or a JSONL used-settlement registry (records with a
    'fingerprint' or 'payment_fingerprint' field)."""
    seen = set()
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            if line.startswith("{"):
                try:
                    rec = json.loads(line)
                except Exception:
                    continue
                fp = rec.get("fingerprint") or rec.get("payment_fingerprint")
                if fp:
                    seen.add(fp)
            else:
                seen.add(line)
    return seen


def verdict_label(receipt: dict) -> str:
    """Native-vs-backfilled provenance label (Dec 29, 2026).

    "native" only when the signed receipt itself carries
    verdict_label="native" (bound in the signature at issuance).
    A receipt lacking the field -- everything issued before the
    label existed -- reads as "backfilled": provenance not
    attested at issuance, which is not a validity failure. The
    label is authenticated only when the signature verifies."""
    label = receipt.get("verdict_label")
    return label if label in ("native", "backfilled") else "backfilled"


def verify_receipt(receipt: dict, body: bytes, public_key: bytes,
                   doc_key_id: str = None,
                   expect_settlement: str = None,
                   seen_fingerprints: set = None) -> tuple:
    """Run every check. Returns (ok, reason, checks) where reason is
    'ok' on success or a short machine-readable failure string, and
    checks maps each check name to True/False."""
    checks = {}

    signature_b64 = receipt.get("signature")
    if not signature_b64:
        return False, "missing_signature", checks
    try:
        signature = base64.b64decode(signature_b64, validate=True)
    except Exception:
        return False, "signature_not_base64", checks
    if len(signature) != 64:
        return False, "signature_wrong_length", checks

    # Key identity: the receipt's key id must be the one derived from
    # the public key, and must match the seller's published document
    # when one was supplied.
    derived = key_id_for(public_key)
    claimed = receipt.get("key_id")
    checks["key_id_matches_key"] = (claimed is None or claimed == derived)
    if not checks["key_id_matches_key"]:
        return False, "key_id_mismatch", checks
    if doc_key_id is not None:
        checks["key_id_matches_document"] = (doc_key_id == derived)
        if not checks["key_id_matches_document"]:
            return False, "key_document_key_id_mismatch", checks

    checks["signature_valid"] = verify_signature(
        public_key, canonical_form(receipt), signature)
    if not checks["signature_valid"]:
        return False, "signature_invalid", checks

    digest = hashlib.sha256(body).hexdigest()
    checks["response_sha256_matches"] = (
        receipt.get("response_sha256") == digest)
    if not checks["response_sha256_matches"]:
        return False, "response_body_mismatch", checks

    if expect_settlement is not None:
        checks["settlement_matches"] = (
            receipt.get("settlement_hash") == expect_settlement)
        if not checks["settlement_matches"]:
            return False, "settlement_mismatch", checks

    if seen_fingerprints is not None:
        fingerprint = receipt.get("payment_fingerprint")
        checks["not_replayed"] = fingerprint not in seen_fingerprints
        if not checks["not_replayed"]:
            return False, "replayed_fingerprint", checks

    return True, "ok", checks


# ---------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------

def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="Verify a signed x402 call receipt (verify-only).")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--receipt", help="base64 receipt header value")
    src.add_argument("--receipt-file", help="file holding the header value")
    body = ap.add_mutually_exclusive_group(required=True)
    body.add_argument("--body-file", help="file with the exact response body bytes")
    body.add_argument("--body-text", help="response body as text (UTF-8)")
    key = ap.add_mutually_exclusive_group(required=True)
    key.add_argument("--pubkey", help="base64 raw Ed25519 public key")
    key.add_argument("--pubkey-file",
                     help="file with the base64 key or the key JSON document")
    key.add_argument("--key-url",
                     help="service origin or full /.well-known/receipt-key URL")
    ap.add_argument("--expect-settlement",
                    help="settlement tx hash the receipt must name")
    ap.add_argument("--seen-file",
                    help="file of already-seen payment fingerprints "
                         "(text lines or JSONL registry) for replay checks")
    ap.add_argument("--json", action="store_true",
                    help="print the verdict as JSON")
    args = ap.parse_args(argv)

    try:
        header_value = args.receipt
        if args.receipt_file:
            with open(args.receipt_file, "r", encoding="utf-8") as f:
                header_value = f.read().strip()
        receipt = decode_receipt(header_value)

        if args.body_file:
            with open(args.body_file, "rb") as f:
                body_bytes = f.read()
        else:
            body_bytes = args.body_text.encode("utf-8")

        doc_key_id = None
        if args.pubkey:
            public_key, doc_key_id = parse_public_material(args.pubkey)
        elif args.pubkey_file:
            with open(args.pubkey_file, "r", encoding="utf-8") as f:
                public_key, doc_key_id = parse_public_material(f.read())
        else:
            public_key, doc_key_id = fetch_public_material(args.key_url)

        seen = (load_seen_fingerprints(args.seen_file)
                if args.seen_file else None)
    except Exception as exc:  # input problems are usage errors, not FAILs
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    ok, reason, checks = verify_receipt(
        receipt, body_bytes, public_key, doc_key_id=doc_key_id,
        expect_settlement=args.expect_settlement,
        seen_fingerprints=seen)

    if args.json:
        print(json.dumps({
            "verdict": "PASS" if ok else "FAIL",
            "reason": reason,
            "checks": checks,
            "verdict_label": verdict_label(receipt),
            "call_id": receipt.get("call_id"),
            "settlement_hash": receipt.get("settlement_hash"),
            "key_id": receipt.get("key_id"),
        }, indent=2))
    elif ok:
        print(f"PASS — receipt {receipt.get('call_id')} verified: "
              f"signature valid, body digest matches"
              + (", settlement matches" if args.expect_settlement else "")
              + (", not replayed" if seen is not None else "")
              + f" (settlement {receipt.get('settlement_hash')}, "
                f"key {receipt.get('key_id')}, "
                f"verdict_label {verdict_label(receipt)}).")
    else:
        print(f"FAIL — {reason}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
