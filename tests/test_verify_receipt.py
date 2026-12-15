#!/usr/bin/env python3
"""Tests for verify_receipt.py.

All key material in these tests is THROWAWAY: each test run generates
a fresh random Ed25519 keypair in memory, signs fixture receipts with
it, and discards it. No real signing key appears here — the production
receipt key exists only on the seller's servers.

Signing helper: uses ``cryptography`` when importable, otherwise a
compact pure-Python RFC 8032 implementation (test-only; the shipped
verifier itself never signs).
"""

import base64
import hashlib
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import verify_receipt as vr  # noqa: E402


# --- throwaway key generation + signing (test fixtures only) ---------

def _pure_sign(seed: bytes, msg: bytes):
    """RFC 8032 Ed25519 signing, pure Python. Test fixtures only."""
    q = 2 ** 255 - 19
    l = 2 ** 252 + 27742317777372353535851937790883648493
    d = (-121665 * pow(121666, q - 2, q)) % q

    def xrecover(y):
        xx = (y * y - 1) * pow(d * y * y + 1, q - 2, q) % q
        x = pow(xx, (q + 3) // 8, q)
        if (x * x - xx) % q != 0:
            x = (x * pow(2, (q - 1) // 4, q)) % q
        if x % 2 != 0:
            x = q - x
        return x

    def edwards(P, Q):
        x1, y1 = P
        x2, y2 = Q
        x3 = (x1 * y2 + x2 * y1) * pow(1 + d * x1 * x2 * y1 * y2, q - 2, q) % q
        y3 = (y1 * y2 + x1 * x2) * pow(1 - d * x1 * x2 * y1 * y2, q - 2, q) % q
        return [x3, y3]

    def scalarmult(P, e):
        if e == 0:
            return [0, 1]
        Q = scalarmult(P, e // 2)
        Q = edwards(Q, Q)
        if e & 1:
            Q = edwards(Q, P)
        return Q

    def encode_point(P):
        x, y = P
        bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
        out = bytearray(32)
        for i in range(256):
            if bits[i]:
                out[i // 8] |= 1 << (i % 8)
        return bytes(out)

    By = (4 * pow(5, q - 2, q)) % q
    B = [xrecover(By) % q, By]
    h = hashlib.sha512(seed).digest()
    a = 2 ** 254 + sum(2 ** i * ((h[i // 8] >> (i % 8)) & 1)
                       for i in range(3, 254))
    pub = encode_point(scalarmult(B, a))
    r = int.from_bytes(hashlib.sha512(h[32:] + msg).digest(),
                       "little") % l
    R = scalarmult(B, r)
    S = (r + int.from_bytes(hashlib.sha512(encode_point(R) + pub + msg)
                            .digest(), "little") * a) % l
    return pub, encode_point(R) + S.to_bytes(32, "little")


def make_keypair():
    """Return (sign_fn, pub_bytes) for a fresh throwaway keypair."""
    seed = os.urandom(32)
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
        )
        sk = Ed25519PrivateKey.from_private_bytes(seed)
        pub = sk.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return sk.sign, pub
    except ImportError:
        pub, _ = _pure_sign(seed, b"")
        return (lambda msg: _pure_sign(seed, msg)[1]), pub


BODY = b'{"answer":"the paid response body"}'
SETTLEMENT = "0x" + "ab" * 32
FINGERPRINT = "sha256:" + hashlib.sha256(b"fixture-payment").hexdigest()


def make_receipt(sign, pub, body=BODY, **overrides):
    receipt = {
        "type": "manteclaw-x402-receipt",
        "version": 1,
        "call_id": "00000000-1111-2222-3333-444444444444",
        "issued_at": "2026-12-14T00:00:00Z",
        "rail": "base",
        "network": "eip155:8453",
        "resource": "/example/paid-endpoint",
        "method": "POST",
        "amount": "10000",
        "asset": "0x0000000000000000000000000000000000000000",
        "pay_to": "0x0000000000000000000000000000000000000000",
        "payer": "0x0000000000000000000000000000000000000000",
        "settlement_hash": SETTLEMENT,
        "response_sha256": hashlib.sha256(body).hexdigest(),
        "payment_fingerprint": FINGERPRINT,
        "key_id": vr.key_id_for(pub),
        "algorithm": "Ed25519",
    }
    receipt.update(overrides)
    receipt["signature"] = base64.b64encode(
        sign(vr.canonical_form(receipt))).decode()
    return receipt


class VerifyReceiptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sign, pub = make_keypair()
        # staticmethod: a plain function stored on the class would bind
        # the test instance as its first argument on attribute access.
        cls.sign = staticmethod(sign)
        cls.pub = pub

    def test_valid_receipt_passes(self):
        receipt = make_receipt(self.sign, self.pub)
        ok, reason, checks = vr.verify_receipt(receipt, BODY, self.pub)
        self.assertTrue(ok, reason)
        self.assertEqual(reason, "ok")
        self.assertTrue(checks["signature_valid"])
        self.assertTrue(checks["response_sha256_matches"])

    def test_header_round_trip(self):
        receipt = make_receipt(self.sign, self.pub)
        header = base64.b64encode(json.dumps(
            receipt, separators=(",", ":"),
            ensure_ascii=False).encode("utf-8")).decode()
        decoded = vr.decode_receipt(header)
        ok, reason, _ = vr.verify_receipt(decoded, BODY, self.pub)
        self.assertTrue(ok, reason)

    def test_body_tamper_fails(self):
        receipt = make_receipt(self.sign, self.pub)
        ok, reason, _ = vr.verify_receipt(
            receipt, BODY + b" ", self.pub)
        self.assertFalse(ok)
        self.assertEqual(reason, "response_body_mismatch")

    def test_signature_tamper_fails(self):
        receipt = make_receipt(self.sign, self.pub)
        sig = bytearray(base64.b64decode(receipt["signature"]))
        sig[0] ^= 0x01
        receipt["signature"] = base64.b64encode(bytes(sig)).decode()
        ok, reason, _ = vr.verify_receipt(receipt, BODY, self.pub)
        self.assertFalse(ok)
        self.assertEqual(reason, "signature_invalid")

    def test_field_tamper_fails_signature(self):
        receipt = make_receipt(self.sign, self.pub)
        receipt["amount"] = "1"  # any signed-field change breaks the sig
        ok, reason, _ = vr.verify_receipt(receipt, BODY, self.pub)
        self.assertFalse(ok)
        self.assertEqual(reason, "signature_invalid")

    def test_wrong_key_fails(self):
        receipt = make_receipt(self.sign, self.pub)
        _, other_pub = make_keypair()
        ok, reason, _ = vr.verify_receipt(receipt, BODY, other_pub)
        self.assertFalse(ok)
        self.assertIn(reason, ("key_id_mismatch", "signature_invalid"))

    def test_settlement_match_and_mismatch(self):
        receipt = make_receipt(self.sign, self.pub)
        ok, _, _ = vr.verify_receipt(
            receipt, BODY, self.pub, expect_settlement=SETTLEMENT)
        self.assertTrue(ok)
        ok, reason, _ = vr.verify_receipt(
            receipt, BODY, self.pub, expect_settlement="0x" + "00" * 32)
        self.assertFalse(ok)
        self.assertEqual(reason, "settlement_mismatch")

    def test_replayed_fingerprint_flagged(self):
        receipt = make_receipt(self.sign, self.pub)
        ok, reason, _ = vr.verify_receipt(
            receipt, BODY, self.pub, seen_fingerprints={FINGERPRINT})
        self.assertFalse(ok)
        self.assertEqual(reason, "replayed_fingerprint")
        ok, _, _ = vr.verify_receipt(
            receipt, BODY, self.pub, seen_fingerprints={"sha256:other"})
        self.assertTrue(ok)

    def test_missing_signature_fails(self):
        receipt = make_receipt(self.sign, self.pub)
        del receipt["signature"]
        ok, reason, _ = vr.verify_receipt(receipt, BODY, self.pub)
        self.assertFalse(ok)
        self.assertEqual(reason, "missing_signature")

    def test_pure_python_backend_agrees(self):
        receipt = make_receipt(self.sign, self.pub)
        sig = base64.b64decode(receipt["signature"])
        msg = vr.canonical_form(receipt)
        self.assertTrue(vr._verify_pure_python(self.pub, msg, sig))
        self.assertFalse(vr._verify_pure_python(self.pub, msg + b"x", sig))

    def test_public_material_parsing(self):
        pub, kid = vr.parse_public_material(
            base64.b64encode(self.pub).decode())
        self.assertEqual(pub, self.pub)
        self.assertIsNone(kid)
        doc = {"public_key": base64.b64encode(self.pub).decode(),
               "key_id": vr.key_id_for(self.pub)}
        pub2, kid2 = vr.parse_public_material(json.dumps(doc))
        self.assertEqual(pub2, self.pub)
        self.assertEqual(kid2, vr.key_id_for(self.pub))

    def test_key_document_mismatch_fails(self):
        receipt = make_receipt(self.sign, self.pub)
        ok, reason, _ = vr.verify_receipt(
            receipt, BODY, self.pub, doc_key_id="manteclaw-receipts-wrong")
        self.assertFalse(ok)
        self.assertEqual(reason, "key_document_key_id_mismatch")


if __name__ == "__main__":
    unittest.main(verbosity=2)
