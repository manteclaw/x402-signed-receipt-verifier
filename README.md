# x402-signed-receipt-verifier

Verify, offline, that a paid [x402](https://www.x402.org) call really
delivered what you paid for.

Some x402 sellers attach a **signed receipt** to every paid response.
Instead of trusting a bare `200 OK`, the buyer gets a receipt that
binds — under one Ed25519 signature — the settlement transaction hash,
the SHA-256 digest of the exact response body bytes, and a unique call
ID. This tool is the buyer-side verifier for that receipt format: give
it the receipt header, the response body you received, and the
seller's public key, and it tells you PASS or FAIL, with a reason.

It is **verify-only by design**. There is no signing code path, and no
private key is accepted, defaulted, or read from the environment. The
signing half stays server-side, where it belongs.

## The receipt format

A paid response carries the receipt in the `X-MANTECLAW-RECEIPT`
header: a base64-encoded JSON object.

| Field | Meaning |
|---|---|
| `type` | `manteclaw-x402-receipt` |
| `version` | `1` |
| `call_id` | Unique ID for this call |
| `issued_at` | UTC timestamp, `YYYY-MM-DDTHH:MM:SSZ` |
| `rail` / `network` | Chain rail name / CAIP-2 network id |
| `resource` / `method` | The paid endpoint path and HTTP method |
| `amount` / `asset` | What was paid, and the asset contract/mint |
| `pay_to` / `payer` | Recipient and payer of the settlement |
| `settlement_hash` | On-chain settlement transaction hash |
| `response_sha256` | SHA-256 of the exact response body bytes |
| `payment_fingerprint` | SHA-256 of the payment header presented |
| `key_id` | Signing key id (derived from the public key, see below) |
| `algorithm` | `Ed25519` |
| `signature` | Base64 Ed25519 signature over the canonical form |

**Canonical form:** the receipt object *without* the `signature`
field, serialised as JSON with sorted keys and separators `(",", ":")`,
UTF-8 encoded. The signature is Ed25519 over those bytes.

**Key id:** `manteclaw-receipts-` + the first 12 hex chars of
SHA-256(raw public key bytes) — so a receipt's claimed key id can be
checked against the key itself, not just against a document.

**Key document:** the seller publishes verification material at
`/.well-known/receipt-key` on the service origin: a JSON document with
`public_key` (raw 32-byte Ed25519 public key, base64), `key_id`, the
format description, and the verify steps.

## Verify steps (what the tool does)

1. Base64-decode the `X-MANTECLAW-RECEIPT` header and parse the JSON.
2. Check the receipt's `key_id` equals the id derived from the public
   key you were given (and the key document's `key_id`, if supplied).
3. Remove the `signature` field, re-serialise in the canonical form,
   and verify the Ed25519 signature against the public key.
4. Check `response_sha256` equals SHA-256 of the exact body bytes you
   received — a tampered body fails here even with a valid signature.
5. Optionally check `settlement_hash` against the settlement
   transaction for the payment you made (`--expect-settlement`).
6. Optionally check `payment_fingerprint` against a seen-fingerprint
   file (`--seen-file`): a fingerprint that already settled a call is
   flagged as a **replay**. (Server-side, re-presenting the same
   payment is refused with HTTP 402 `payment_replay_detected`, and the
   payment schemes are single-use on-chain — this check is the
   buyer-side mirror.)

## Usage

```bash
# Key fetched from the seller's well-known document:
python3 verify_receipt.py \
  --receipt 'eyJ0eXBlIjoibWFudGVjbGF3...' \
  --body-file response.bin \
  --key-url https://seller.example \
  --expect-settlement 0xabc123...

# Or with a public key you already hold:
python3 verify_receipt.py \
  --receipt-file receipt.txt \
  --body-file response.bin \
  --pubkey 'base64-public-key...' \
  --seen-file seen-fingerprints.txt

# Machine-readable verdict:
python3 verify_receipt.py ... --json
```

Exit codes: `0` = PASS, `1` = FAIL (with a reason such as
`signature_invalid`, `response_body_mismatch`, `settlement_mismatch`,
or `replayed_fingerprint`), `2` = input/usage error.

## Dependencies

None required. If the `cryptography` or `nacl` package is importable
it is used for the Ed25519 check; otherwise a bundled pure-Python
Ed25519 verifier (RFC 8032, verify-only) is used.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

The tests generate a **throwaway** Ed25519 keypair in memory per run,
sign fixture receipts with it, and discard it: a valid receipt passes,
a tampered body fails, a tampered signature fails, a wrong settlement
hash fails, and a replayed payment fingerprint is flagged. No real
signing key appears in this repository, in fixtures, or anywhere else
— test keys are generated fixtures only.

## Why this exists

Signed receipts went live on the Manteclaw x402 services on
Dec 14, 2026, on all five rails (Base, Solana, XRPL, Cardano,
Polygon): tamper fails, replay is refused on each rail. Publishing the
verifier is what makes that claim checkable by anyone — a receipt
scheme only becomes a reason to buy from a seller if buyers can verify
it themselves, with code the seller doesn't control at verify time.

## License

MIT — see `LICENSE`.

---
<!-- manteclaw-funnel -->
**More from Manteclaw:** free MCP server with 100 tools (no API key) — add `https://manteclaw-mcp-lite.fly.dev/mcp` to your MCP client. Paid per-call x402 APIs (signed receipts, five chains): https://manteclaw-x402.fly.dev/ · Offline dev-tool bundles: [Protocol Dev Toolkit](https://payhip.com/b/ek1vQ) and more at https://payhip.com/Manteclaw
