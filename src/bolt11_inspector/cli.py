"""BOLT11 Inspector CLI: decode before you pay.

Shows amount, description, expiry and payment hash of
a Lightning invoice, fully offline. Signature
verification is out of scope: this is an inspector,
not a wallet.
"""
import argparse
import datetime
import hashlib
import json
import sys
import time

from bolt11_inspector.bolt11 import (amount_to_msat,
                                     encode_invoice)
from bolt11_inspector.segwit import (CHARSET,
                                     _convertbits,
                                     _hrp_expand,
                                     _polymod)

PREFIXES = {"lnbc": "mainnet", "lntb": "testnet",
            "lnbcrt": "regtest", "lnsb": "signet"}


def decode(invoice: str) -> dict:
    invoice = invoice.strip().lower()
    if invoice.startswith("lightning:"):
        invoice = invoice[len("lightning:"):]
    pos = invoice.rfind("1")
    if pos < 1:
        raise ValueError("not a bech32 invoice")
    hrp, body = invoice[:pos], invoice[pos + 1:]
    try:
        values = [CHARSET.index(c) for c in body]
    except ValueError:
        raise ValueError("invalid bech32 characters")
    if _polymod(_hrp_expand(hrp) + values) != 1:
        raise ValueError("bech32 checksum mismatch")
    network = next((name for prefix, name in
                    PREFIXES.items()
                    if hrp.startswith(prefix)), None)
    if network is None:
        raise ValueError(f"unknown invoice prefix {hrp!r}")
    prefix = max((p for p in PREFIXES
                  if hrp.startswith(p)), key=len)
    amount_text = hrp[len(prefix):]
    data = values[:-6]
    if len(data) < 7 + 104:
        raise ValueError("invoice too short")
    timestamp = 0
    for v in data[:7]:
        timestamp = timestamp * 32 + v
    rest = data[7:-104]
    fields = {}
    i = 0
    while i + 3 <= len(rest):
        tag = rest[i]
        length = rest[i + 1] * 32 + rest[i + 2]
        fields.setdefault(tag, []).append(
            rest[i + 3:i + 3 + length])
        i += 3 + length

    def field_bytes(tag):
        if tag not in fields:
            return None
        return bytes(_convertbits(fields[tag][0], 5, 8,
                                  pad=False))

    def field_int(tag, default=None):
        if tag not in fields:
            return default
        value = 0
        for v in fields[tag][0]:
            value = value * 32 + v
        return value

    description = field_bytes(13)
    expiry = field_int(6, 3600)
    result = {
        "network": network,
        "amount_msat": amount_to_msat(amount_text)
        if amount_text else None,
        "timestamp": timestamp,
        "timestamp_iso": datetime.datetime.fromtimestamp(
            timestamp, datetime.timezone.utc).isoformat(),
        "expiry_seconds": expiry,
        "expires_iso": datetime.datetime.fromtimestamp(
            timestamp + expiry,
            datetime.timezone.utc).isoformat(),
        "expired": time.time() > timestamp + expiry,
        "payment_hash": (field_bytes(1) or b"").hex()
        or None,
        "description": description.decode(
            errors="replace") if description else None,
        "description_hash": (field_bytes(23) or b"").hex()
        or None,
        "min_final_cltv_expiry": field_int(24),
    }
    if result["amount_msat"] is not None:
        result["amount_sat"] = result["amount_msat"] / 1000
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="bolt11-inspector")
    sub = parser.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("decode")
    d.add_argument("invoice")
    d.add_argument("--json", action="store_true")
    e = sub.add_parser("encode",
                       help="build an UNSIGNED invoice "
                            "for testing parsers")
    e.add_argument("--amount-sat", type=int, required=True)
    e.add_argument("--description", default="")
    e.add_argument("--expiry", type=int, default=3600)
    args = parser.parse_args(argv)

    if args.cmd == "encode":
        payment_hash = hashlib.sha256(
            b"bolt11-inspector demo preimage").digest()
        amount_text = f"{args.amount_sat * 10}n" \
            if args.amount_sat % 100 else \
            f"{args.amount_sat // 100}u"
        invoice = encode_invoice(
            amount_text, int(time.time()), payment_hash,
            args.description, expiry=args.expiry)
        print(invoice)
        print("warning: unsigned test invoice, not "
              "payable", file=sys.stderr)
        return 0
    try:
        result = decode(args.invoice)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        for key, value in result.items():
            if value is not None:
                print(f"{key:24} {value}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
