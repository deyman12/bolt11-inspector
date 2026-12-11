"""BOLT 11 Lightning invoices: bech32 payment requests.

A Lightning invoice is a bech32 string: human-readable
part `lnbc` plus an optional amount with a multiplier
(m = milli, u = micro, n = nano, p = pico BTC), then a
35-bit timestamp, tagged fields (payment hash,
description, expiry, payee pubkey), and a signature.
Amounts are denominated in millisatoshis internally, so
the multiplier arithmetic matters: 2500u is 250,000 sat,
and a `p` amount must be a multiple of 10 to land on a
whole millisatoshi.

This module encodes and decodes the invoice body
(signature field carried as fixed-length data; signature
verification against the payee key is out of scope and
stated as such). Round-trip and amount parsing are
verified, including rejection of a corrupted checksum.
"""
import hashlib

from bolt11_inspector.segwit import CHARSET, _convertbits, _hrp_expand, \
    _polymod, bech32_encode

_MULTIPLIERS = {"m": 10 ** 8, "u": 10 ** 5, "n": 10 ** 2,
                "p": 10 ** -1}  # millisatoshis per unit


def amount_to_msat(amount_text: str) -> int:
    if not amount_text:
        return None
    if amount_text[-1] in _MULTIPLIERS:
        value = int(amount_text[:-1])
        mult = _MULTIPLIERS[amount_text[-1]]
        if mult < 1:
            if value % 10:
                raise ValueError(
                    "pico amounts must be multiples of 10")
            return value // 10
        return value * mult
    return int(amount_text) * 10 ** 11  # whole BTC


def _int_to_5bit(value: int, count: int):
    return [(value >> (5 * (count - 1 - i))) & 31
            for i in range(count)]


def _5bit_to_int(values) -> int:
    out = 0
    for v in values:
        out = (out << 5) | v
    return out


def encode_invoice(amount_text: str, timestamp: int,
                   payment_hash: bytes, description: str,
                   expiry: int = 3600) -> str:
    hrp = "lnbc" + amount_text
    data = _int_to_5bit(timestamp, 7)
    # p: payment hash, 52 5-bit words
    data += [1, 1, 20]  # tag p=1, length 52 = 1*32+20
    data += _convertbits(payment_hash, 8, 5)
    # d: description
    desc5 = _convertbits(description.encode(), 8, 5)
    data += [13, len(desc5) // 32, len(desc5) % 32] + desc5
    # x: expiry
    exp5 = []
    value = expiry
    while value:
        exp5.insert(0, value & 31)
        value >>= 5
    exp5 = exp5 or [0]
    data += [6, len(exp5) // 32, len(exp5) % 32] + exp5
    # signature placeholder: 104 5-bit words (65 bytes)
    data += [0] * 104
    return bech32_encode(hrp, data)


def decode_invoice(invoice: str) -> dict:
    pos = invoice.rfind("1")
    hrp, body = invoice[:pos], invoice[pos + 1:]
    values = [CHARSET.index(c) for c in body]
    if _polymod(_hrp_expand(hrp) + values) != 1:
        raise ValueError("bech32 checksum mismatch")
    data = values[:-6]
    if not hrp.startswith("lnbc"):
        raise ValueError("not a mainnet invoice")
    amount_text = hrp[4:]
    timestamp = _5bit_to_int(data[:7])
    rest = data[7:-104]
    fields = {}
    i = 0
    while i < len(rest):
        tag = rest[i]
        length = rest[i + 1] * 32 + rest[i + 2]
        payload = rest[i + 3:i + 3 + length]
        fields[tag] = payload
        i += 3 + length
    payment_hash = bytes(_convertbits(fields[1], 5, 8,
                                      pad=False))
    description = bytes(_convertbits(fields[13], 5, 8,
                                     pad=False)).decode()
    expiry = _5bit_to_int(fields[6]) if 6 in fields else 3600
    return {
        "amount_msat": amount_to_msat(amount_text),
        "timestamp": timestamp,
        "payment_hash": payment_hash.hex(),
        "description": description,
        "expiry": expiry,
    }


def bolt11_demo() -> dict:
    payment_hash = hashlib.sha256(b"lab preimage").digest()
    invoice = encode_invoice("2500u", 1700000000,
                             payment_hash, "lab coffee",
                             expiry=600)
    decoded = decode_invoice(invoice)
    corrupted = invoice[:-1] + ("q" if invoice[-1] != "q"
                                else "p")
    try:
        decode_invoice(corrupted)
        checksum_rejects = False
    except ValueError:
        checksum_rejects = True
    return {
        "invoice_prefix": invoice[:12],
        "amount_msat": decoded["amount_msat"],
        "amount_sat": decoded["amount_msat"] // 1000,
        "roundtrip": decoded["payment_hash"]
        == payment_hash.hex()
        and decoded["description"] == "lab coffee"
        and decoded["expiry"] == 600
        and decoded["timestamp"] == 1700000000,
        "checksum_rejects_corruption": checksum_rejects,
        "pico_multiple_of_10": amount_to_msat("10000p"),
    }
