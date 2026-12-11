import hashlib
import sys
sys.path.insert(0, "src")
from bolt11_inspector.bolt11 import encode_invoice
from bolt11_inspector.cli import decode


def _invoice():
    return encode_invoice(
        "2500u", 1700000000,
        hashlib.sha256(b"lab preimage").digest(),
        "lab coffee", expiry=600)


def test_decode_round_trip():
    result = decode(_invoice())
    assert result["amount_msat"] == 250_000_000
    assert result["amount_sat"] == 250_000
    assert result["description"] == "lab coffee"
    assert result["expiry_seconds"] == 600
    assert result["network"] == "mainnet"
    assert result["expired"] is True


def test_corruption_rejected():
    invoice = _invoice()
    corrupted = invoice[:-1] + ("q" if invoice[-1] != "q"
                                else "p")
    try:
        decode(corrupted)
        assert False
    except ValueError:
        pass


if __name__ == "__main__":
    import traceback
    failed = 0
    for _name, _fn in sorted(globals().items()):
        if _name.startswith("test_") and callable(_fn):
            try:
                _fn()
                print(f"PASS {_name}")
            except Exception:
                failed += 1
                traceback.print_exc()
    raise SystemExit(1 if failed else 0)
