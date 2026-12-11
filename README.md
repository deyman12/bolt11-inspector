# BOLT11 Inspector

Decode a Lightning invoice before you pay it: amount, description, expiry, payment hash, network. Fully offline.

Standard library only. Offline. No dependencies.

## Install

```bash
pip install git+https://github.com/deyman12/bolt11-inspector.git
```

## Usage

```bash
bolt11-inspector decode lnbc2500u1p...
bolt11-inspector decode lightning:lnbc2500u1p... --json
```

## Notes

- Handles mainnet, testnet, regtest and signet prefixes, amountless invoices, description-hash invoices, and reports whether the invoice is already expired.
- Signature verification is out of scope: this inspects, it does not authenticate the payee. Your wallet still does that.
- The `encode` command builds unsigned test invoices for parser development; they are not payable.

## License

MIT
