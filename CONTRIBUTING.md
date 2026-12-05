# Contributing to Crypto Canary

## Submit a verified address

Use the verified-address issue form to propose a public Bitcoin or Ethereum address. [Verified-address issue form](https://github.com/jconorgrogan/crypto-canary/issues/new?template=verified-address.yml)

Include the chain, address, proposed category (lost, burn, or canary), and the public evidence a reviewer needs to verify it. For Bitcoin outputs, include the transaction ID and output index. For a documented loss, link to the primary record. For a burn or canary, explain the construction and how a reviewer can reproduce the check with public data.

For a registry pull request, follow the record format in `bundle_data/registry/` and update affected public counts. Include only public addresses and evidence. Keep seed phrases, private keys, and sensitive ownership information out of submissions.

## Update methodology or snapshots

Document the source, snapshot block and UTC time, inclusion rules, and any changes in denominators or accounting. Keep the exposure history and census on the same snapshot block. Explain material changes in totals and include a reproducible check. Use the bundled public inputs for a public build.

## Test and rebuild

Set up Python 3.12 and install the dependencies using the [local setup steps](README.md#local-setup). From the repository root, run these commands.

```sh
python -m pip install -r requirements-test.txt
PYTHONDONTWRITEBYTECODE=1 python -m unittest discover -s tests -v
PYTHONDONTWRITEBYTECODE=1 python scripts/build_static_site.py
node --check frontend/app.js
node --check frontend/sw.js
node --check docs/app.js
```

Include the regenerated `docs/` files when a change affects the static site. Review the generated output before committing.

## Tier 4B operational security

Tier 4B is a private watch group. Keep its addresses, membership, source archive, selection criteria, and identifying details out of public commits, issues, pull requests, and generated artifacts. Only redacted aggregates already intended for publication may be included.
