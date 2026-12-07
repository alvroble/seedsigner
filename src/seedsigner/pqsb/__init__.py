"""PQSB (Practical Quantum Safe Bitcoin) support for SeedSigner: a reference design.

EXPERIMENTAL. Not audited, not for real funds. See docs/pqsb.md.

The modules ecc, predicate, script, tx, p2wsh, p2wsh_pins and model are copied from the PQSB reference implementation
(https://github.com/EspressoSystems/PQSB, pqai-btc-everything/implementation-app/qsb2, commit d021ad90) for private
testing. The only change is a pure-Python RIPEMD160 fallback in script.py (and its use in model.py) for OpenSSL builds
without RIPEMD160. The upstream repository carries no license file: do not redistribute this package.

vault.py is new: vaults derived from the seed, the PSBT fields, and the signer.
"""
