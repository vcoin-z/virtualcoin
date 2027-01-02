# VirtualCoin: A Post-Quantum Cryptocurrency Design

Version 0.1 - Development Draft - December 2026

**Established 2016 | Relaunch 2026**

## 1. Abstract

VirtualCoin (VC) was originally launched in 2016.
The experimental 2026 implementation combines the UTXO
transaction model, post-quantum signatures, hardened-only
wallet derivation and native Yespower proof of work.

VirtualCoin uses an independent blockchain and does not
inherit the transaction history of its upstream projects.

The new production network has not yet been launched.
Historical VirtualCoin balances and transaction history
are not automatically carried forward.

## 2. Design Objectives

- Independent blockchain and network identity.
- CPU-accessible proof-of-work mining.
- Post-quantum transaction signature schemes.
- Deterministic wallet recovery.
- Predictable monetary issuance.
- Open-source development under the MIT license.

## 3. Cryptographic Architecture

The development implementation supports five signature
parameter sets:

| Signature scheme | Local signature size |
|---|---|
| Falcon-512 | Up to 666 bytes |
| Falcon-1024 | Up to 1,280 bytes |
| ML-DSA-44 | 2,420 bytes |
| ML-DSA-65 | 3,309 bytes |
| ML-DSA-87 | 4,627 bytes |

Falcon uses the inherited, maintained PQClean implementation.
Local Falcon signing size limits are not consensus limits.

Extended post-quantum consensus rules activate at height 1.

The system also implements SHA-512 witness scripts,
independent signature domains and hardened-only PQHD
deterministic wallet derivation.

## 4. Proof of Work

VirtualCoin uses native Yespower 1.0 mining.

- N = 2048
- r = 8
- Target spacing = 60 seconds
- Difficulty averaging window = 17 blocks

Difficulty is calculated using historical targets and
median-time-past measurements, with dampening and bounded
adjustments.

The first rolling difficulty calculation occurs at height 18.

Auxiliary proof of work and scrypt mining are disabled
on the public network configurations.

Yespower is CPU-accessible, but exclusive CPU mining
or permanent resistance to specialized hardware
is not guaranteed.

## 5. Monetary Policy

| Parameter | Value |
|---|---|
| Currency | VirtualCoin |
| Ticker | VC |
| Initial subsidy | 20 VC |
| Halving interval | 525,000 blocks |
| Target block spacing | 60 seconds |
| Scheduled issuance | Approximately 21 million VC |
| Money-range validation limit | 210 million VC |
| Decimal places | 8 |
| Genesis output | Zero and unspendable |
| Premine | None planned |
| Developer allocation | None planned |

The validation limit is not the scheduled monetary supply.

## 6. Network Parameters

| Parameter | Mainnet | Testnet |
|---|---|---|
| P2P port | 28755 | 28765 |
| RPC port | 28754 | 28764 |
| Network magic bytes | f3c9b7e2 | d7b4e9c3 |
| Standard Bech32 HRP | vc | tvc |
| PQ witness HRP | vq | tvq |

Development genesis timestamp: 1796872377.

Mainnet genesis block ID:

    c167e8a4b33a6423ed833516901a6c2b9d608aef5db1fe4a585c44cd76ca337e

Testnet genesis block ID:

    7accb21d973d4111ae3247ada4f20b7812451f0e49e6b2dd29609f53a7433d2f

Public seed nodes have not been configured.

## 7. Wallet Architecture

VirtualCoin implements hardened-only PQHD wallet derivation,
independent address encodings, message signing domains
and PSBT proprietary identifiers.

The development mainnet PQHD coin type is 22083.
This is a project-specific value, not an asserted
official SLIP-0044 registration.

Wallet backups, encryption and recovery require additional
release-level security verification.

## 8. Peer-to-Peer Transport

VirtualCoin inherits opportunistic ML-KEM-512 transport
encryption with a project-specific key derivation domain.

Encrypted transport does not authenticate peer identity.
Legacy unencrypted connections remain supported.

## 9. Development Verification

Completed development checks include:

- 155 passing C++ regression suites.
- Independent mainnet and testnet genesis verification.
- All five post-quantum signature schemes.
- Six independently calculated witness signature hashes.
- 36 isolated mainnet blocks generated and replayed.
- 19 independently calculated difficulty adjustments.
- Experimental kernel and chainstate utility tests.

These results are development evidence, not proof of
production readiness or an independent security audit.

## 10. Security Limitations

Remaining work includes independent cryptographic review,
proof-of-work verification, mining difficulty calibration,
network interoperability, GUI testing, fuzz testing and
release validation.

No guarantee of resistance to all classical or quantum
attacks is made.

Do not use development builds to store real funds.

## 11. Attribution and References

VirtualCoin is derived from Tidecoin and Bitcoin Core.

Original upstream documentation is preserved at
historical/upstream-whitepaper.md.

Original copyright notices and applicable licenses
remain in effect.

- Tidecoin: https://github.com/tidecoin/tidecoin
- Bitcoin Core: https://github.com/bitcoin/bitcoin
- PQClean: https://github.com/PQClean/PQClean
- Yespower: https://www.openwall.com/yespower/
- ML-KEM: https://csrc.nist.gov/pubs/fips/203/final
- ML-DSA: https://csrc.nist.gov/pubs/fips/204/final

Distributed under the MIT software license.
See COPYING and SECURITY.md.
