# Various test vectors

## mainnet_virtual_alt.json

VirtualCoin mainnet block fixtures generated using the native node.

Used by mining_mainnet.py and tool_virtualcoin_chainstate.py.

- Contains 36 blocks anchored to VirtualCoin genesis.
- Yespower 1.0, N=2048, r=8.
- Target block spacing: 60 seconds.
- Difficulty averaging window: 17 blocks.
- First difficulty adjustment: height 18.
- AuxPoW and scrypt disabled on mainnet.
- Isolated temporary test node.
- OP_TRUE payout script for testing only.

Generator: contrib/devtools/gen_mining_mainnet_alt_virtual.py

Supply --configfile and --output when regenerating.

Verify genesis, block linkage, proof of work, difficulty
and functional replay before installing replacement vectors.

## testnet_virtual_pow.json

Fixed testnet block 1 acceptance and rejection vectors.

Used by mining_testnet.py.

- Positive native Yespower block: nonce 371.
- Negative Scrypt-only block: nonce 119.
- Both blocks have identical contents except for the nonce.
- The negative block must be rejected with `high-hash`.
- The positive block must subsequently be accepted.
- All networking is disabled during functional replay.

The mainnet and testnet proof-of-work fixtures were independently
checked against Openwall's reference and optimized Yespower
implementations and VirtualCoin's bundled implementation.

Openwall reference commit:

`1977c283bc43eed5a2c2579e02d6d996e49866b0`

Parameters: Yespower 1.0, N=2048, r=8, no personalization.

The fixtures are regression evidence, not a cryptographic security audit.
External reference libraries are not required during functional replay.

## Release and development fixture separation

- Development genesis: `c167e8a4b33a6423ed833516901a6c2b9d608aef5db1fe4a585c44cd76ca337e`.
- Release candidate genesis: `bd1642d9e8c44039748389d1e03016c9216384344015183e750925a3ea1a3557`.
- Historical mainnet block fixtures are development-only.
- `release_genesis.json` contains the zero-reward release genesis.
- Mainnet functional tests default to release genesis checks.
- Use `--development-fixtures` with development binaries to replay
  historical blocks and verify acceptance and difficulty adjustments.
- Never mine public-chain blocks merely to regenerate test fixtures.
