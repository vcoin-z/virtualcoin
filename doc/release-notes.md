# VirtualCoin Development Release Notes

## Status

Unreleased experimental development build.

Originally launched in 2016, VirtualCoin is being
redeveloped for its planned 2026 relaunch.

The new implementation uses an independent blockchain
with post-quantum cryptographic technology.

## Development verification

- C++ regression suites: 155/155 passed per validated run.
- Extended functional regression: 320 passed, 0 failed and 9 skipped per run.
- Three-node regtest integration and chain reorganization passed.
- Six selected Linux executables reproduced byte-for-byte.
- These results precede the relaunch branding changes.
- Mainnet test blocks: 36 successfully replayed.
- Difficulty adjustments: 19 independently verified.
- Experimental kernel library compiled.
- Standalone chainstate functional test passed.

## Outstanding verification

- GUI compilation and testing.
- Independent cryptographic security review.
- Additional fuzz testing and coverage of skipped functional tests.
- Production mining difficulty calibration.
- Public network deployment preparation.

Do not use experimental builds to store real funds.

## Historical upstream release notes

See [upstream release notes](release-notes-upstream.md).
