# VirtualCoin 4.71 RC1

This is a source review snapshot for the Windows and Linux wallet release
candidate. Both desktop packages are unsigned. Independent security review
and recovery testing remain open. Use disposable test wallets only.

The new chain does not automatically carry over legacy balances or history.
The desktop wallet requests ML-DSA-44 for new receiving addresses.
This describes the signature scheme and does not certify the wallet.

## Source layout

- The repository root contains the native node, CLI and tests.
- desktop-rc1 contains desktop wallet sources and build helpers.
- See COPYING and individual file notices for licensing.

The snapshot omits three wallet migration databases and their fixture
manifest. Tests that require these files may fail. External build inputs
and PC1-specific prerequisites are missing. This snapshot alone cannot
reproduce the packaged wallets.

## Project links

- [Block explorer](https://blockexplorer.virtualcoin.ca/)
- [Discussion](https://bitcointalk.org/index.php?topic=5604888.0)
- [VirtualCoin on X](https://x.com/PRVirtualCoin)
