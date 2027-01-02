// Copyright (c) 2024-present The Tidecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef VIRTUALCOIN_CRYPTO_YESPOWER_VIRTUALCOIN_POW_H
#define VIRTUALCOIN_CRYPTO_YESPOWER_VIRTUALCOIN_POW_H

#include <span.h>
#include <uint256.h>

#include <cstddef>

bool VirtualCoinYespowerHash(std::span<const unsigned char> input, uint256& out);

#endif // VIRTUALCOIN_CRYPTO_YESPOWER_VIRTUALCOIN_POW_H
