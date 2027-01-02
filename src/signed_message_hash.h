// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef VIRTUALCOIN_SIGNED_MESSAGE_HASH_H
#define VIRTUALCOIN_SIGNED_MESSAGE_HASH_H

#include <hash.h>
#include <string>

// Shared by the kernel and common RPC signing code.
// Preserve the existing serialized signing domain.

inline constexpr char SIGNED_MESSAGE_MAGIC[] = "VirtualCoin Signed Message:\n";

inline uint256 SignedMessageHash(
    const std::string& message)
{
    HashWriter hasher{};

    // Serialize a std::string exactly as the
    // existing MessageHash implementation did.
    hasher << std::string{SIGNED_MESSAGE_MAGIC}
           << message;

    return hasher.GetHash();
}

#endif // VIRTUALCOIN_SIGNED_MESSAGE_HASH_H
