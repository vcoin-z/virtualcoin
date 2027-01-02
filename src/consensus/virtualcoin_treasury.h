// Copyright (c) 2026 The VirtualCoin developers
// Distributed under the MIT software license.

#ifndef BITCOIN_CONSENSUS_VIRTUALCOIN_TREASURY_H
#define BITCOIN_CONSENSUS_VIRTUALCOIN_TREASURY_H

#include <consensus/amount.h>
#include <consensus/params.h>
#include <consensus/virtualcoin_rewards.h>
#include <primitives/transaction.h>

#include <algorithm>
#include <array>
#include <span>
#include <vector>

namespace VirtualCoinRewards {

// Deterministic public TEST fixture only.
// Never use this script for a production treasury.
inline CScript RegtestTreasuryScript()
{
    return CScript() << OP_1 << std::vector<unsigned char>{
        0x1b, 0x91, 0x3b, 0x44, 0x30, 0xfb, 0x3f, 0x40,
        0x48, 0x07, 0x25, 0x7d, 0x4e, 0xa0, 0x32, 0x2c,
        0xe1, 0x63, 0x0e, 0xc1, 0x62, 0x5c, 0xac, 0xee,
        0xea, 0x98, 0x6a, 0xd0, 0x20, 0x2e, 0xcd, 0xd9,
        0x30, 0xef, 0xb3, 0x91, 0x04, 0x22, 0x5b, 0x41,
        0x7b, 0xf4, 0x8a, 0x24, 0x82, 0x09, 0x1d, 0x94,
        0x11, 0xb7, 0x5c, 0x25, 0x76, 0x20, 0x5b, 0xf6,
        0x9c, 0xbd, 0x09, 0xd4, 0xbd, 0xbe, 0x86, 0x43,
    };
}

// Extract the existing public regtest fixture commitment.
inline std::array<unsigned char, 64>
RegtestTreasuryCommitment()
{
    const CScript script = RegtestTreasuryScript();
    std::array<unsigned char, 64> commitment{};

    std::copy(
        script.begin() + 2,
        script.end(),
        commitment.begin()
    );

    return commitment;
}

// No implicit fallback to a test treasury destination.
inline CScript TreasuryScript(
    const Consensus::Params& params)
{
    if (!params.virtualcoinTreasuryCommitment) {
        return {};
    }

    const auto& commitment =
        *params.virtualcoinTreasuryCommitment;

    if (std::all_of(
            commitment.begin(),
            commitment.end(),
            [](unsigned char byte) {
                return byte == 0;
            })) {
        return {};
    }

    return CScript() << OP_1
        << std::vector<unsigned char>(
            commitment.begin(),
            commitment.end()
        );
}

/**
 * Mandatory treasury payment rule.
 *
 * Intended for the special treasury block only.
 * Fees and the authorized script must be supplied by
 * the consensus validation context, never by the miner.
 *
 * This does not replace ordinary transaction validation.
 * Used by the configured treasury consensus path.
 */
inline bool CheckTreasuryPayment(
    std::span<const CTxOut> outputs,
    const CScript& authorized_script,
    CAmount fees)
{
    if (authorized_script.empty() ||
        authorized_script.IsUnspendable() ||
        !MoneyRange(fees)) {
        return false;
    }

    CAmount total{0};
    CAmount other_outputs{0};
    bool treasury_found{false};

    for (const auto& output : outputs) {

        if (!MoneyRange(output.nValue)) {
            return false;
        }

        // Check before adding to avoid arithmetic overflow.
        if (output.nValue > MAX_MONEY - total) {
            return false;
        }

        total += output.nValue;

        if (output.scriptPubKey == authorized_script) {

            if (treasury_found ||
                output.nValue != TREASURY_SUBSIDY) {
                return false;
            }

            treasury_found = true;

        } else {

            if (output.nValue > fees - other_outputs) {
                return false;
            }

            other_outputs += output.nValue;
        }
    }

    return treasury_found;
}


// Indexing and RPC reporting only, on an already consensus-validated block.
// The first output includes the fees. All subsequent outputs are mandated
// settlements, a treasury payment or a zero-value witness commitment.
// The allocation ceiling would count unissued rewards and would understate
// a later epoch settlement. It must never be used to index these blocks.
inline CAmount IssuedSubsidy(int height, const CTransaction& coinbase)
{
    if (height == 0) return coinbase.GetValueOut();
    return Split(height).miner + (coinbase.GetValueOut() - coinbase.vout.at(0).nValue);
}

} // namespace VirtualCoinRewards

#endif // BITCOIN_CONSENSUS_VIRTUALCOIN_TREASURY_H
