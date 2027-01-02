#pragma once

#include "virtualcoin_vpop_state_codec.h"
#include "virtualcoin_vpop_history_limits.h"
#include "virtualcoin_vpop_empty_accounting.h"

#include <chain.h>
#include <consensus/virtualcoin_rewards.h>

#include <limits>
#include <stdexcept>

namespace VirtualCoinDaemonVPoP {

namespace S = VPoPStateCodec;
namespace R = VirtualCoinRegistry;
namespace V = VirtualCoinVPoP;

// This is a deliberately bounded experimental
// reconstruction, NOT production consensus.
//
// There are no registered participants yet.
// No rewards are issued or made spendable.
//
// Reconstruct accounting from block height so that
// restart and ReplayBlocks do not depend on local
// wall-clock time or external database records.

inline S::Snapshot ReconstructEmptyRegistry(
    const CBlockIndex& index)
{
    R::Require(
        VirtualCoinHistoryLimits::ValidHeight(index.nHeight),
        "Invalid VPoP reconstruction height"
    );

    S::Snapshot result;

    result.registry.height = index.nHeight;

    result.registry.tip =
        index.GetBlockHash().ToString();

    result.parent = index.pprev
        ? index.pprev->GetBlockHash().ToString()
        : std::string(64, '0');

    // Registry slot anchor is derived from the
    // actual ancestor at the start of this slot.

    const int anchor_height =
        index.nHeight == 0
            ? 0
            : ((index.nHeight - 1) /
                R::SLOT_BLOCKS) * R::SLOT_BLOCKS;

    const auto* anchor =
        index.GetAncestor(anchor_height);

    R::Require(
        anchor != nullptr,
        "Missing VPoP slot ancestor"
    );

    result.registry.anchor =
        anchor->GetBlockHash().ToString();

    // Reuse the validated reward engine.
    // With no eligible participants, all participation
    // allocations accumulate as accounting carry.

    result.accounting =
        VirtualCoinEmptyAccounting::Reconstruct(
            index.nHeight);

    R::Require(
        result.registry.records.empty() &&
        result.accounting.pending.empty() &&
        result.accounting.settled == 0 &&
        result.accounting.carry ==
            result.accounting.accrued,
        "Unexpected empty-registry accounting"
    );

    S::Validate(result);

    return result;
}

inline std::string EncodeState(
    const CBlockIndex& index)
{
    const auto state =
        ReconstructEmptyRegistry(index);

    const auto encoded = S::Encode(state);

    R::Require(
        S::Encode(S::Decode(encoded)) == encoded,
        "Experimental state codec mismatch"
    );

    return encoded;
}

} // namespace VirtualCoinDaemonVPoP
