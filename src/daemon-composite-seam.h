#pragma once

#include "composite-state.h"

#include <chain.h>
#include <coins.h>
#include <primitives/block.h>
#include <vpop/virtualcoin_vpop_incremental.h>

namespace ExperimentalDaemonRewardSeam {

namespace X = CompositeReward;
namespace R = VirtualCoinRegistry;
namespace P = RewardPrototype;
namespace C = PrototypeCodec;
namespace S = VPoPStateCodec;
namespace I = VirtualCoinIncrementalVPoP;

inline std::string ParentHash(const CBlockIndex& index)
{
    return index.pprev
        ? index.pprev->GetBlockHash().ToString()
        : std::string(64,'0');
}

inline X::Record RestoreAtIndex(
    const std::string& encoded,
    const CBlockIndex& index
)
{
    auto result = X::Restore(
        encoded,
        index.nHeight,
        index.GetBlockHash().ToString(),
        ParentHash(index)
    );

    const int anchor_height =
        index.nHeight == 0
        ? 0
        : ((index.nHeight-1)/R::SLOT_BLOCKS)
          * R::SLOT_BLOCKS;

    const auto* anchor =
        index.GetAncestor(anchor_height);

    R::Require(
        anchor != nullptr,
        "Missing composite anchor ancestor"
    );

    R::Require(
        result.registry.anchor
        == anchor->GetBlockHash().ToString(),
        "Composite anchor/index mismatch"
    );

    return result;
}

/*
 * Registry input is supplied by the existing native
 * shadow-state path.
 *
 * Legacy accounting is intentionally not imported.
 *
 * This assembly function alone does not authenticate
 * participation events or authorize monetary issuance.
 */
inline X::Record Assemble(
    const S::Snapshot& native_snapshot,
    const C::Record& candidate_reward,
    const P::Credits& candidate_payout,
    const CBlockIndex& index
)
{
    I::VerifyIndex(native_snapshot,index);

    X::Record record{
        native_snapshot.registry,
        candidate_reward,
        candidate_payout
    };

    X::Validate(record);

    return RestoreAtIndex(
        X::Encode(record),
        index
    );
}

inline void CheckNext(
    const X::Record& previous,
    const X::Record& next,
    const CBlockIndex& index
)
{
    R::Require(
        index.pprev != nullptr,
        "Missing parent index"
    );

    RestoreAtIndex(
        X::Encode(previous),
        *index.pprev
    );

    RestoreAtIndex(
        X::Encode(next),
        index
    );

    R::Require(
        next.registry.height
        == previous.registry.height+1,
        "Nonsequential composite transition"
    );

    const auto& a = previous.reward.state;
    const auto& b = next.reward.state;

    R::Require(
        b.budget >= a.budget
        && b.unissued >= a.unissued
        && b.settled >= a.settled,
        "Nonmonotonic reward accounting"
    );

    R::Require(
        b.budget-a.budget ==
            VirtualCoinRewards::Split(
                index.nHeight
            ).participation,
        "Participation budget delta mismatch"
    );

    R::Require(
        b.settled-a.settled ==
            P::Sum(next.payout),
        "Settlement delta mismatch"
    );
}

} // namespace ExperimentalDaemonRewardSeam
