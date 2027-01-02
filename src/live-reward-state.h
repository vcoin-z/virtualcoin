#pragma once

#include "native-cumulative-replay.h"

#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>

namespace NativeLiveRewardState {

namespace X = CompositeReward;
namespace P = RewardPrototype;
namespace R = VirtualCoinRegistry;
namespace C = PrototypeCodec;
namespace S = VPoPStateCodec;
namespace I = VirtualCoinIncrementalVPoP;
namespace O = VirtualCoinOnchainVPoP;
namespace E = ExperimentalDaemonRewardSeam;

struct Session {
    const void* owner{nullptr};
    int height{0};
    std::string active;
    std::map<int, std::string> snapshots;
};

inline std::optional<Session> session;

inline bool Active(const void* owner)
{
    return session && session->owner == owner;
}

inline void Fail(const void* owner, const std::string& error)
{
    LogInfo("VPOP_AN_ERROR %s\n", error);

    if (Active(owner))
        session.reset();
}

template<typename BlockManager>
void Seed(
    const void* owner,
    const CBlockIndex& index,
    BlockManager& blockman,
    const std::string& legacy
)
{
    Session next;

    next.owner = owner;
    next.height = index.nHeight;

    next.active = NativeCumulativeRewardReplay::Replay(
        index,
        blockman,
        legacy,
        &next.snapshots
    );

    if (index.nHeight > 0) {
        R::Require(
            next.snapshots.at(index.nHeight) == next.active,
            "Seed snapshot mismatch"
        );
    } else {
        next.snapshots.emplace(0, next.active);
    }

    E::RestoreAtIndex(next.active, index);

    session = std::move(next);

    LogInfo(
        "VPOP_AN_SEED height=%d state=%s\n",
        index.nHeight,
        session->active
    );
}

inline std::string PrepareConnect(
    const void* owner,
    const CBlock& block,
    const CBlockIndex& index,
    const CCoinsView& parent_view,
    const std::string& legacy_child
)
{
    R::Require(Active(owner), "Missing live reward session");

    R::Require(
        index.pprev &&
        session->height + 1 == index.nHeight,
        "Unexpected live connect height"
    );

    R::Require(
        parent_view.GetBestBlock() ==
            index.pprev->GetBlockHash(),
        "Parent UTXO view mismatch"
    );

    R::Require(
        block.GetHash() == index.GetBlockHash(),
        "Live block hash mismatch"
    );

    const auto previous =
        E::RestoreAtIndex(session->active, *index.pprev);

    std::set<std::string> spent;

    for (const auto& tx : block.vtx) {
        if (tx->IsCoinBase())
            continue;

        for (const auto& input : tx->vin) {
            spent.insert(
                O::BondName(
                    input.prevout.hash.ToString(),
                    input.prevout.n
                )
            );
        }
    }

    P::Bindings bindings;

    for (const auto& id : R::Eligible(previous.registry)) {

        const auto& participant =
            previous.registry.records.at(id);

        if (spent.contains(participant.bond))
            continue;

        const auto bond =
            I::LookupBond(parent_view, participant.bond);

        R::Require(
            bond.has_value(),
            "Missing parent collateral output"
        );

        const auto script = HexStr(
            std::span<const unsigned char>{
                bond->script.data(),
                bond->script.size()
            }
        );

        bindings.emplace(
            id,
            P::Binding{participant.bond, script}
        );
    }

    const auto accounting = P::Connect(
        previous.reward.state,
        previous.registry,
        spent,
        bindings
    );

    auto reward = previous.reward;
    reward.state = accounting.state;
    reward.parent = index.pprev->GetBlockHash().ToString();
    reward.tip = index.GetBlockHash().ToString();

    const auto current = E::Assemble(
        S::Decode(legacy_child),
        reward,
        accounting.payout,
        index
    );

    E::CheckNext(previous, current, index);

    return X::Encode(current);
}

inline std::string PrepareDisconnect(
    const void* owner,
    const CBlockIndex& deleted,
    const std::string& legacy_parent
)
{
    R::Require(Active(owner), "Missing disconnect session");

    R::Require(
        deleted.pprev &&
        session->height == deleted.nHeight,
        "Unexpected live disconnect height"
    );

    const auto current =
        E::RestoreAtIndex(session->active, deleted);

    const auto& encoded =
        session->snapshots.at(deleted.nHeight - 1);

    const auto previous =
        E::RestoreAtIndex(encoded, *deleted.pprev);

    const auto native_parent = S::Decode(legacy_parent);

    I::VerifyIndex(native_parent, *deleted.pprev);

    R::Require(
        native_parent.registry == previous.registry,
        "Restored registry mismatch"
    );

    E::CheckNext(previous, current, deleted);

    return encoded;
}

inline void Publish(
    const void* owner,
    const CBlockIndex& index,
    const std::string& encoded,
    bool connect
)
{
    R::Require(Active(owner), "Missing publication session");

    R::Require(
        index.nHeight ==
            session->height + (connect ? 1 : -1),
        "Nonsequential publication"
    );

    const auto state = E::RestoreAtIndex(encoded, index);

    session->height = index.nHeight;
    session->active = encoded;

    session->snapshots.erase(
        session->snapshots.upper_bound(index.nHeight),
        session->snapshots.end()
    );

    session->snapshots.insert_or_assign(
        index.nHeight,
        encoded
    );

    while (session->snapshots.size() > 64)
        session->snapshots.erase(
            session->snapshots.begin()
        );

    LogInfo(
        "VPOP_AN_LIVE action=%s height=%d "
        "budget=%s pending=%s settled=%s "
        "unissued=%s payout=%s state=%s\n",

        connect ? "connect" : "disconnect",
        index.nHeight,

        std::to_string(state.reward.state.budget),
        std::to_string(P::Sum(state.reward.state.pending)),
        std::to_string(state.reward.state.settled),
        std::to_string(state.reward.state.unissued),
        std::to_string(P::Sum(state.payout)),
        encoded
    );
}

} // namespace NativeLiveRewardState
