
#pragma once

#include "daemon-composite-seam.h"
#include <logging.h>
#include <span>
#include <util/strencodings.h>

namespace NativeCumulativeRewardReplay {

namespace O = VirtualCoinOnchainVPoP;
namespace R = VirtualCoinRegistry;
namespace P = RewardPrototype;
namespace X = CompositeReward;
namespace S = VPoPStateCodec;
namespace I = VirtualCoinIncrementalVPoP;
namespace E = ExperimentalDaemonRewardSeam;

using O::Bond;
using O::BondName;
using O::CandidateBond;
using O::RecognizedCarrier;
using O::Authenticate;
using O::Transition;

using O::MAX_HEIGHT;
using O::MAX_BONDS;
using O::MAX_CARRIERS_PER_BLOCK;

template <typename BlockManager>
std::string Replay(
    const CBlockIndex& tip,
    BlockManager& blockman,
    const std::string& legacy_record,
    std::map<int, std::string>* tail = nullptr)
{
    VirtualCoinVPoPProfile::ScopeTimer profile_encode{
        "experimental_cumulative_reward_replay", tip.nHeight, 0
    };
    R::Require(
        tip.nHeight >= 0 &&
        tip.nHeight <= MAX_HEIGHT,
        "Experimental registry height limit exceeded"
    );

    const auto* genesis_index = tip.GetAncestor(0);

    R::Require(
        genesis_index != nullptr,
        "Missing genesis index"
    );

    const auto genesis =
        genesis_index->GetBlockHash().ToString();

    auto registry =
        VirtualCoinDaemonVPoP::ReconstructEmptyRegistry(
            *genesis_index
        ).registry;


    // The native registry MAX_HEIGHT check above applies.

    X::Record previous;

    previous.registry = registry;
    previous.reward.tip = registry.tip;
    previous.reward.parent = std::string(64,'0');

    X::Validate(previous);

    std::map<std::string, Bond> bonds;

    uint64_t transactions{0};

    // Experimental bounded reconstruction.
    // Genesis outputs are deliberately excluded.
    for (int height = 1;
         height <= tip.nHeight;
         ++height) {

        const auto* index = tip.GetAncestor(height);

        R::Require(
            index != nullptr,
            "Missing registry block index"
        );

        CBlock block;

        R::Require(
            blockman.ReadBlock(block, *index),
            "Unable to read registry history"
        );

        R::Require(
            VirtualCoinHistoryLimits::CanAppendBlock(
                height, transactions, block.vtx.size()),
            "Invalid historical transaction accumulation"
        );

        transactions += block.vtx.size();


        R::Require(
            block.GetHash() == index->GetBlockHash(),
            "Cumulative replay block hash mismatch"
        );

        // Capture eligible participants and collateral
        // destinations from the actual PARENT inventory.
        const auto eligible = R::Eligible(registry);

        P::Bindings bindings;

        for (const auto& id : eligible) {

            const auto& participant =
                registry.records.at(id);

            const auto found =
                bonds.find(participant.bond);

            R::Require(
                found != bonds.end(),
                "Missing parent collateral binding"
            );

            const auto& coin = found->second;

            const auto script = HexStr(
                std::span<const unsigned char>{
                    coin.script.data(),
                    coin.script.size()
                }
            );

            R::Require(
                P::ScriptShape(script),
                "Invalid collateral destination shape"
            );

            bindings.emplace(
                id,
                P::Binding{
                    participant.bond,
                    script
                }
            );
        }

        std::set<std::string> input_spends;

        for (const auto& tx : block.vtx) {

            if (tx->IsCoinBase())
                continue;

            for (const auto& input : tx->vin) {

                input_spends.insert(
                    BondName(
                        input.prevout.hash.ToString(),
                        input.prevout.n
                    )
                );
            }
        }

        // Apply actual collateral creation and spending.
        // Only possible WSH512 bonds need tracking.
        for (const auto& tx : block.vtx) {

            if (!tx->IsCoinBase()) {

                for (const auto& input : tx->vin) {

                    bonds.erase(
                        BondName(
                            input.prevout.hash.ToString(),
                            input.prevout.n
                        )
                    );
                }
            }

            for (uint32_t n = 0;
                 n < tx->vout.size(); ++n) {

                const auto& output = tx->vout[n];

                if (!CandidateBond(output)) {
                    continue;
                }

                bonds.insert_or_assign(
                    BondName(tx->GetHash().ToString(), n),
                    Bond{
                        output.nValue,
                        output.scriptPubKey,
                        height,
                        tx->IsCoinBase()
                    }
                );

                R::Require(
                    bonds.size() <= MAX_BONDS,
                    "Experimental collateral limit exceeded"
                );
            }
        }

        std::set<std::string> spent;

        for (const auto& [id, participant] :
             registry.records) {

            if (!bonds.contains(participant.bond)) {
                spent.insert(participant.bond);
            }
        }


        auto reward_spent = spent;

        // Same-block collateral inputs cannot earn
        // additional participation credits.
        for (const auto& id : eligible) {

            const auto& participant =
                registry.records.at(id);

            if (input_spends.contains(participant.bond)) {

                reward_spent.insert(
                    participant.bond
                );
            }
        }

        const auto reward_transition = P::Connect(
            previous.reward.state,
            registry,
            reward_spent,
            bindings
        );

        const auto hash =
            index->GetBlockHash().ToString();

        std::vector<R::Event> accepted;

        // Always apply the block transition, including
        // collateral revocation and history pruning.
        auto next = Transition(
            registry, hash, accepted, spent
        );

        size_t carriers{0};

        // Deterministic transaction/output order.
        for (const auto& tx : block.vtx) {

            if (tx->IsCoinBase()) {
                continue;
            }

            for (const auto& output : tx->vout) {

                if (!RecognizedCarrier(output.scriptPubKey)) {
                    continue;
                }

                if (++carriers > MAX_CARRIERS_PER_BLOCK) {
                    continue;
                }

                try {

                    const auto event = Authenticate(
                        output,
                        registry,
                        *index,
                        genesis,
                        bonds
                    );

                    auto trial = accepted;
                    trial.push_back(event);

                    auto trial_state = Transition(
                        registry,
                        hash,
                        trial,
                        spent
                    );

                    accepted = std::move(trial);
                    next = std::move(trial_state);

                } catch (const std::invalid_argument&) {

                    // Ignore invalid participation events.
                    // This shadow experiment does not
                    // invalidate ordinary blockchain blocks.
                }
            }
        }

        R::Require(
            next.height == height &&
            next.tip == hash,
            "Registry transition mismatch"
        );


        registry = std::move(next);

        X::Record current;

        current.registry = registry;

        current.reward.tip = registry.tip;
        current.reward.parent =
            previous.registry.tip;

        current.reward.state =
            reward_transition.state;

        current.payout =
            reward_transition.payout;

        E::CheckNext(
            previous,
            current,
            *index
        );

        if (tail != nullptr) {
            tail->insert_or_assign(height, X::Encode(current));

            while (tail->size() > 64) {
                tail->erase(tail->begin());
            }
        }



        const auto encoded =
            X::Encode(current);

        auto restored =
            E::RestoreAtIndex(encoded,*index);

        R::Require(
            restored.registry == registry
            && restored.reward.state ==
                current.reward.state
            && restored.payout == current.payout,
            "Cumulative composite restoration mismatch"
        );

        const auto& a = previous.reward.state;
        const auto& b = restored.reward.state;

        const auto earned =
            (b.budget-a.budget)
            -(b.unissued-a.unissued);

        R::Require(
            earned >= 0,
            "Negative earned participation amount"
        );

        int registrations = 0;
        int heartbeats = 0;

        for (const auto& event : accepted) {

            if (event.kind == 'R')
                ++registrations;

            if (event.kind == 'H')
                ++heartbeats;
        }

        LogInfo(
            "VPOP_AL row height=%d tip=%s "
            "participants=%d eligible=%d "
            "budget=%d earned=%d unissued=%d "
            "pending=%d settled=%d payout=%d "
            "registrations=%d heartbeats=%d\n",
            height,
            hash,
            static_cast<int>(registry.records.size()),
            static_cast<int>(eligible.size()),
            b.budget,
            earned,
            b.unissued,
            P::Sum(b.pending),
            b.settled,
            P::Sum(restored.payout),
            registrations,
            heartbeats
        );

        for (const auto& [destination,amount] :
             restored.payout) {

            LogInfo(
                "VPOP_AL payout height=%d "
                "identity=%s script=%s amount=%d\n",
                height,
                destination.first,
                destination.second,
                amount
            );
        }

        previous = std::move(restored);
        // Only the verification adapter has this observer.
        if constexpr (requires { blockman.NopReward(*index, previous); }) {
            blockman.NopReward(*index, previous);
        }
    }


    // Existing native registry verification remains
    // authoritative. Candidate accounting is read-only.
    const auto expected = S::Decode(legacy_record);

    I::VerifyIndex(expected,tip);

    R::Require(
        previous.registry == expected.registry,
        "Cumulative registry differs from native registry"
    );

    const auto final_state =
        X::Encode(previous);

    LogInfo(
        "VPOP_AL_FINAL height=%d state=%s\n",
        tip.nHeight,
        final_state
    );

    return final_state;
}

} // namespace NativeCumulativeRewardReplay
