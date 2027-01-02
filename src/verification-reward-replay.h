#pragma once
#include "native-cumulative-replay.h"
#include <optional>
#include <chrono>

// Private, verification-local comparison candidate. No live or persisted
// reward-state session is consumed or published by these cursors.
namespace VerificationRewardReplay {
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

inline void CheckTarget(const CBlockIndex* at, const CBlockIndex& tip)
{
    R::Require(at && tip.nHeight >= at->nHeight &&
               tip.nHeight <= MAX_HEIGHT &&
               tip.GetAncestor(at->nHeight) == at,
               "Verification cursor target mismatch");
}

struct LegacyCursor {
    const CBlockIndex* at;
    const std::string genesis;
    R::State registry;
    std::map<std::string, Bond> bonds;
    uint64_t transactions{0};

    explicit LegacyCursor(const CBlockIndex& index)
        : at(&index), genesis(index.GetBlockHash().ToString()),
          registry(VirtualCoinDaemonVPoP::ReconstructEmptyRegistry(index).registry)
    {
        R::Require(index.nHeight == 0, "Verification genesis mismatch");
    }

    template<typename BlockManager>
    std::string Advance(const CBlockIndex& tip, BlockManager& blockman)
    {
        CheckTarget(at, tip);
        for (int height = at->nHeight + 1; height <= tip.nHeight; ++height) {
        const auto* index = tip.GetAncestor(height);

        R::Require(
            index != nullptr,
            "Missing registry block index"
        );

        R::Require(index->pprev == at,
                   "Verification cursor ancestry mismatch");
        CBlock block;

        R::Require(
            blockman.ReadBlock(block, *index),
            "Unable to read registry history"
        );
        R::Require(block.GetHash() == index->GetBlockHash(),
                   "Verification registry block hash mismatch");

        R::Require(
            VirtualCoinHistoryLimits::CanAppendBlock(
                height, transactions, block.vtx.size()),
            "Invalid historical transaction accumulation"
        );

        transactions += block.vtx.size();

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
            at = index;
        }
        auto result = VirtualCoinDaemonVPoP::ReconstructEmptyRegistry(tip);
        result.registry = registry;
        const auto encoded = S::Encode(result);
        R::Require(S::Encode(S::Decode(encoded)) == encoded,
                   "Native registry codec mismatch");
        return encoded;
    }
};

struct CumulativeCursor {
    const CBlockIndex* at;
    const std::string genesis;
    R::State registry;
    X::Record previous;
    std::map<std::string, Bond> bonds;
    uint64_t transactions{0};

    explicit CumulativeCursor(const CBlockIndex& index)
        : at(&index), genesis(index.GetBlockHash().ToString()),
          registry(VirtualCoinDaemonVPoP::ReconstructEmptyRegistry(index).registry)
    {
        R::Require(index.nHeight == 0, "Verification genesis mismatch");
        previous.registry = registry;
        previous.reward.tip = registry.tip;
        previous.reward.parent = std::string(64, '0');
        X::Validate(previous);
    }

    template<typename BlockManager>
    std::string Advance(const CBlockIndex& tip, BlockManager& blockman,
                        const std::string& legacy_record)
    {
        CheckTarget(at, tip);
        for (int height = at->nHeight + 1; height <= tip.nHeight; ++height) {
        const auto* index = tip.GetAncestor(height);

        R::Require(
            index != nullptr,
            "Missing registry block index"
        );

        R::Require(index->pprev == at,
                   "Verification cursor ancestry mismatch");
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
            at = index;
        }
        const auto expected = S::Decode(legacy_record);
        I::VerifyIndex(expected, tip);
        R::Require(previous.registry == expected.registry,
                   "Cumulative registry differs from native registry");
        return X::Encode(previous);
    }
};


// Private comparison data owned only by one level-4 verification context.
struct NopSample {
    const CBlockIndex* index;
    std::string native;
    std::string reward;
    bool native_checked{false};
    bool reward_checked{false};
};
template<typename Manager>
struct NopReference {
    Manager& source;
    std::map<int, NopSample>& samples;
    bool ReadBlock(CBlock& block, const CBlockIndex& index)
    {
        return source.ReadBlock(block, index);
    }
    void NopNative(const CBlockIndex& index, const R::State& registry)
    {
        auto it = samples.find(index.nHeight);
        if (it == samples.end()) return;
        auto& s = it->second;
        R::Require(s.index == &index && !s.native_checked,
                   "Reference registry ancestry or count mismatch");
        auto result = VirtualCoinDaemonVPoP::ReconstructEmptyRegistry(index);
        result.registry = registry;
        const auto encoded = S::Encode(result);
        R::Require(encoded == s.native && S::Encode(S::Decode(encoded)) == encoded,
                   "Verification native replay mismatch");
        s.native_checked = true;
    }
    void NopReward(const CBlockIndex& index, const X::Record& current)
    {
        auto it = samples.find(index.nHeight);
        if (it == samples.end()) return;
        auto& s = it->second;
        R::Require(s.index == &index && s.native_checked && !s.reward_checked,
                   "Reference reward ancestry or count mismatch");
        const auto expected = S::Decode(s.native);
        I::VerifyIndex(expected, index);
        R::Require(current.registry == expected.registry && X::Encode(current) == s.reward,
                   "Verification reward replay mismatch");
        s.reward_checked = true;
    }
};

class Context {
    std::optional<LegacyCursor> legacy;
    std::optional<CumulativeCursor> cumulative;
    int last_height{-1};
    int parents{0};
    int oracles{0};
    int final_parent;
    std::map<int, NopSample> samples;
    size_t queued_bytes{0};
    using NopClock = std::chrono::steady_clock;
    NopClock::duration advances{};
    NopClock::duration first_advance{};
    NopClock::duration comparisons{};
    template<typename BlockManager>
    void CompareBatch(const CBlockIndex& end, BlockManager& blockman)
    {
        R::Require(!samples.empty() && samples.rbegin()->second.index == &end,
                   "Unexpected verification batch boundary");
        NopReference<BlockManager> observer{blockman, samples};
        const auto expected = O::EncodeChainState(end, observer);
        R::Require(expected == samples.rbegin()->second.native,
                   "Reference registry endpoint mismatch");
        const auto expected_reward = NativeCumulativeRewardReplay::Replay(end, observer, expected);
        R::Require(expected_reward == samples.rbegin()->second.reward,
                   "Reference reward endpoint mismatch");
        for (const auto& [height, s] : samples) {
            R::Require(s.native_checked && s.reward_checked,
                       "Incomplete independent verification sample");
            ++oracles;
            LogInfo("VPOP_VERIFY_ORACLE_MATCH height=%d\n", height);
        }
        LogInfo("VPOP_NOP_BATCH end=%d samples=%d\n", end.nHeight, static_cast<int>(samples.size()));
        samples.clear();
        queued_bytes = 0;
    }

public:
    explicit Context(int final_height) : final_parent(final_height) {}

    template<typename BlockManager>
    X::Record Parent(const CBlockIndex& parent, BlockManager& blockman)
    {
        if (!legacy) {
            const auto* genesis = parent.GetAncestor(0);
            R::Require(genesis != nullptr, "Missing verification genesis");
            legacy.emplace(*genesis);
            cumulative.emplace(*genesis);
        } else {
            R::Require(parent.nHeight == last_height + 1,
                       "Verification parent is not sequential");
        }
        const auto step_start = NopClock::now();
        const auto native = legacy->Advance(parent, blockman);
        const auto reward = cumulative->Advance(parent, blockman, native);
        const auto step_end = NopClock::now();
        advances += step_end - step_start;
        if (parents == 0) first_advance = step_end - step_start;
        const int h = parent.nHeight;
        // Comparison mode on this isolated regtest candidate only.
        if (parents == 0 || h == final_parent || h % 1000 == 0 ||
            h == 1 || h == 49 || h == 50 || h == 51 ||
            h == VirtualCoinRewards::TREASURY_HEIGHT - 1 || h == VirtualCoinRewards::TREASURY_HEIGHT + 1) {
            // Bound pending serialized data. Preserve immediate checks for
            // oversize records and genesis, which has no loop iteration.
            constexpr size_t budget{32U * 1024U * 1024U};
            if (!samples.empty() && (samples.size() >= 256 ||
                native.size() > budget - queued_bytes ||
                reward.size() > budget - queued_bytes - native.size())) {
                const auto* boundary = samples.rbegin()->second.index;
                CompareBatch(*boundary, blockman);
            }
            if (h == 0 || native.size() > budget || reward.size() > budget - native.size()) {
                const auto expected = O::EncodeChainState(parent, blockman);
                R::Require(native == expected, "Verification native replay mismatch");
                const auto expected_reward = NativeCumulativeRewardReplay::Replay(
                    parent, blockman, expected);
                R::Require(reward == expected_reward, "Verification reward replay mismatch");
                ++oracles;
                LogInfo("VPOP_VERIFY_ORACLE_MATCH height=%d\n", h);
            } else {
                R::Require(samples.emplace(h, NopSample{&parent, native, reward}).second,
                           "Duplicate verification sample");
                queued_bytes += native.size() + reward.size();
                if (h == final_parent) CompareBatch(parent, blockman);
            }
            if (h == final_parent) {
                R::Require(samples.empty(), "Unverified samples at final parent");
            }
            comparisons += NopClock::now() - step_end;
        }
        if (h == final_parent) {
            using Micro = std::chrono::microseconds;
            LogInfo("VPOP_NOP_TIME first_us=%d advances_us=%d comparisons_us=%d\n",
                    std::chrono::duration_cast<Micro>(first_advance).count(),
                    std::chrono::duration_cast<Micro>(advances).count(),
                    std::chrono::duration_cast<Micro>(comparisons).count());
        }
        last_height = h;
        ++parents;
        return E::RestoreAtIndex(reward, parent);
    }
    int Parents() const { return parents; }
    int Oracles() const { return samples.empty() ? oracles : 0; }
};
} // namespace VerificationRewardReplay
