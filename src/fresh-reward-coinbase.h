#pragma once

#include "live-reward-state.h"
#include "verification-reward-replay.h"

#include <consensus/params.h>
#include <consensus/validation.h>
#include <consensus/virtualcoin_treasury.h>
#include <node/blockstorage.h>
#include <util/strencodings.h>

namespace FreshRewardCoinbase {

namespace L = NativeLiveRewardState;
namespace X = CompositeReward;
namespace R = VirtualCoinRegistry;
namespace P = RewardPrototype;
namespace O = VirtualCoinOnchainVPoP;
namespace I = VirtualCoinIncrementalVPoP;
namespace E = ExperimentalDaemonRewardSeam;

inline constexpr int EXPERIMENT_MAX_HEIGHT{O::MAX_HEIGHT};

template<typename BlockManager>
X::Record Parent(
    const void* owner,
    const CBlockIndex& parent,
    BlockManager& blockman
)
{
    if (L::Active(owner) &&
        L::session->height == parent.nHeight) {

        try {
            return E::RestoreAtIndex(
                L::session->active,
                parent
            );
        } catch (const std::exception&) {
            // Do not use an unaligned cached candidate.
        }
    }

    const auto legacy =
        O::EncodeChainState(parent, blockman);

    const auto reconstructed =
        NativeCumulativeRewardReplay::Replay(
            parent, blockman, legacy
        );

    return E::RestoreAtIndex(
        reconstructed, parent
    );
}

template<typename BlockManager>
P::Result Preview(
    const void* owner,
    const CBlock& block,
    const CBlockIndex& parent,
    const CCoinsView& view,
    BlockManager& blockman,
    VerificationRewardReplay::Context* verification = nullptr
)
{
    R::Require(
        parent.nHeight >= 0 &&
        parent.nHeight < EXPERIMENT_MAX_HEIGHT,
        "Fresh experiment height outside bound"
    );

    R::Require(
        view.GetBestBlock() == parent.GetBlockHash(),
        "Fresh reward parent UTXO mismatch"
    );

    const auto previous = verification
        ? verification->Parent(parent, blockman)
        : Parent(owner, parent, blockman);

    std::set<std::string> spent;

    for (const auto& tx : block.vtx) {

        if (!tx || tx->IsCoinBase())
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

        const auto& record =
            previous.registry.records.at(id);

        if (spent.contains(record.bond))
            continue;

        const auto bond =
            I::LookupBond(view, record.bond);

        R::Require(
            bond.has_value(),
            "Fresh reward collateral missing"
        );

        const auto script = HexStr(
            std::span<const unsigned char>{
                bond->script.data(),
                bond->script.size()
            }
        );

        bindings.emplace(
            id,
            P::Binding{record.bond, script}
        );
    }

    return P::Connect(
        previous.reward.state,
        previous.registry,
        spent,
        bindings
    );
}

inline std::vector<CTxOut> PayoutOutputs(
    const P::Result& result,
    int height,
    const Consensus::Params& params
)
{
    std::vector<CTxOut> outputs;

    if (!result.payout.empty()) {

        R::Require(
            height >= params.PQActivationHeight(),
            "Reward destination PQ enforcement inactive"
        );
    }

    for (const auto& [key, amount] : result.payout) {

        R::Require(
            amount > 0 && P::ScriptShape(key.second),
            "Invalid reward destination or amount"
        );

        const auto bytes = ParseHex(key.second);

        outputs.emplace_back(
            amount,
            CScript(bytes.begin(), bytes.end())
        );
    }

    return outputs;
}

inline void Build(
    CMutableTransaction& coinbase,
    const P::Result& result,
    int height,
    CAmount fees,
    const Consensus::Params& params
)
{
    const auto allocation =
        VirtualCoinRewards::Split(height);

    if (height == VirtualCoinRewards::TREASURY_HEIGHT) {

        R::Require(
            result.payout.empty(),
            "Unexpected treasury participation payout"
        );

        // Preserve the existing native treasury construction.
        return;
    }

    R::Require(
        coinbase.vout.size() == 1,
        "Unexpected initial coinbase layout"
    );

    coinbase.vout[0].nValue =
        allocation.miner + fees;

    const auto outputs =
        PayoutOutputs(result, height, params);

    coinbase.vout.insert(
        coinbase.vout.end(),
        outputs.begin(),
        outputs.end()
    );
}

inline CAmount Limit(
    const P::Result& result,
    int height,
    CAmount fees
)
{
    const auto allocation =
        VirtualCoinRewards::Split(height);

    return fees
        + allocation.miner
        + allocation.treasury
        + P::Sum(result.payout);
}

inline bool Check(
    const CBlock& block,
    const P::Result& result,
    int height,
    CAmount fees,
    const Consensus::Params& params
)
{
    const auto allocation =
        VirtualCoinRewards::Split(height);

    const auto& actual = block.vtx.at(0)->vout;

    if (actual.empty())
        return false;

    if (actual[0].nValue != allocation.miner + fees)
        return false;

    std::vector<CTxOut> expected;

    if (height == VirtualCoinRewards::TREASURY_HEIGHT) {

        if (!result.payout.empty())
            return false;

        const auto treasury_script =
            VirtualCoinRewards::TreasuryScript(params);

        if (treasury_script.empty())
            return false;

        expected.emplace_back(
            allocation.treasury,
            treasury_script
        );

    } else {
        expected = PayoutOutputs(
            result, height, params
        );
    }

    const int commitment =
        GetWitnessCommitmentIndex(block);

    const size_t required =
        1 + expected.size() + (commitment >= 0 ? 1 : 0);

    if (actual.size() != required)
        return false;

    for (size_t n = 0; n < expected.size(); ++n) {

        if (actual[n + 1].nValue != expected[n].nValue)
            return false;

        if (actual[n + 1].scriptPubKey !=
            expected[n].scriptPubKey)
            return false;
    }

    if (commitment >= 0) {

        if (static_cast<size_t>(commitment) != required - 1)
            return false;

        if (actual.back().nValue != 0)
            return false;
    }

    return block.vtx.at(0)->GetValueOut() ==
        Limit(result, height, fees);
}

} // namespace FreshRewardCoinbase
