#pragma once

#include "virtualcoin_vpop_onchain.h"

#include <coins.h>
#include <primitives/transaction.h>
#include <uint256.h>

#include <charconv>
#include <optional>

namespace VirtualCoinIncrementalVPoP {

namespace O = VirtualCoinOnchainVPoP;
namespace R = VirtualCoinRegistry;
namespace V = VirtualCoinVPoP;
namespace S = VPoPStateCodec;
namespace C = VirtualCoinCarrier;

// Temporary limits for the experimental undo cache.
// Persistent production undo will use another design.
inline constexpr size_t MAX_CACHE_RECORD_BYTES{1024 * 1024};
inline constexpr size_t MAX_VOLATILE_UNDO_ENTRIES{32};

inline COutPoint ParseBond(const std::string& bond)
{
    R::Require(
        R::ValidBond(bond),
        "Invalid incremental collateral outpoint"
    );

    const auto hash =
        uint256::FromHex(bond.substr(0, 64));

    R::Require(
        hash.has_value(),
        "Invalid incremental collateral hash"
    );

    uint32_t output_index{0};

    const char* first = bond.data() + 65;
    const char* last = bond.data() + bond.size();

    const auto parsed =
        std::from_chars(first, last, output_index);

    R::Require(
        parsed.ec == std::errc{} &&
        parsed.ptr == last,
        "Invalid incremental collateral index"
    );

    return COutPoint{
        Txid::FromUint256(*hash),
        output_index
    };
}

inline std::optional<O::Bond> LookupBond(
    const CCoinsView& post_view,
    const std::string& bond_name)
{
    const auto coin =
        post_view.GetCoin(ParseBond(bond_name));

    if (!coin ||
        coin->IsSpent() ||
        !O::CandidateBond(coin->out)) {

        return std::nullopt;
    }

    return O::Bond{
        coin->out.nValue,
        coin->out.scriptPubKey,
        static_cast<int>(coin->nHeight),
        coin->IsCoinBase()
    };
}

inline std::string EncodeBounded(
    const S::Snapshot& state)
{
    auto encoded = S::Encode(state);

    R::Require(
        encoded.size() <= MAX_CACHE_RECORD_BYTES,
        "Experimental incremental state too large"
    );

    R::Require(
        S::Encode(S::Decode(encoded)) == encoded,
        "Incremental state codec mismatch"
    );

    return encoded;
}

inline void VerifyIndex(
    const S::Snapshot& snapshot,
    const CBlockIndex& index)
{
    R::Require(
        snapshot.registry.height == index.nHeight &&
        snapshot.registry.tip ==
            index.GetBlockHash().ToString(),
        "Incremental state tip mismatch"
    );

    const std::string parent =
        index.pprev
            ? index.pprev->GetBlockHash().ToString()
            : std::string(64, '0');

    R::Require(
        snapshot.parent == parent,
        "Incremental state parent mismatch"
    );

    const int anchor_height =
        index.nHeight == 0
            ? 0
            : ((index.nHeight - 1) /
                R::SLOT_BLOCKS) * R::SLOT_BLOCKS;

    const auto* anchor =
        index.GetAncestor(anchor_height);

    R::Require(
        anchor &&
        snapshot.registry.anchor ==
            anchor->GetBlockHash().ToString(),
        "Incremental state anchor mismatch"
    );

    S::Validate(snapshot);

    // Participation issuance remains disabled.
    R::Require(
        snapshot.accounting.pending.empty() &&
        snapshot.accounting.settled == 0 &&
        snapshot.payout.empty() &&
        snapshot.accounting.carry ==
            snapshot.accounting.accrued,
        "Unexpected participation payout"
    );
}

inline std::string Connect(
    const std::optional<std::string>& previous_record,
    const CBlock& block,
    const CBlockIndex& index,
    const CCoinsView& post_view)
{
    R::Require(
        index.nHeight >= 0 &&
        index.nHeight <= O::MAX_HEIGHT,
        "Experimental incremental height limit exceeded"
    );

    R::Require(
        block.GetHash() == index.GetBlockHash(),
        "Incremental block hash mismatch"
    );

    R::Require(
        post_view.GetBestBlock() ==
            index.GetBlockHash(),
        "Incremental UTXO view tip mismatch"
    );

    if (index.nHeight == 0) {

        R::Require(
            !previous_record.has_value() &&
            !index.pprev,
            "Unexpected previous genesis state"
        );

        auto genesis =
            VirtualCoinDaemonVPoP::
                ReconstructEmptyRegistry(index);

        VerifyIndex(genesis, index);

        return EncodeBounded(genesis);
    }

    R::Require(
        previous_record.has_value() &&
        index.pprev,
        "Missing previous incremental state"
    );

    R::Require(
        previous_record->size() <=
            MAX_CACHE_RECORD_BYTES,
        "Previous incremental state too large"
    );

    const auto previous =
        S::Decode(*previous_record);

    VerifyIndex(previous, *index.pprev);

    const auto* genesis_index =
        index.GetAncestor(0);

    R::Require(
        genesis_index != nullptr,
        "Missing incremental genesis"
    );

    const auto genesis =
        genesis_index->GetBlockHash().ToString();

    const auto hash =
        index.GetBlockHash().ToString();

    // Resolve collateral directly from the actual
    // post-block UTXO view. A bond spent anywhere
    // in this block is already unavailable.
    std::set<std::string> spent;

    for (const auto& [identity, participant] :
         previous.registry.records) {

        (void)identity;

        if (!LookupBond(
                post_view,
                participant.bond)) {

            spent.insert(participant.bond);
        }
    }

    std::vector<R::Event> accepted;

    auto registry = O::Transition(
        previous.registry,
        hash,
        accepted,
        spent
    );

    size_t carriers{0};

    // Preserve the exact transaction/output ordering
    // used by the validated reconstruction engine.
    for (const auto& tx : block.vtx) {

        if (tx->IsCoinBase()) {
            continue;
        }

        for (const auto& output : tx->vout) {

            if (!O::RecognizedCarrier(
                    output.scriptPubKey)) {

                continue;
            }

            if (++carriers >
                O::MAX_CARRIERS_PER_BLOCK) {

                continue;
            }

            try {

                const C::Bytes script(
                    output.scriptPubKey.begin(),
                    output.scriptPubKey.end()
                );

                const auto decoded =
                    C::DecodeScript(
                        script,
                        output.nValue
                    );

                const auto& data = decoded.prefix;

                const auto bond_name = O::BondName(
                    O::FieldHex(data, 74, 32),
                    O::Read32(data, 106)
                );

                const auto bond =
                    LookupBond(
                        post_view,
                        bond_name
                    );

                std::map<std::string, O::Bond> bonds;

                if (bond) {
                    bonds.emplace(bond_name, *bond);
                }

                const auto event =
                    O::Authenticate(
                        output,
                        previous.registry,
                        index,
                        genesis,
                        bonds
                    );

                auto trial = accepted;

                trial.push_back(event);

                auto trial_state =
                    O::Transition(
                        previous.registry,
                        hash,
                        trial,
                        spent
                    );

                accepted = std::move(trial);

                registry = std::move(trial_state);

            } catch (const std::invalid_argument&) {

                // Preserve existing experimental
                // invalid-event handling.
            }
        }
    }

    // Advance participation accounting exactly once.
    // No historical accounting loop is needed.
    const auto accounting = V::Connect(
        previous.accounting,
        index.nHeight,
        {}
    );

    S::Snapshot next;

    next.registry = std::move(registry);
    next.accounting = accounting.state;
    next.payout = accounting.payout;

    next.parent = previous.registry.tip;

    VerifyIndex(next, index);

    return EncodeBounded(next);
}

} // namespace VirtualCoinIncrementalVPoP
