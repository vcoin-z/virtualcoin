#pragma once

#include "virtualcoin_vpop_onchain.h"

#include <logging.h>
#include <hash.h>
#include <serialize.h>
#include <streams.h>
#include <cstdint>
#include <stdexcept>

namespace VirtualCoinVPoPRecovery {

namespace O = VirtualCoinOnchainVPoP;
namespace R = VirtualCoinRegistry;
namespace S = VPoPStateCodec;

using O::Bond;
using O::BondName;
using O::CandidateBond;
using O::Transition;
using O::RecognizedCarrier;
using O::Authenticate;
using O::MAX_BONDS;
using O::MAX_CARRIERS_PER_BLOCK;

// In-memory experimental checkpoint only.
//
// This is NOT a trusted disk format and must never
// authorize historical block deletion.

struct Checkpoint {
    std::string genesis;
    S::Snapshot state;
    std::map<std::string, Bond> bonds;
    uint64_t transactions{0};
};

inline void Validate(
    const Checkpoint& checkpoint,
    const CBlockIndex& index)
{
    R::Require(
        index.nHeight >= 0 &&
        index.nHeight <= O::MAX_HEIGHT,
        "Recovery checkpoint height limit exceeded"
    );

    const auto* genesis = index.GetAncestor(0);

    R::Require(
        genesis != nullptr &&
        checkpoint.genesis ==
            genesis->GetBlockHash().ToString(),
        "Recovery checkpoint genesis mismatch"
    );

    // This only checks structural and index binding.
    // It does not authenticate an untrusted checkpoint.

    auto expected =
        VirtualCoinDaemonVPoP::ReconstructEmptyRegistry(index);

    expected.registry.records =
        checkpoint.state.registry.records;

    R::Require(
        S::Encode(expected) ==
            S::Encode(checkpoint.state),
        "Recovery checkpoint state/index mismatch"
    );

    R::Require(
        VirtualCoinHistoryLimits::ValidTransactionCount(
            index.nHeight,
            checkpoint.transactions),
        "Invalid recovery transaction count"
    );

    R::Require(
        checkpoint.bonds.size() <= MAX_BONDS,
        "Recovery checkpoint collateral limit exceeded"
    );

    for (const auto& [name, bond] : checkpoint.bonds) {

        R::Require(
            R::ValidBond(name),
            "Invalid recovery collateral outpoint"
        );

        CTxOut output;
        output.nValue = bond.amount;
        output.scriptPubKey = bond.script;

        R::Require(
            CandidateBond(output),
            "Invalid recovery collateral output"
        );

        R::Require(
            bond.height > 0 &&
            bond.height <= index.nHeight,
            "Invalid recovery collateral height"
        );
    }

    for (const auto& [identity, participant] :
            checkpoint.state.registry.records) {

        (void)identity;

        R::Require(
            checkpoint.bonds.contains(participant.bond),
            "Missing registered recovery collateral"
        );
    }

    if (index.nHeight == 0) {

        R::Require(
            checkpoint.transactions == 0 &&
            checkpoint.bonds.empty(),
            "Unexpected genesis recovery data"
        );
    }
}

template <typename BlockManager>
Checkpoint Resume(
    const Checkpoint& checkpoint,
    const CBlockIndex& tip,
    BlockManager& blockman)
{
    VirtualCoinVPoPProfile::ScopeTimer profile_resume{
        "recovery_resume",
        tip.nHeight,
        checkpoint.state.registry.height
    };
    R::Require(
        tip.nHeight >= 0 &&
        tip.nHeight <= O::MAX_HEIGHT,
        "Experimental recovery height limit exceeded"
    );

    const int base_height =
        checkpoint.state.registry.height;

    R::Require(
        base_height >= 0 &&
        base_height <= tip.nHeight,
        "Recovery checkpoint outside target chain"
    );

    const auto* base = tip.GetAncestor(base_height);

    R::Require(
        base != nullptr,
        "Missing recovery checkpoint ancestor"
    );

    Validate(checkpoint, *base);

    auto registry = checkpoint.state.registry;
    auto bonds = checkpoint.bonds;
    uint64_t transactions = checkpoint.transactions;

    const auto& genesis = checkpoint.genesis;

    for (int height = checkpoint.state.registry.height + 1;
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
    }



    auto state =
        VirtualCoinDaemonVPoP::ReconstructEmptyRegistry(tip);

    state.registry = std::move(registry);

    Checkpoint result{
        genesis,
        std::move(state),
        std::move(bonds),
        transactions
    };

    Validate(result, tip);

    return result;
}

template <typename BlockManager>
Checkpoint Capture(
    const CBlockIndex& tip,
    BlockManager& blockman)
{
    VirtualCoinVPoPProfile::ScopeTimer profile_capture{
        "recovery_capture", tip.nHeight, 0
    };
    const auto* genesis = tip.GetAncestor(0);

    R::Require(
        genesis != nullptr,
        "Missing recovery genesis index"
    );

    Checkpoint initial{
        genesis->GetBlockHash().ToString(),
        VirtualCoinDaemonVPoP::ReconstructEmptyRegistry(
            *genesis),
        {},
        0
    };

    return Resume(initial, tip, blockman);
}

// Compare every candidate output, including outputs
// that have not been registered by a participant.

inline bool Equal(
    const Checkpoint& a,
    const Checkpoint& b)
{
    if (a.genesis != b.genesis ||
        S::Encode(a.state) != S::Encode(b.state) ||
        a.transactions != b.transactions ||
        a.bonds.size() != b.bonds.size()) {

        return false;
    }

    for (const auto& [name, coin] : a.bonds) {

        const auto found = b.bonds.find(name);

        if (found == b.bonds.end()) {
            return false;
        }

        const auto& other = found->second;

        if (coin.amount != other.amount ||
            coin.script != other.script ||
            coin.height != other.height ||
            coin.coinbase != other.coinbase) {

            return false;
        }
    }

    return true;
}


namespace Codec {

inline constexpr uint8_t VERSION{1};

inline constexpr size_t MAX_SNAPSHOT_BYTES{
    1024 * 1024
};

inline constexpr size_t MAX_PAYLOAD_BYTES{
    16 * 1024 * 1024
};

inline constexpr size_t MAX_RECORD_BYTES{
    MAX_PAYLOAD_BYTES + 64
};

// Integrity protection, not proof of historical provenance.
inline uint256 Digest(const std::string& payload)
{
    HashWriter writer;

    writer << std::string{
        "VirtualCoin/VPoP/RecoveryCheckpoint/v1"
    };

    writer << VERSION << payload;

    return writer.GetHash();
}

inline std::string Pack(const std::string& payload)
{
    R::Require(
        !payload.empty() &&
        payload.size() <= MAX_PAYLOAD_BYTES,
        "Invalid checkpoint payload size"
    );

    DataStream stream{};

    stream << VERSION << payload << Digest(payload);

    const auto result = stream.str();

    R::Require(
        result.size() <= MAX_RECORD_BYTES,
        "Checkpoint record limit exceeded"
    );

    return result;
}

inline void WritePrefix(
    DataStream& stream,
    const Checkpoint& checkpoint)
{
    const auto snapshot = S::Encode(checkpoint.state);

    R::Require(
        snapshot.size() <= MAX_SNAPSHOT_BYTES,
        "Checkpoint snapshot limit exceeded"
    );

    stream << checkpoint.genesis
           << snapshot
           << static_cast<uint64_t>(
                checkpoint.transactions);
}

inline void WriteBond(
    DataStream& stream,
    const std::string& name,
    const Bond& bond,
    uint8_t coinbase)
{
    const std::string script{
        bond.script.begin(), bond.script.end()
    };

    stream << name
           << bond.amount
           << static_cast<int32_t>(bond.height)
           << coinbase
           << script;
}

inline std::string EncodePayload(
    const Checkpoint& checkpoint,
    const CBlockIndex& index)
{
    Validate(checkpoint, index);

    DataStream stream{};

    WritePrefix(stream, checkpoint);

    WriteCompactSize(
        stream, checkpoint.bonds.size()
    );

    // std::map provides deterministic key ordering.
    for (const auto& [name, bond] : checkpoint.bonds) {

        WriteBond(
            stream,
            name,
            bond,
            static_cast<uint8_t>(bond.coinbase)
        );
    }

    const auto result = stream.str();

    R::Require(
        result.size() <= MAX_PAYLOAD_BYTES,
        "Checkpoint payload limit exceeded"
    );

    return result;
}

inline std::string Encode(
    const Checkpoint& checkpoint,
    const CBlockIndex& index)
{
    return Pack(
        EncodePayload(checkpoint, index)
    );
}

inline Checkpoint Decode(
    const std::string& encoded,
    const CBlockIndex& index)
{
    R::Require(
        !encoded.empty() &&
        encoded.size() <= MAX_RECORD_BYTES,
        "Invalid checkpoint record size"
    );

    DataStream envelope{MakeByteSpan(encoded)};

    uint8_t version{0};

    envelope >> version;

    R::Require(
        version == VERSION,
        "Unknown checkpoint encoding version"
    );

    std::string payload;
    uint256 checksum;

    envelope >>
        Using<LimitedStringFormatter<
            MAX_PAYLOAD_BYTES>>(payload);

    envelope >> checksum;

    R::Require(
        envelope.empty(),
        "Trailing checkpoint record data"
    );

    R::Require(
        checksum == Digest(payload),
        "Checkpoint integrity checksum mismatch"
    );

    R::Require(
        Pack(payload) == encoded,
        "Noncanonical checkpoint envelope"
    );

    DataStream stream{MakeByteSpan(payload)};

    Checkpoint result;

    std::string snapshot;

    uint64_t transactions{0};

    stream >>
        Using<LimitedStringFormatter<64>>(
            result.genesis);

    stream >>
        Using<LimitedStringFormatter<
            MAX_SNAPSHOT_BYTES>>(snapshot);

    stream >> transactions;

    R::Require(
        VirtualCoinHistoryLimits::ValidTransactionCount(
            index.nHeight,
            transactions),
        "Invalid checkpoint transaction count"
    );

    result.transactions = transactions;

    result.state = S::Decode(snapshot);

    const auto count = ReadCompactSize(stream);

    R::Require(
        count <= MAX_BONDS,
        "Checkpoint collateral count exceeded"
    );

    std::string previous;

    for (uint64_t i = 0; i < count; ++i) {

        std::string name;
        std::string script;

        Bond coin{};

        int32_t height{0};
        uint8_t coinbase{0};

        stream >>
            Using<LimitedStringFormatter<75>>(name);

        stream >> coin.amount >> height >> coinbase;

        stream >>
            Using<LimitedStringFormatter<66>>(script);

        R::Require(
            i == 0 || previous < name,
            "Duplicate or unordered checkpoint collateral"
        );

        R::Require(
            R::ValidBond(name),
            "Invalid checkpoint collateral outpoint"
        );

        R::Require(
            coinbase <= 1,
            "Invalid checkpoint coinbase flag"
        );

        coin.height = height;
        coin.coinbase = coinbase != 0;

        for (unsigned char byte : script) {
            coin.script.push_back(byte);
        }

        const auto inserted =
            result.bonds.emplace(
                name, std::move(coin)
            ).second;

        R::Require(
            inserted,
            "Duplicate checkpoint collateral"
        );

        previous = std::move(name);
    }

    R::Require(
        stream.empty(),
        "Trailing checkpoint payload data"
    );

    Validate(result, index);

    R::Require(
        Encode(result, index) == encoded,
        "Noncanonical checkpoint encoding"
    );

    return result;
}

} // namespace Codec

inline void VerifyCodecNegatives(
    const Checkpoint& checkpoint,
    const CBlockIndex& tip)
{
    const auto encoded =
        Codec::Encode(checkpoint, tip);

    const auto payload =
        Codec::EncodePayload(checkpoint, tip);

    const auto reject =
        [](const char* name, auto&& operation) {

            bool rejected{false};

            try {
                operation();
            } catch (const std::exception&) {
                rejected = true;
            }

            R::Require(
                rejected,
                "Malformed checkpoint accepted"
            );

            LogInfo(
                "VPoP checkpoint codec negative: case=%s rejected",
                name
            );
        };

    reject("empty", [&] {
        (void)Codec::Decode("", tip);
    });

    reject("truncated", [&] {
        (void)Codec::Decode(
            encoded.substr(0, encoded.size() - 1),
            tip
        );
    });

    reject("trailing_record", [&] {
        (void)Codec::Decode(encoded + "x", tip);
    });

    reject("unknown_version", [&] {
        auto invalid = encoded;
        invalid[0] = 99;
        (void)Codec::Decode(invalid, tip);
    });

    reject("checksum_mismatch", [&] {
        auto invalid = encoded;
        invalid.back() ^= 1;
        (void)Codec::Decode(invalid, tip);
    });

    reject("oversized", [&] {
        (void)Codec::Decode(
            std::string(
                Codec::MAX_RECORD_BYTES + 1, 'x'
            ),
            tip
        );
    });

    // Recompute the checksum deliberately.
    // Structural validation must still reject it.
    reject("trailing_payload", [&] {
        (void)Codec::Decode(
            Codec::Pack(payload + "x"),
            tip
        );
    });

    if (tip.pprev) {

        reject("wrong_block_index", [&] {
            (void)Codec::Decode(
                encoded, *tip.pprev
            );
        });
    }

    reject("excessive_collateral_count", [&] {

        DataStream invalid{};

        Codec::WritePrefix(invalid, checkpoint);

        WriteCompactSize(
            invalid, MAX_BONDS + 1
        );

        (void)Codec::Decode(
            Codec::Pack(invalid.str()),
            tip
        );
    });

    reject("noncanonical_compactsize", [&] {

        DataStream invalid{};

        Codec::WritePrefix(invalid, checkpoint);

        // Value 1 must use its shortest encoding.
        invalid << uint8_t{253} << uint16_t{1};

        (void)Codec::Decode(
            Codec::Pack(invalid.str()),
            tip
        );
    });

    if (!checkpoint.bonds.empty()) {

        const auto& [name, coin] =
            *checkpoint.bonds.begin();

        reject("duplicate_collateral", [&] {

            DataStream invalid{};

            Codec::WritePrefix(
                invalid, checkpoint
            );

            WriteCompactSize(invalid, 2);

            for (int i = 0; i < 2; ++i) {

                Codec::WriteBond(
                    invalid,
                    name,
                    coin,
                    static_cast<uint8_t>(
                        coin.coinbase)
                );
            }

            (void)Codec::Decode(
                Codec::Pack(invalid.str()),
                tip
            );
        });

        reject("invalid_coinbase_flag", [&] {

            DataStream invalid{};

            Codec::WritePrefix(
                invalid, checkpoint
            );

            WriteCompactSize(invalid, 1);

            Codec::WriteBond(
                invalid, name, coin, 2
            );

            (void)Codec::Decode(
                Codec::Pack(invalid.str()),
                tip
            );
        });
    }
}

// This adapter rejects all attempted historical
// block reads at or below the checkpoint.

template <typename BlockManager>
struct TailReader {
    BlockManager& manager;
    int cutoff;
    size_t reads{0};

    bool ReadBlock(
        CBlock& block,
        const CBlockIndex& index)
    {
        R::Require(
            index.nHeight > cutoff,
            "Recovery attempted pre-checkpoint block read"
        );

        ++reads;

        return manager.ReadBlock(block, index);
    }
};

template <typename BlockManager>
Checkpoint VerifySplits(
    const CBlockIndex& tip,
    BlockManager& blockman,
    bool exhaustive = true,
    const std::string* verified_reference = nullptr,
    const Checkpoint* independent_complete = nullptr)
{
    VirtualCoinVPoPProfile::ScopeTimer profile_splits{
        "verify_splits", tip.nHeight
    };
    const auto reference =
        verified_reference
            ? *verified_reference
            : O::EncodeChainState(tip, blockman);

    LogInfo(
        "VPOP_BE5_REFERENCE reused=%d height=%d",
        verified_reference != nullptr ? 1 : 0,
        tip.nHeight
    );

    R::Require(
        !independent_complete ||
        (!exhaustive && verified_reference),
        "Unexpected startup recovery reference");

    const auto complete =
        independent_complete
            ? *independent_complete
            : Capture(tip, blockman);

    if (independent_complete) {
        Validate(complete, tip);
    }

    LogInfo(
        "VPOP_BJ4_COMPLETE reused=%d height=%d",
        independent_complete != nullptr ? 1 : 0,
        tip.nHeight);

    R::Require(
        S::Encode(complete.state) == reference,
        "Complete recovery/reference mismatch"
    );

    std::set<int> cutoffs{tip.nHeight};

    if (exhaustive) {

        cutoffs.insert(0);

        for (const int height : {124, 156, 160, 170}) {

            if (height <= tip.nHeight) {
                cutoffs.insert(height);
            }
        }
    }

    LogInfo(
        "VPOP_BE4_SPLITS mode=%s height=%d count=%d",
        exhaustive ? "exhaustive" : "routine",
        tip.nHeight,
        static_cast<int>(cutoffs.size())
    );

    for (const int height : cutoffs) {
        VirtualCoinVPoPProfile::ScopeTimer profile_split{
            "individual_recovery_split", tip.nHeight, height
        };

        const auto* index = tip.GetAncestor(height);

        R::Require(
            index != nullptr,
            "Missing recovery split ancestor"
        );

        // Reuse the independently verified tip results
        // only within this VerifySplits invocation.
        // Historical splits still reconstruct independently.
        const bool reuse_tip = height == tip.nHeight;

        const auto checkpoint =
            reuse_tip ? complete : Capture(*index, blockman);

        const auto checkpoint_reference =
            reuse_tip ? reference :
                O::EncodeChainState(*index, blockman);

        R::Require(
            S::Encode(checkpoint.state) ==
                checkpoint_reference,
            "Checkpoint/reference mismatch"
        );

        TailReader<BlockManager> reader{
            blockman, height
        };

        const auto encoded =
            Codec::Encode(checkpoint, *index);

        const auto decoded =
            Codec::Decode(encoded, *index);

        R::Require(
            Equal(decoded, checkpoint),
            "Checkpoint codec round-trip mismatch"
        );

        R::Require(
            Codec::Encode(decoded, *index) == encoded,
            "Checkpoint encoding is not deterministic"
        );

        const auto resumed =
            Resume(decoded, tip, reader);

        LogInfo(
            "VPoP checkpoint codec verified: height=%d tip=%d bytes=%d digest=%s",
            height,
            tip.nHeight,
            static_cast<int>(encoded.size()),
            Codec::Digest(
                Codec::EncodePayload(decoded, *index)
            ).ToString()
        );

        R::Require(
            Equal(resumed, complete),
            "Resumed recovery checkpoint mismatch"
        );

        R::Require(
            S::Encode(resumed.state) == reference,
            "Resumed recovery/reference mismatch"
        );

        R::Require(
            reader.reads ==
                static_cast<size_t>(tip.nHeight - height),
            "Recovery tail read count mismatch"
        );

        LogInfo(
            "VPoP recovery split: height=%d tip=%d reads=%d bonds=%d registered=%d",
            height,
            tip.nHeight,
            static_cast<int>(reader.reads),
            static_cast<int>(checkpoint.bonds.size()),
            static_cast<int>(
                checkpoint.state.registry.records.size())
        );
    }

    VerifyCodecNegatives(complete, tip);

    // Confirm that a checkpoint from a different
    // genesis cannot be accepted.

    {
        auto wrong = complete;
        wrong.genesis = std::string(64, '0');

        bool rejected{false};

        try {
            TailReader<BlockManager> reader{
                blockman, tip.nHeight
            };

            (void)Resume(wrong, tip, reader);

        } catch (const std::invalid_argument&) {
            rejected = true;
        }

        R::Require(
            rejected,
            "Incorrect recovery genesis accepted"
        );

        LogInfo(
            "VPoP recovery negative: wrong genesis rejected"
        );
    }

    if (tip.nHeight > 0) {

        auto wrong = complete;
        wrong.state.registry.tip = complete.genesis;

        bool rejected{false};

        try {
            TailReader<BlockManager> reader{
                blockman, tip.nHeight
            };

            (void)Resume(wrong, tip, reader);

        } catch (const std::invalid_argument&) {
            rejected = true;
        }

        R::Require(
            rejected,
            "Incorrect recovery block binding accepted"
        );

        LogInfo(
            "VPoP recovery negative: wrong block binding rejected"
        );
    }

    LogInfo(
        "VPoP recovery foundation verified: height=%d splits=%d",
        tip.nHeight,
        static_cast<int>(cutoffs.size())
    );

    return complete;
}

} // namespace VirtualCoinVPoPRecovery
