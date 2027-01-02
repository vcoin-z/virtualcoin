#pragma once

#include "virtualcoin_vpop_daemon.h"
#include "virtualcoin_vpop_history_limits.h"
#include "virtualcoin_vpop_carrier.h"
#include "virtualcoin_vpop_profile.h"

#include <signed_message_hash.h>
#include <consensus/consensus.h>
#include <crypto/sha256.h>
#include <crypto/sha512.h>
#include <primitives/block.h>
#include <pubkey.h>
#include <script/script.h>
#include <util/strencodings.h>

#include <array>
#include <map>
#include <set>
#include <span>
#include <vector>

namespace VirtualCoinOnchainVPoP {

namespace R = VirtualCoinRegistry;
namespace S = VPoPStateCodec;
namespace C = VirtualCoinCarrier;

constexpr int MAX_HEIGHT{VirtualCoinHistoryLimits::MAX_HEIGHT};
constexpr size_t MAX_BONDS{65536};
constexpr size_t MAX_CARRIERS_PER_BLOCK{8};

struct Bond {
    CAmount amount;
    CScript script;
    int height;
    bool coinbase;
};

inline std::string BondName(
    const std::string& txid,
    uint32_t index)
{
    return txid + ":" + std::to_string(index);
}

inline uint32_t Read32(
    const C::Bytes& data, size_t offset)
{
    R::Require(
        offset <= data.size() &&
        data.size() - offset >= 4,
        "Truncated VPoP integer"
    );

    uint32_t result{0};

    for (unsigned int i = 0; i < 4; ++i) {
        result |= uint32_t(data[offset + i]) << (8 * i);
    }

    return result;
}

inline std::string FieldHex(
    const C::Bytes& data,
    size_t offset,
    size_t length)
{
    R::Require(
        offset <= data.size() &&
        length <= data.size() - offset,
        "Truncated VPoP field"
    );

    return HexStr(
        std::span<const unsigned char>{data}
            .subspan(offset, length)
    );
}

inline std::string Identity(
    const C::Bytes& pub)
{
    static constexpr char domain[] =
        "VirtualCoin/VPoP/Identity/v1";

    std::array<unsigned char, 32> digest{};

    CSHA256 hash;

    // Include the terminating NUL in this domain.
    hash.Write(
        reinterpret_cast<const unsigned char*>(domain),
        sizeof(domain)
    );

    hash.Write(pub.data(), pub.size());
    hash.Finalize(digest.data());

    return HexStr(digest);
}

inline CScript CollateralScript(
    const C::Bytes& pub)
{
    const CScript witness =
        CScript() << pub << OP_CHECKSIG;

    std::vector<unsigned char> digest(64);

    CSHA512()
        .Write(witness.data(), witness.size())
        .Finalize(digest.data());

    return CScript() << OP_1 << digest;
}

inline bool CandidateBond(
    const CTxOut& output)
{
    return output.nValue >= R::MIN_BOND &&
        MoneyRange(output.nValue) &&
        output.scriptPubKey.size() == 66 &&
        output.scriptPubKey[0] == OP_1 &&
        output.scriptPubKey[1] == 64;
}

inline bool RecognizedCarrier(
    const CScript& script)
{
    if (script.empty() ||
        script[0] != OP_RETURN) {
        return false;
    }

    // Recognize the protocol marker even when
    // the subsequent canonical decoder rejects it.
    auto it = script.begin() + 1;

    opcodetype opcode;
    std::vector<unsigned char> data;

    if (!script.GetOp(it, opcode, data)) {
        return false;
    }

    return data.size() >= 4 &&
        data[0] == 'V' &&
        data[1] == 'C' &&
        data[2] == 'V' &&
        data[3] == 'P';
}

inline R::Event Authenticate(
    const CTxOut& output,
    const R::State& previous,
    const CBlockIndex& index,
    const std::string& genesis,
    const std::map<std::string, Bond>& bonds)
{
    const C::Bytes script(
        output.scriptPubKey.begin(),
        output.scriptPubKey.end()
    );

    const auto event =
        C::DecodeScript(script, output.nValue);

    const auto& data = event.prefix;

    R::Require(
        event.signature.size() == 2420,
        "Wrong ML-DSA-44 signature length"
    );

    R::Require(
        FieldHex(data, 6, 32) == genesis,
        "Foreign blockchain"
    );

    const auto anchor = FieldHex(data, 38, 32);
    const uint32_t position = Read32(data, 70);

    const auto bond_name = BondName(
        FieldHex(data, 74, 32),
        Read32(data, 106)
    );

    const C::Bytes pub(
        data.begin() + 110,
        data.end()
    );

    const CPubKey public_key{
        std::span<const unsigned char>{pub}
    };

    R::Require(
        public_key.IsValid(),
        "Invalid public key"
    );

    const auto identity = Identity(pub);

    const std::string message =
        "VirtualCoin/VPoP/Carrier/v1|" +
        HexStr(data);

    R::Require(
        public_key.Verify(
            SignedMessageHash(message),
            event.signature,
            false
        ),
        "Invalid VPoP signature"
    );

    const auto found = bonds.find(bond_name);

    R::Require(
        found != bonds.end(),
        "Missing or spent collateral"
    );

    const auto& coin = found->second;

    R::Require(
        coin.script == CollateralScript(pub),
        "Collateral ownership mismatch"
    );

    R::Require(
        coin.amount >= R::MIN_BOND,
        "Insufficient collateral"
    );

    R::Require(
        index.nHeight - coin.height >= 6,
        "Immature collateral"
    );

    R::Require(
        !coin.coinbase ||
        index.nHeight - coin.height >= COINBASE_MATURITY,
        "Immature coinbase collateral"
    );

    const int slot =
        (index.nHeight - 1) / R::SLOT_BLOCKS;

    const auto* slot_anchor =
        index.GetAncestor(slot * R::SLOT_BLOCKS);

    R::Require(
        slot_anchor != nullptr,
        "Missing slot anchor"
    );

    R::Event result{};

    result.kind = static_cast<char>(data[5]);
    result.identity = identity;
    result.bond = bond_name;
    result.owner = identity;
    result.value = coin.amount;
    result.created_height = coin.height;
    result.exists = true;
    result.signature_valid = true;
    result.slot = slot;
    result.anchor = anchor;

    if (result.kind == 'R') {

        R::Require(
            position == uint32_t(index.nHeight),
            "Wrong registration height"
        );

        R::Require(
            index.pprev &&
            anchor ==
                index.pprev->GetBlockHash().ToString(),
            "Wrong registration anchor"
        );

    } else {

        R::Require(
            position == uint32_t(slot),
            "Wrong heartbeat slot"
        );

        R::Require(
            anchor ==
                slot_anchor->GetBlockHash().ToString(),
            "Wrong heartbeat anchor"
        );

        const auto registered =
            previous.records.find(identity);

        R::Require(
            registered != previous.records.end() &&
            registered->second.bond == bond_name,
            "Heartbeat collateral mismatch"
        );
    }

    return result;
}

// Reuse the validated registry transition function.
inline R::State Transition(
    const R::State& previous,
    const std::string& block_hash,
    const std::vector<R::Event>& events,
    const std::set<std::string>& spent)
{
    return R::Connect(
        previous,
        block_hash,
        std::vector<std::string>(
            spent.begin(), spent.end()),
        events
    );
}

// Ephemeral output of an independently reconstructed active chain.
struct StartupReference {
    std::string parent;
    std::string tip;
    std::map<std::string, Bond> bonds;
    uint64_t transactions{0};
};

template <typename BlockManager>
std::string EncodeChainState(
    const CBlockIndex& tip,
    BlockManager& blockman,
    StartupReference* startup = nullptr)
{
    VirtualCoinVPoPProfile::ScopeTimer profile_encode{
        "encode_chain_state", tip.nHeight, 0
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

    std::map<std::string, Bond> bonds;

    uint64_t transactions{0};

    if (startup) startup->parent.clear();

    // Experimental bounded reconstruction.
    // Genesis outputs are deliberately excluded.
    for (int height = 1;
         height <= tip.nHeight;
         ++height) {

        if (startup && height == tip.nHeight) {

            R::Require(
                tip.pprev &&
                tip.pprev->nHeight == height - 1 &&
                registry.height == height - 1 &&
                registry.tip ==
                    tip.pprev->GetBlockHash().ToString(),
                "Startup parent reference binding mismatch");

            auto parent =
                VirtualCoinDaemonVPoP::ReconstructEmptyRegistry(
                    *tip.pprev);

            parent.registry = registry;

            const auto encoded_parent = S::Encode(parent);

            R::Require(
                S::Encode(S::Decode(encoded_parent)) ==
                    encoded_parent,
                "Startup parent registry codec mismatch");

            startup->parent = encoded_parent;
        }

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
        // Only the verification adapter has this observer.
        if constexpr (requires { blockman.NopNative(*index, registry); }) {
            blockman.NopNative(*index, registry);
        }
    }

    // Preserve the previously tested accounting model.
    // Eligibility distribution is intentionally disabled.
    auto result =
        VirtualCoinDaemonVPoP::ReconstructEmptyRegistry(tip);

    result.registry = std::move(registry);

    const auto encoded = S::Encode(result);

    R::Require(
        S::Encode(S::Decode(encoded)) == encoded,
        "Native registry codec mismatch"
    );

    if (startup) {
        startup->tip = encoded;
        startup->bonds = std::move(bonds);
        startup->transactions = transactions;
    }

    return encoded;
}

} // namespace VirtualCoinOnchainVPoP
