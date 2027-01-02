#ifndef VIRTUALCOIN_VPOP_ADAPTER_H
#define VIRTUALCOIN_VPOP_ADAPTER_H

// Experimental test-only adapter.
// Not connected to production consensus.

#include "virtualcoin_vpop_registry.h"

#include <coins.h>
#include <common/signmessage.h>
#include <consensus/consensus.h>
#include <crypto/sha256.h>
#include <crypto/sha512.h>
#include <pubkey.h>
#include <script/script.h>
#include <util/strencodings.h>

#include <array>
#include <map>
#include <string>
#include <vector>

namespace VirtualCoinAdapter {

namespace Registry = VirtualCoinRegistry;

using Registry::Require;
using Registry::Identity;

using Signature = std::vector<unsigned char>;
using Bindings = std::map<std::string, COutPoint>;

inline constexpr char DOMAIN[]{
    "VirtualCoin/VPoP/NativeAdapter/v1"
};

inline bool ValidKey(const CPubKey& pub)
{
    return pub.size() == 1313 &&
           pub[0] == 9 &&
           pub.IsFullyValid();
}

inline Identity IdentityOf(const CPubKey& pub)
{
    Require(ValidKey(pub), "Invalid ML-DSA-44 key");

    static constexpr char TAG[]{
        "VirtualCoin/VPoP/Identity/v1"
    };

    std::array<unsigned char, 32> digest{};

    CSHA256()
        .Write(
            reinterpret_cast<const unsigned char*>(TAG),
            sizeof(TAG)
        )
        .Write(pub.begin(), pub.size())
        .Finalize(digest.data());

    return HexStr(digest);
}

inline CScript CollateralScript(const CPubKey& pub)
{
    Require(ValidKey(pub), "Invalid collateral public key");

    const CScript witness =
        CScript()
        << std::vector<unsigned char>(
            pub.begin(), pub.end()
        )
        << OP_CHECKSIG;

    std::vector<unsigned char> commitment(64);

    CSHA512()
        .Write(witness.data(), witness.size())
        .Finalize(commitment.data());

    return CScript() << OP_1 << commitment;
}

inline std::string BondName(const COutPoint& out)
{
    return out.hash.ToString() +
           ":" +
           std::to_string(out.n);
}

inline int NextSlot(const Registry::State& state)
{
    return state.height / Registry::SLOT_BLOCKS;
}

inline std::string NextAnchor(
    const Registry::State& state
)
{
    return state.height % Registry::SLOT_BLOCKS == 0
        ? state.tip
        : state.anchor;
}

inline std::string RegistrationMessage(
    const Registry::State& state,
    const std::string& chain,
    const CPubKey& pub,
    const COutPoint& bond
)
{
    Require(
        Registry::ValidHash(chain),
        "Invalid chain domain"
    );

    Require(
        state.height < std::numeric_limits<int>::max(),
        "Height overflow"
    );

    // Fixed-order ASCII test encoding.
    // All variable fields are canonical hex or integers.

    return std::string(DOMAIN)
        + "|register|"
        + chain
        + "|" + IdentityOf(pub)
        + "|" + HexStr(
            std::span<const unsigned char>(
                pub.begin(), pub.size()
            )
        )
        + "|" + BondName(bond)
        + "|" + HexStr(CollateralScript(pub))
        + "|" + std::to_string(state.height + 1)
        + "|" + state.tip;
}

inline std::string HeartbeatMessage(
    const Registry::State& state,
    const std::string& chain,
    const CPubKey& pub,
    const COutPoint& bond
)
{
    Require(
        Registry::ValidHash(chain),
        "Invalid chain domain"
    );

    return std::string(DOMAIN)
        + "|heartbeat|"
        + chain
        + "|" + IdentityOf(pub)
        + "|" + BondName(bond)
        + "|" + std::to_string(NextSlot(state))
        + "|" + NextAnchor(state);
}

inline bool VerifySignature(
    const CPubKey& pub,
    const std::string& message,
    const Signature& signature
)
{
    if (!ValidKey(pub) ||
        signature.empty() ||
        signature.size() > 5000) {

        return false;
    }

    return pub.Verify(
        MessageHash(message),
        signature,
        /*legacy_mode=*/false
    );
}

struct SignedEvent {
    char kind{'?'};
    CPubKey pub;
    COutPoint bond;
    Signature signature;
};

inline Registry::Event Registration(
    const Registry::State& state,
    const std::string& chain,
    const CCoinsViewCache& coins,
    const SignedEvent& request
)
{
    Registry::Event result;

    result.kind = 'R';
    result.identity = IdentityOf(request.pub);
    result.bond = BondName(request.bond);

    const Coin& coin = coins.AccessCoin(request.bond);

    Require(
        !coin.IsSpent(),
        "Missing or spent collateral"
    );

    Require(
        coin.out.scriptPubKey ==
            CollateralScript(request.pub),
        "Collateral ownership mismatch"
    );

    Require(
        coin.out.nValue >= Registry::MIN_BOND &&
        MoneyRange(coin.out.nValue),
        "Invalid collateral amount"
    );

    Require(
        state.height < std::numeric_limits<int>::max(),
        "Height overflow"
    );

    const int height = state.height + 1;

    Require(
        coin.nHeight < static_cast<unsigned int>(height),
        "Invalid collateral height"
    );

    const int confirmations =
        height - static_cast<int>(coin.nHeight);

    Require(
        confirmations >= Registry::MIN_CONFIRMATIONS,
        "Immature collateral"
    );

    if (coin.IsCoinBase()) {

        Require(
            confirmations >= COINBASE_MATURITY,
            "Immature coinbase collateral"
        );
    }

    Require(
        VerifySignature(
            request.pub,
            RegistrationMessage(
                state, chain, request.pub, request.bond
            ),
            request.signature
        ),
        "Invalid registration signature"
    );

    // These flags are now derived from native verification,
    // not supplied by the signed event.

    result.exists = true;
    result.signature_valid = true;
    result.owner = result.identity;
    result.value = coin.out.nValue;

    result.created_height =
        static_cast<int>(coin.nHeight);

    return result;
}

inline Registry::Event Heartbeat(
    const Registry::State& state,
    const std::string& chain,
    const SignedEvent& request
)
{
    Registry::Event result;

    result.kind = 'H';
    result.identity = IdentityOf(request.pub);

    const auto it = state.records.find(
        result.identity
    );

    Require(
        it != state.records.end(),
        "Unknown participant"
    );

    Require(
        it->second.bond == BondName(request.bond),
        "Incorrect heartbeat collateral"
    );

    Require(
        VerifySignature(
            request.pub,
            HeartbeatMessage(
                state, chain, request.pub, request.bond
            ),
            request.signature
        ),
        "Invalid heartbeat signature"
    );

    result.slot = NextSlot(state);
    result.anchor = NextAnchor(state);
    result.signature_valid = true;

    return result;
}

inline Registry::State Connect(
    const Registry::State& previous,
    const std::string& chain,
    const std::string& next_hash,
    const CCoinsViewCache& coins,
    const Bindings& bindings,
    const std::vector<SignedEvent>& requests
)
{
    Registry::ValidateState(previous);

    Require(
        Registry::ValidHash(chain),
        "Invalid chain domain"
    );

    Require(
        Registry::ValidHash(next_hash),
        "Invalid next block"
    );

    Require(
        requests.size() <= Registry::MAX_EVENTS,
        "Too many participation events"
    );

    std::vector<std::string> spent;
    std::vector<Registry::Event> events;

    // The coin view represents the authenticated UTXO
    // state after transaction processing.

    for (const auto& [id, record] : previous.records) {

        (void)id;

        const auto it = bindings.find(record.bond);

        Require(
            it != bindings.end(),
            "Missing tracked collateral binding"
        );

        Require(
            BondName(it->second) == record.bond,
            "Incorrect tracked collateral binding"
        );

        if (coins.AccessCoin(it->second).IsSpent()) {
            spent.push_back(record.bond);
        }
    }

    for (const auto& request : requests) {

        if (request.kind == 'R') {

            events.push_back(
                Registration(
                    previous, chain, coins, request
                )
            );

        } else if (request.kind == 'H') {

            events.push_back(
                Heartbeat(
                    previous, chain, request
                )
            );

        } else {

            throw std::invalid_argument(
                "Unknown signed event"
            );
        }
    }

    return Registry::Connect(
        previous, next_hash, spent, events
    );
}

} // namespace VirtualCoinAdapter

#endif
