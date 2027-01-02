#ifndef VIRTUALCOIN_VPOP_REGISTRY_H
#define VIRTUALCOIN_VPOP_REGISTRY_H

// Experimental deterministic state-transition engine.
//
// Signature verification and authenticated UTXO lookup
// are external adapter responsibilities in this prototype.
// Never activate this implementation as consensus directly.

#include "virtualcoin_vpop.h"

#include <charconv>
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace VirtualCoinRegistry {

using VirtualCoinVPoP::Identity;

inline constexpr CAmount MIN_BOND{100 * COIN};
inline constexpr int MIN_CONFIRMATIONS{6};
inline constexpr int SLOT_BLOCKS{5};
inline constexpr int WINDOW{288};
inline constexpr int MIN_HEARTBEATS{260};
inline constexpr size_t MAX_IDENTITIES{256};
inline constexpr size_t MAX_EVENTS{512};

inline void Require(bool condition, const char* reason)
{
    if (!condition) {
        throw std::invalid_argument(reason);
    }
}

inline bool ValidHash(const std::string& hash)
{
    return VirtualCoinVPoP::ValidIdentity(hash);
}

inline bool ValidBond(const std::string& bond)
{
    if (bond.size() < 66 ||
        bond.size() > 75 ||
        bond[64] != ':' ||
        !ValidHash(bond.substr(0, 64))) {
        return false;
    }

    if (bond.size() > 66 && bond[65] == '0') {
        return false;
    }

    uint32_t index{0};

    const char* first = bond.data() + 65;
    const char* last = bond.data() + bond.size();

    const auto result =
        std::from_chars(first, last, index);

    return result.ec == std::errc{} &&
           result.ptr == last;
}

struct Participant {
    std::string bond;
    int registered_slot{0};
    std::set<int> heartbeats;

    bool operator==(const Participant&) const = default;
};

struct State {
    int height{0};
    std::string tip;
    std::string anchor;
    std::map<Identity, Participant> records;

    bool operator==(const State&) const = default;
};

struct Event {
    char kind{'?'};

    Identity identity;

    // Registration inputs supplied by verification adapters.
    std::string bond;
    Identity owner;
    CAmount value{0};
    int created_height{0};
    bool exists{false};
    bool signature_valid{false};

    // Heartbeat context.
    int slot{0};
    std::string anchor;
};

inline State Genesis(const std::string& hash)
{
    Require(ValidHash(hash), "Invalid genesis");

    State state;
    state.tip = hash;
    state.anchor = hash;

    return state;
}

inline std::vector<Identity> Eligible(const State& state)
{
    const int slot = state.height / SLOT_BLOCKS;
    const int first = slot - WINDOW;

    std::vector<Identity> result;

    for (const auto& [id, record] : state.records) {

        if (first <= record.registered_slot) {
            continue;
        }

        int count{0};

        for (int seen : record.heartbeats) {

            if (seen >= first && seen < slot) {
                ++count;
            }
        }

        if (count >= MIN_HEARTBEATS) {
            result.push_back(id);
        }
    }

    return result;
}

inline void ValidateState(const State& state)
{
    Require(state.height >= 0, "Invalid height");
    Require(ValidHash(state.tip), "Invalid tip");
    Require(ValidHash(state.anchor), "Invalid anchor");

    Require(
        state.records.size() <= MAX_IDENTITIES,
        "Registry capacity exceeded"
    );

    std::set<std::string> bonds;

    const int slot = state.height / SLOT_BLOCKS;

    for (const auto& [id, record] : state.records) {

        Require(ValidHash(id), "Invalid identity");

        Require(
            ValidBond(record.bond),
            "Invalid collateral outpoint"
        );

        Require(
            bonds.insert(record.bond).second,
            "Duplicate collateral"
        );

        Require(
            record.registered_slot >= 0 &&
            record.registered_slot <= slot,
            "Invalid registration slot"
        );

        Require(
            record.heartbeats.size() <= WINDOW + 1,
            "Heartbeat history exceeded"
        );

        for (int seen : record.heartbeats) {

            Require(
                seen > record.registered_slot &&
                seen <= slot &&
                seen >= slot - WINDOW - 1,
                "Invalid heartbeat history"
            );
        }
    }
}

inline State Connect(
    const State& previous,
    const std::string& next_hash,
    const std::vector<std::string>& spent,
    const std::vector<Event>& events
)
{
    ValidateState(previous);

    Require(
        previous.height < std::numeric_limits<int>::max(),
        "Height overflow"
    );

    Require(
        ValidHash(next_hash),
        "Invalid next block hash"
    );

    Require(
        events.size() <= MAX_EVENTS,
        "Too many participation events"
    );

    State next{previous};

    const int height = previous.height + 1;
    const int slot = previous.height / SLOT_BLOCKS;

    if (previous.height % SLOT_BLOCKS == 0) {
        next.anchor = previous.tip;
    }

    std::set<std::string> spent_set;

    for (const auto& bond : spent) {

        Require(
            ValidBond(bond),
            "Invalid spent outpoint"
        );

        spent_set.insert(bond);
    }

    // Process collateral spending before registration
    // or heartbeat events for the new block.

    for (auto it = next.records.begin();
         it != next.records.end();) {

        if (spent_set.contains(it->second.bond)) {
            it = next.records.erase(it);
        } else {
            ++it;
        }
    }

    // Maintain bounded heartbeat history.

    for (auto& [id, record] : next.records) {

        (void)id;

        auto end = record.heartbeats.lower_bound(
            slot - WINDOW
        );

        record.heartbeats.erase(
            record.heartbeats.begin(),
            end
        );
    }

    for (const auto& event : events) {

        Require(
            ValidHash(event.identity),
            "Invalid identity"
        );

        if (event.kind == 'R') {

            Require(
                next.records.size() < MAX_IDENTITIES,
                "Registry capacity exceeded"
            );

            Require(
                !next.records.contains(event.identity),
                "Duplicate participant"
            );

            Require(
                ValidBond(event.bond),
                "Invalid collateral outpoint"
            );

            for (const auto& [id, record] : next.records) {

                (void)id;

                Require(
                    record.bond != event.bond,
                    "Collateral already registered"
                );
            }

            Require(
                event.exists &&
                !spent_set.contains(event.bond),
                "Missing or spent collateral"
            );

            Require(
                event.value >= MIN_BOND &&
                event.value <= VirtualCoinRewards::SUPPLY_LIMIT,
                "Invalid collateral amount"
            );

            Require(
                event.owner == event.identity,
                "Collateral ownership mismatch"
            );

            Require(
                event.created_height >= 0 &&
                event.created_height < height &&
                height - event.created_height
                    >= MIN_CONFIRMATIONS,
                "Immature collateral"
            );

            Require(
                event.signature_valid,
                "Invalid registration signature"
            );

            next.records.emplace(
                event.identity,
                Participant{event.bond, slot, {}}
            );

        } else if (event.kind == 'H') {

            auto it = next.records.find(event.identity);

            Require(
                it != next.records.end(),
                "Unknown or revoked participant"
            );

            auto& record = it->second;

            Require(
                slot > record.registered_slot,
                "Registration slot not complete"
            );

            Require(
                !record.heartbeats.contains(slot),
                "Duplicate heartbeat slot"
            );

            Require(
                event.slot == slot &&
                event.anchor == next.anchor &&
                event.signature_valid,
                "Invalid heartbeat signature or context"
            );

            record.heartbeats.insert(slot);

        } else {

            throw std::invalid_argument(
                "Unknown participation event"
            );
        }
    }

    next.height = height;
    next.tip = next_hash;

    ValidateState(next);

    return next;
}

} // namespace VirtualCoinRegistry

#endif
