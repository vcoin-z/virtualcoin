#pragma once

// Standalone test-only module. Not linked into any daemon.

#include <vpop/virtualcoin_vpop_registry.h>
#include <algorithm>
#include <limits>
#include <map>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace RewardPrototype {

namespace R = VirtualCoinRegistry;
namespace V = VirtualCoinVPoP;

using Key = std::pair<R::Identity, std::string>;
using Credits = std::map<Key, CAmount>;

struct Binding {
    std::string bond;
    std::string script;
};

using Bindings = std::map<R::Identity, Binding>;

struct State {
    int height{0};
    CAmount budget{0}, unissued{0}, settled{0};
    Credits pending;
    bool operator==(const State&) const = default;
};

struct Result {
    State state;
    Credits payout;
    bool operator==(const Result&) const = default;
};

inline bool ScriptShape(const std::string& s)
{
    return s.size() == 132 &&
        s.starts_with("5140") &&
        std::all_of(s.begin(), s.end(), [](char c) {
            return (c >= '0' && c <= '9') ||
                   (c >= 'a' && c <= 'f');
        });
}

inline CAmount Sum(const Credits& credits)
{
    R::Require(
        credits.size() <= R::MAX_IDENTITIES * V::EPOCH_BLOCKS,
        "Prototype pending capacity"
    );

    CAmount total{0};

    for (const auto& [key, value] : credits) {

        R::Require(
            V::ValidIdentity(key.first) &&
            ScriptShape(key.second) &&
            value > 0,
            "Invalid prototype credit"
        );

        total = V::CheckedAdd(total, value);
    }

    return total;
}

inline void Validate(const State& s)
{
    R::Require(
        s.height >= 0,
        "Invalid prototype height"
    );

    R::Require(
        s.budget == V::CheckedAdd(
            V::CheckedAdd(s.unissued,s.settled),
            Sum(s.pending)
        ),
        "Prototype conservation failure"
    );

    R::Require(
        s.height % V::EPOCH_BLOCKS != 0 ||
        s.pending.empty(),
        "Unsettled epoch balance"
    );
}

inline Result Connect(
    const State& old,
    const R::State& parent,
    const std::set<std::string>& spent,
    const Bindings& verified_bindings
)
{
    Validate(old);

    R::ValidateState(parent);

    R::Require(
        old.height == parent.height &&
        old.height < std::numeric_limits<int>::max(),
        "Prototype parent height mismatch"
    );

    const int h = old.height + 1;

    const auto p =
        VirtualCoinRewards::Split(h).participation;

    auto ids = p > 0
        ? R::Eligible(parent)
        : std::vector<R::Identity>{};

    std::sort(ids.begin(),ids.end());

    std::vector<Key> beneficiaries;

    for (const auto& id : ids) {

        const auto& record = parent.records.at(id);

        if (spent.contains(record.bond))
            continue;

        const auto it = verified_bindings.find(id);

        R::Require(
            it != verified_bindings.end() &&
            it->second.bond == record.bond &&
            ScriptShape(it->second.script),
            "Missing or inconsistent verified binding"
        );

        // Authenticity requires a future verified native adapter.

        beneficiaries.emplace_back(
            id,it->second.script
        );
    }

    State next = old;

    next.height = h;

    next.budget = V::CheckedAdd(next.budget,p);

    if (beneficiaries.empty()) {

        next.unissued = V::CheckedAdd(
            next.unissued,p
        );

    } else {

        const auto n = beneficiaries.size();

        const auto q =
            p / static_cast<CAmount>(n);

        const auto r = static_cast<std::size_t>(
            p % static_cast<CAmount>(n)
        );

        const auto offset =
            static_cast<std::size_t>(h) % n;

        for (std::size_t i=0; i<n; ++i) {

            const auto amount =
                q + ((i+n-offset)%n < r ? 1 : 0);

            if (amount > 0) {

                auto& value =
                    next.pending[beneficiaries[i]];

                value = V::CheckedAdd(
                    value,amount
                );
            }
        }
    }

    Credits payout;

    if (h % V::EPOCH_BLOCKS == 0) {

        payout.swap(next.pending);

        next.settled = V::CheckedAdd(
            next.settled,Sum(payout)
        );
    }

    Validate(next);

    return {
        std::move(next),
        std::move(payout)
    };
}

}
