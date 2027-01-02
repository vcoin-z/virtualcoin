#ifndef VIRTUALCOIN_VPOP_H
#define VIRTUALCOIN_VPOP_H

// VirtualCoin experimental participation accounting.
// Standalone reference implementation.
// Not yet activated in blockchain consensus.

#include <consensus/virtualcoin_rewards.h>

#include <algorithm>
#include <cstdint>
#include <limits>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>

namespace VirtualCoinVPoP {

inline constexpr int EPOCH_BLOCKS{60};

using Identity = std::string;
using Credits = std::map<Identity, CAmount>;

struct State {
    int height{0};
    CAmount accrued{0};
    CAmount carry{0};
    CAmount settled{0};
    Credits pending;

    bool operator==(const State&) const = default;
};

struct Transition {
    State state;
    Credits payout;
};

inline bool ValidIdentity(const Identity& identity)
{
    if (identity.size() != 64) {
        return false;
    }

    return std::all_of(
        identity.begin(),
        identity.end(),
        [](unsigned char c) {
            return (c >= '0' && c <= '9') ||
                   (c >= 'a' && c <= 'f');
        }
    );
}

inline CAmount CheckedAdd(CAmount a, CAmount b)
{
    constexpr CAmount LIMIT{
        VirtualCoinRewards::SUPPLY_LIMIT
    };

    if (a < 0 || b < 0 ||
        a > LIMIT || b > LIMIT ||
        b > LIMIT - a) {
        throw std::overflow_error(
            "VPoP monetary range exceeded"
        );
    }

    return a + b;
}

inline CAmount Sum(const Credits& credits)
{
    CAmount total{0};

    for (const auto& [identity, amount] : credits) {

        if (!ValidIdentity(identity) || amount <= 0) {
            throw std::invalid_argument(
                "Invalid participation credit"
            );
        }

        total = CheckedAdd(total, amount);
    }

    return total;
}

inline void ValidateState(const State& state)
{
    if (state.height < 0 ||
        state.accrued < 0 ||
        state.carry < 0 ||
        state.settled < 0) {

        throw std::invalid_argument(
            "Invalid participation state"
        );
    }

    const CAmount accounted = CheckedAdd(
        CheckedAdd(state.carry, state.settled),
        Sum(state.pending)
    );

    if (accounted != state.accrued) {

        throw std::invalid_argument(
            "Participation conservation failure"
        );
    }
}

inline Transition Connect(
    const State& previous,
    int height,
    std::vector<Identity> identities
)
{
    ValidateState(previous);

    if (previous.height ==
            std::numeric_limits<int>::max() ||
        height != previous.height + 1) {

        throw std::invalid_argument(
            "Nonsequential or replayed block"
        );
    }

    for (const auto& identity : identities) {

        if (!ValidIdentity(identity)) {

            throw std::invalid_argument(
                "Invalid canonical identity"
            );
        }
    }

    std::sort(identities.begin(), identities.end());

    if (std::adjacent_find(
            identities.begin(),
            identities.end()
        ) != identities.end()) {

        throw std::invalid_argument(
            "Duplicate participant identity"
        );
    }

    const auto reward =
        VirtualCoinRewards::Split(height);

    State next{previous};

    next.height = height;

    next.accrued = CheckedAdd(
        next.accrued,
        reward.participation
    );

    next.carry = CheckedAdd(
        next.carry,
        reward.participation
    );

    if (!identities.empty() &&
        next.carry != 0 &&
        height != VirtualCoinRewards::TREASURY_HEIGHT) {

        const auto count = identities.size();

        if (count >
            static_cast<uint64_t>(
                std::numeric_limits<CAmount>::max()
            )) {

            throw std::overflow_error(
                "Participant count exceeded"
            );
        }

        const CAmount divisor =
            static_cast<CAmount>(count);

        const CAmount quotient =
            next.carry / divisor;

        const auto remainder =
            static_cast<size_t>(next.carry % divisor);

        const size_t offset =
            static_cast<size_t>(height) % count;

        for (size_t i = 0; i < count; ++i) {

            // Same circular remainder allocation
            // used by the Python reference model.

            const size_t distance =
                i >= offset
                    ? i - offset
                    : count - (offset - i);

            const CAmount amount =
                quotient + (distance < remainder ? 1 : 0);

            if (amount > 0) {

                auto& balance =
                    next.pending[identities[i]];

                balance = CheckedAdd(
                    balance, amount
                );
            }
        }

        next.carry = 0;
    }

    Credits payout;

    if (height % EPOCH_BLOCKS == 0) {

        payout.swap(next.pending);

        next.settled = CheckedAdd(
            next.settled,
            Sum(payout)
        );
    }

    ValidateState(next);

    return {next, payout};
}

} // namespace VirtualCoinVPoP

#endif // VIRTUALCOIN_VPOP_H
