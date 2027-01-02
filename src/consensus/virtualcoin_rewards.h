// Copyright (c) 2026 The VirtualCoin developers
// Distributed under the MIT software license.

#ifndef BITCOIN_CONSENSUS_VIRTUALCOIN_REWARDS_H
#define BITCOIN_CONSENSUS_VIRTUALCOIN_REWARDS_H

#include <consensus/amount.h>
#include <algorithm>

namespace VirtualCoinRewards {

// Candidate monetary policy. Not activated in block validation.

inline constexpr CAmount SUPPLY_LIMIT{
    CAmount{221000000} * COIN
};

inline constexpr CAmount INITIAL_SUBSIDY{20 * COIN};

inline constexpr int HALVING_INTERVAL{525000};
inline constexpr int TREASURY_HEIGHT{50000};
inline constexpr int ADJUSTMENT_HEIGHT{50};

inline constexpr CAmount TREASURY_SUBSIDY{
    CAmount{200000000} * COIN
};

constexpr CAmount UnadjustedSchedule()
{
    CAmount total{0};

    for (int era = 0; era < 64; ++era) {
        total +=
            (INITIAL_SUBSIDY >> era) * HALVING_INTERVAL;
    }

    // Remove genesis subsidy and ordinary subsidy at the treasury height.
    return total - 2 * INITIAL_SUBSIDY + TREASURY_SUBSIDY;
}

inline constexpr CAmount SUPPLY_ADJUSTMENT{
    SUPPLY_LIMIT - UnadjustedSchedule()
};

static_assert(SUPPLY_ADJUSTMENT == 4006825000LL);

constexpr CAmount Subsidy(int height)
{
    if (height <= 0) return 0;

    if (height == TREASURY_HEIGHT) {
        return TREASURY_SUBSIDY;
    }

    if (height == ADJUSTMENT_HEIGHT) {
        return INITIAL_SUBSIDY + SUPPLY_ADJUSTMENT;
    }

    const int era{height / HALVING_INTERVAL};

    return era >= 64 ? 0 : INITIAL_SUBSIDY >> era;
}

struct Allocation {
    CAmount miner;
    CAmount participation;
    CAmount treasury;
};

constexpr Allocation Split(int height)
{
    const CAmount total{Subsidy(height)};

    if (height == TREASURY_HEIGHT) {
        return {0, 0, total};
    }

    const CAmount participation{
        std::min(COIN, total / 2)
    };

    return {
        total - participation,
        participation,
        0
    };
}

} // namespace VirtualCoinRewards

#endif // BITCOIN_CONSENSUS_VIRTUALCOIN_REWARDS_H
