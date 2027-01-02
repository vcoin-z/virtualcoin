#pragma once

#include "virtualcoin_vpop.h"
#include "virtualcoin_vpop_history_limits.h"

#include <algorithm>
#include <cstdint>
#include <stdexcept>

namespace VirtualCoinEmptyAccounting {

namespace V = VirtualCoinVPoP;
namespace M = VirtualCoinRewards;

inline V::State Reconstruct(int height)
{
    if (!VirtualCoinHistoryLimits::ValidHeight(height)) {
        throw std::invalid_argument(
            "Invalid empty accounting height");
    }

    CAmount total{0};

    int64_t begin{1};

    constexpr int64_t interval{
        M::HALVING_INTERVAL
    };

    while (begin <= height) {

        const int64_t era = begin / interval;

        int64_t end = std::min<int64_t>(
            height,
            (era + 1) * interval - 1
        );

        // Process special issuance heights separately.
        for (const int64_t special : {
            int64_t{M::TREASURY_HEIGHT},
            int64_t{M::ADJUSTMENT_HEIGHT}
        }) {

            if (begin == special) {
                end = begin;
            } else if (begin < special &&
                       special <= end) {
                end = special - 1;
            }
        }

        const CAmount participation =
            M::Split(
                static_cast<int>(begin)
            ).participation;

        const CAmount count = end - begin + 1;

        if (participation < 0 ||
            count <= 0 ||
            participation > M::SUPPLY_LIMIT / count) {

            throw std::overflow_error(
                "Invalid empty accounting segment");
        }

        total = V::CheckedAdd(
            total,
            participation * count
        );

        begin = end + 1;
    }

    V::State result;

    result.height = height;
    result.accrued = total;
    result.carry = total;
    result.settled = 0;

    V::ValidateState(result);

    return result;
}

} // namespace VirtualCoinEmptyAccounting
