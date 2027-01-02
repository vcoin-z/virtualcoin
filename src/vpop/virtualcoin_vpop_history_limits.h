#pragma once

#include <consensus/consensus.h>

#include <cstdint>
#include <limits>

namespace VirtualCoinHistoryLimits {

// Reserve the final signed height value for loop termination
// and next-height arithmetic.
//
// Other node-wide height arithmetic still requires separate
// extreme-height review.

inline constexpr int MAX_HEIGHT{
    std::numeric_limits<int32_t>::max() - 1
};

// Conservative upper bound: each transaction contributes
// positive block weight. Native block validation remains
// responsible for enforcing actual block weight.

inline constexpr uint64_t MAX_TX_PER_BLOCK{
    MAX_BLOCK_WEIGHT
};

constexpr bool ValidHeight(int height)
{
    return height >= 0 && height <= MAX_HEIGHT;
}

constexpr bool ValidTransactionCount(
    int height,
    uint64_t count)
{
    if (!ValidHeight(height)) {
        return false;
    }

    const auto h = static_cast<uint64_t>(height);

    // Genesis is excluded from the historical counter.
    // Each subsequent block has at least one transaction.

    return count >= h
        && count <= h * MAX_TX_PER_BLOCK;
}

constexpr bool CanAppendBlock(
    int height,
    uint64_t previous,
    uint64_t block_transactions)
{
    if (!ValidHeight(height) || height == 0) {
        return false;
    }

    if (!ValidTransactionCount(height - 1, previous)) {
        return false;
    }

    if (block_transactions == 0 ||
        block_transactions > MAX_TX_PER_BLOCK) {
        return false;
    }

    if (previous >
        std::numeric_limits<uint64_t>::max()
            - block_transactions) {
        return false;
    }

    return ValidTransactionCount(
        height,
        previous + block_transactions
    );
}

static_assert(
    static_cast<uint64_t>(MAX_HEIGHT) <=
    std::numeric_limits<uint64_t>::max()
        / MAX_TX_PER_BLOCK
);

static_assert(ValidHeight(100001));
static_assert(ValidHeight(131073));
static_assert(ValidHeight(1000000));

static_assert(ValidTransactionCount(0, 0));
static_assert(!ValidTransactionCount(0, 1));

static_assert(
    ValidTransactionCount(250001, 250001)
);

static_assert(
    CanAppendBlock(250001, 250000, 1)
);

} // namespace VirtualCoinHistoryLimits
