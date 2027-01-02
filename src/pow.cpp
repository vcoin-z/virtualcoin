// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pow.h>

#include <algorithm>
#include <arith_uint256.h>
#include <chain.h>
#include <primitives/block.h>
#include <uint256.h>
#include <util/check.h>

namespace {
arith_uint256 ScaleTargetLegacyOverflow(arith_uint256 target, int64_t actual_timespan, int64_t target_timespan, const arith_uint256& pow_limit)
{
    const bool shift = target.bits() > pow_limit.bits() - 1;
    if (shift) {
        target >>= 1;
    }
    target *= actual_timespan;
    target /= target_timespan;
    if (shift) {
        target <<= 1;
    }
    return target;
}

bool LegacyRetargetMayOverflow(arith_uint256 target, int64_t actual_timespan, const arith_uint256& pow_limit)
{
    if (actual_timespan <= 0) return false;
    if (target.bits() > pow_limit.bits() - 1) {
        target >>= 1;
    }
    const arith_uint256 max_uint{~arith_uint256{0}};
    return target > max_uint / arith_uint256{static_cast<uint64_t>(actual_timespan)};
}
} // namespace

unsigned int CalculateNextWorkRequiredOld(const CBlockIndex* pindexLast, int64_t nFirstBlockTime, const Consensus::Params& params);
unsigned int GetNextWorkRequiredOld(const CBlockIndex* pindexLast, const CBlockHeader *pblock, const Consensus::Params& params);
unsigned int GetNextWorkRequiredNew(const CBlockIndex* pindexLast, const CBlockHeader *pblock, const Consensus::Params& params);

arith_uint256 CalculateAverageTarget(
    const std::vector<uint32_t>& compact_targets)
{
    assert(!compact_targets.empty());

    const arith_uint256 divisor{
        static_cast<uint64_t>(compact_targets.size())};

    arith_uint256 quotient_sum{0};
    arith_uint256 remainder_sum{0};

    for (const uint32_t bits : compact_targets) {
        arith_uint256 target;
        target.SetCompact(bits);

        const arith_uint256 quotient = target / divisor;
        const arith_uint256 remainder =
            target - quotient * divisor;

        quotient_sum += quotient;
        remainder_sum += remainder;
    }

    // Equivalent to floor(sum(targets) / count).
    // Neither accumulated component can overflow uint256.
    quotient_sum += remainder_sum / divisor;

    return quotient_sum;
}

bool UsePostAuxpowPowRules(const Consensus::Params& params, int candidate_height)
{
    return params.nAuxpowStartHeight != Consensus::AUXPOW_DISABLED &&
           candidate_height >= params.nAuxpowStartHeight;
}

std::optional<uint32_t> GetStartupWorkRequired(
    const Consensus::Params& params, int64_t height)
{
    if (!params.nPowStartupBits.has_value() ||
        params.fPowNoRetargeting ||
        height < 1 ||
        height < params.DifficultyActivationHeight() ||
        height > params.nPowAveragingWindow) {
        return std::nullopt;
    }

    assert(DeriveTarget(
        *params.nPowStartupBits, params.powLimit).has_value());

    return params.nPowStartupBits;
}

unsigned int GetNextWorkRequired(const CBlockIndex* pindexLast, const CBlockHeader *pblock, const Consensus::Params& params)
{
    assert(pindexLast != nullptr);
    const int candidate_height = pindexLast->nHeight + 1;

    if (const auto startup =
            GetStartupWorkRequired(params, candidate_height)) {
        return *startup;
    }

    if (candidate_height < params.DifficultyActivationHeight()) {
        return GetNextWorkRequiredOld(pindexLast, pblock, params);
    }
    return GetNextWorkRequiredNew(pindexLast, pblock, params);
}

unsigned int CalculateNextWorkRequired(const CBlockIndex* pindexLast, int64_t nFirstBlockTime, const Consensus::Params& params)
{
    assert(pindexLast != nullptr);
    const int candidate_height = pindexLast->nHeight + 1;

    if (const auto startup =
            GetStartupWorkRequired(params, candidate_height)) {
        return *startup;
    }

    if (candidate_height < params.DifficultyActivationHeight()) {
        return CalculateNextWorkRequiredOld(pindexLast, nFirstBlockTime, params);
    }

    if (params.fPowNoRetargeting) {
        return pindexLast->nBits;
    }

    // Find the first block in the averaging interval.
    const CBlockIndex* pindexFirst = pindexLast;
    std::vector<uint32_t> targets;
    for (int i = 0; pindexFirst && i < params.nPowAveragingWindow; ++i) {
        targets.push_back(pindexFirst->nBits);
        pindexFirst = pindexFirst->pprev;
    }

    if (!pindexFirst) {
        return UintToArith256(params.powLimit).GetCompact();
    }

    const arith_uint256 bnAvg = CalculateAverageTarget(targets);

    return CalculateNextWorkRequiredNew(bnAvg, pindexLast->GetMedianTimePast(), pindexFirst->GetMedianTimePast(), params);
}

unsigned int GetNextWorkRequiredOld(const CBlockIndex* pindexLast, const CBlockHeader *pblock, const Consensus::Params& params)
{
    unsigned int nProofOfWorkLimit = UintToArith256(params.powLimit).GetCompact();

    // Only change once per difficulty adjustment interval
    if ((pindexLast->nHeight+1) % params.DifficultyAdjustmentInterval() != 0)
    {
        if (params.fPowAllowMinDifficultyBlocks)
        {
            // Special difficulty rule for testnet:
            // If the new block's timestamp is more than 2* 10 minutes
            // then it MUST be a min-difficulty block.
            if (pblock->GetBlockTime() > pindexLast->GetBlockTime() + params.nPowTargetSpacing*2)
                return nProofOfWorkLimit;
            else
            {
                // Return the last non-special-min-difficulty-rules-block
                const CBlockIndex* pindex = pindexLast;
                while (pindex->pprev && pindex->nHeight % params.DifficultyAdjustmentInterval() != 0 && pindex->nBits == nProofOfWorkLimit)
                    pindex = pindex->pprev;
                return pindex->nBits;
            }
        }
        return pindexLast->nBits;
    }

    // VirtualCoin: go back the full period unless this is the first retarget after genesis.
    int blockstogoback = params.DifficultyAdjustmentInterval() - 1;
    if ((pindexLast->nHeight + 1) != params.DifficultyAdjustmentInterval()) {
        blockstogoback = params.DifficultyAdjustmentInterval();
    }

    int nHeightFirst = pindexLast->nHeight - blockstogoback;
    assert(nHeightFirst >= 0);
    const CBlockIndex* pindexFirst = pindexLast->GetAncestor(nHeightFirst);
    assert(pindexFirst);

    return CalculateNextWorkRequiredOld(pindexLast, pindexFirst->GetBlockTime(), params);
}

unsigned int GetNextWorkRequiredNew(const CBlockIndex* pindexLast, const CBlockHeader *pblock, const Consensus::Params& params)
{
    unsigned int nProofOfWorkLimit = UintToArith256(params.powLimit).GetCompact();

    // Genesis block
    if (pindexLast == nullptr) {
        return nProofOfWorkLimit;
    }

    // Regtest
    if (params.fPowNoRetargeting) {
        return pindexLast->nBits;
    }

    if (params.nPowAllowMinDifficultyBlocksAfterHeight != std::nullopt &&
        static_cast<uint32_t>(pindexLast->nHeight) >= params.nPowAllowMinDifficultyBlocksAfterHeight.value()) {
        if (pblock && pblock->GetBlockTime() > pindexLast->GetBlockTime() + params.PoWTargetSpacing().count() * 6) {
            return nProofOfWorkLimit;
        }
    }

    // Find the first block in the averaging interval
    const CBlockIndex* pindexFirst = pindexLast;
    std::vector<uint32_t> targets;
    for (int i = 0; pindexFirst && i < params.nPowAveragingWindow; i++) {
        targets.push_back(pindexFirst->nBits);
        pindexFirst = pindexFirst->pprev;
    }

    if (pindexFirst == nullptr) {
        return nProofOfWorkLimit;
    }

    const arith_uint256 bnAvg = CalculateAverageTarget(targets);

    return CalculateNextWorkRequiredNew(bnAvg,
        pindexLast->GetMedianTimePast(), pindexFirst->GetMedianTimePast(), params);
}

unsigned int CalculateNextWorkRequiredNew(arith_uint256 bnAvg,
    int64_t nLastBlockTime,
    int64_t nFirstBlockTime,
    const Consensus::Params& params)
{
    const int64_t averagingWindowTimespan = params.AveragingWindowTimespan();
    const int64_t minActualTimespan = params.MinActualTimespan();
    const int64_t maxActualTimespan = params.MaxActualTimespan();

    // Use medians to prevent time-warp attacks.
    int64_t nActualTimespan = nLastBlockTime - nFirstBlockTime;
    assert(params.nPowDAADamping > 0);
    nActualTimespan = averagingWindowTimespan +
        (nActualTimespan - averagingWindowTimespan) /
            params.nPowDAADamping;

    if (nActualTimespan < minActualTimespan) {
        nActualTimespan = minActualTimespan;
    }
    if (nActualTimespan > maxActualTimespan) {
        nActualTimespan = maxActualTimespan;
    }

    const arith_uint256 bnPowLimit = UintToArith256(params.powLimit);
    assert(averagingWindowTimespan > 0);
    assert(nActualTimespan > 0);

    // Preserve existing divide-before-multiply rounding.
    arith_uint256 bnNew{bnAvg};
    bnNew /= averagingWindowTimespan;

    const arith_uint256 multiplier{
        static_cast<uint64_t>(nActualTimespan)};

    // Clamp before multiplying to prevent uint256 overflow.
    if (bnNew > bnPowLimit / multiplier) {
        return bnPowLimit.GetCompact();
    }

    bnNew *= multiplier;

    return bnNew.GetCompact();
}

unsigned int CalculateNextWorkRequiredOld(const CBlockIndex* pindexLast, int64_t nFirstBlockTime, const Consensus::Params& params)
{
    if (params.fPowNoRetargeting) {
        return pindexLast->nBits;
    }

    // Limit adjustment step
    int64_t nActualTimespan = pindexLast->GetBlockTime() - nFirstBlockTime;
    if (nActualTimespan < params.nPowTargetTimespan/4)
        nActualTimespan = params.nPowTargetTimespan/4;
    if (nActualTimespan > params.nPowTargetTimespan*4)
        nActualTimespan = params.nPowTargetTimespan*4;

    // Retarget
    const arith_uint256 bnPowLimit = UintToArith256(params.powLimit);
    arith_uint256 bnNew;
    bnNew.SetCompact(pindexLast->nBits);
    bnNew = ScaleTargetLegacyOverflow(bnNew, nActualTimespan, params.nPowTargetTimespan, bnPowLimit);

    if (bnNew > bnPowLimit)
        bnNew = bnPowLimit;

    return bnNew.GetCompact();
}

// Check that on difficulty adjustments, the new difficulty does not increase
// or decrease beyond the permitted limits.
bool PermittedDifficultyTransition(const Consensus::Params& params, int64_t height, uint32_t old_nbits, uint32_t new_nbits)
{
    if (const auto startup =
            GetStartupWorkRequired(params, height)) {
        return new_nbits == *startup;
    }

    // Allow everything when min-difficulty is allowed (regtest/test modes).
    if (params.fPowAllowMinDifficultyBlocks) return true;

    if (height < params.DifficultyActivationHeight()) {
        if (height % params.DifficultyAdjustmentInterval() == 0) {
            int64_t smallest_timespan = params.nPowTargetTimespan/4;
            int64_t largest_timespan = params.nPowTargetTimespan*4;

            const arith_uint256 pow_limit = UintToArith256(params.powLimit);
            arith_uint256 observed_new_target;
            observed_new_target.SetCompact(new_nbits);

            // Calculate the largest difficulty value possible:
            arith_uint256 largest_difficulty_target;
            largest_difficulty_target.SetCompact(old_nbits);
            // The legacy retarget calculation uses historical uint256 wrapping
            // behavior. Once multiplication can overflow, target changes are
            // not monotonic, so this non-consensus precheck cannot derive a
            // reliable min/max bound.
            if (LegacyRetargetMayOverflow(largest_difficulty_target, largest_timespan, pow_limit)) {
                return true;
            }
            largest_difficulty_target = ScaleTargetLegacyOverflow(largest_difficulty_target, largest_timespan, params.nPowTargetTimespan, pow_limit);

            if (largest_difficulty_target > pow_limit) {
                largest_difficulty_target = pow_limit;
            }

            // Round and then compare this new calculated value to what is
            // observed.
            arith_uint256 maximum_new_target;
            maximum_new_target.SetCompact(largest_difficulty_target.GetCompact());
            if (maximum_new_target < observed_new_target) return false;

            // Calculate the smallest difficulty value possible:
            arith_uint256 smallest_difficulty_target;
            smallest_difficulty_target.SetCompact(old_nbits);
            smallest_difficulty_target = ScaleTargetLegacyOverflow(smallest_difficulty_target, smallest_timespan, params.nPowTargetTimespan, pow_limit);

            if (smallest_difficulty_target > pow_limit) {
                smallest_difficulty_target = pow_limit;
            }

            // Round and then compare this new calculated value to what is
            // observed.
            arith_uint256 minimum_new_target;
            minimum_new_target.SetCompact(smallest_difficulty_target.GetCompact());
            if (minimum_new_target > observed_new_target) return false;
        } else if (old_nbits != new_nbits) {
            return false;
        }
        return true;
    }

    // The first two dynamic retargets following a fixed startup
    // window have known averaging targets. The ordinary adjacent
    // target bounds can reject these transitions when the genesis
    // timestamp leaves the measured interval.
    if (const auto startup = GetStartupWorkRequired(params, 1)) {
        const int64_t window = params.nPowAveragingWindow;

        if (height == window + 1 || height == window + 2) {
            const auto observed =
                DeriveTarget(new_nbits, params.powLimit);

            const auto previous =
                DeriveTarget(old_nbits, params.powLimit);

            if (!observed || !previous ||
                observed->GetCompact() != new_nbits ||
                previous->GetCompact() != old_nbits) {
                return false;
            }

            if (height == window + 1 && old_nbits != *startup) {
                return false;
            }

            std::vector<uint32_t> targets(
                static_cast<std::size_t>(window), *startup);

            if (height == window + 2) {
                targets.back() = old_nbits;
            }

            const arith_uint256 average =
                CalculateAverageTarget(targets);

            const int64_t span =
                params.AveragingWindowTimespan();

            const int64_t damping = params.nPowDAADamping;

            assert(damping > 0);

            const int64_t minimum_elapsed =
                span + damping * (params.MinActualTimespan() - span);

            const int64_t maximum_elapsed =
                span + damping * (params.MaxActualTimespan() - span);

            arith_uint256 minimum_target;
            minimum_target.SetCompact(
                CalculateNextWorkRequiredNew(
                    average, minimum_elapsed, 0, params));

            arith_uint256 maximum_target;
            maximum_target.SetCompact(
                CalculateNextWorkRequiredNew(
                    average, maximum_elapsed, 0, params));

            return *observed >= minimum_target &&
                   *observed <= maximum_target;
        }
    }

    // Post-activation (per-block retargeting) bounds.
    const arith_uint256 pow_limit = UintToArith256(params.powLimit);

    arith_uint256 old_target;
    old_target.SetCompact(old_nbits);

    arith_uint256 observed_new_target;
    observed_new_target.SetCompact(new_nbits);

    const int64_t up_pct = std::max<int64_t>(0, params.nPowMaxAdjustUp);
    const int64_t down_pct = std::max<int64_t>(0, params.nPowMaxAdjustDown);

    const int64_t up_num_sq = (100LL - up_pct) * (100LL - up_pct);
    const int64_t down_num_sq = (100LL + down_pct) * (100LL + down_pct);

    // Scale the target without overflowing uint256.
    const auto scale_target = [&](uint64_t numerator) -> arith_uint256 {
        if (numerator == 0) return arith_uint256{0};

        const arith_uint256 divisor{10000};
        const arith_uint256 multiplier{numerator};

        const arith_uint256 quotient = old_target / divisor;
        const arith_uint256 remainder =
            old_target - quotient * divisor;

        if (quotient > pow_limit / multiplier) {
            return pow_limit;
        }

        const arith_uint256 whole = quotient * multiplier;
        const arith_uint256 fraction =
            (remainder * multiplier) / divisor;

        if (fraction > pow_limit - whole) {
            return pow_limit;
        }

        return whole + fraction;
    };

    const arith_uint256 largest_difficulty_target =
        scale_target(down_num_sq);

    const arith_uint256 smallest_difficulty_target =
        scale_target(up_num_sq);

    arith_uint256 maximum_new_target;
    maximum_new_target.SetCompact(largest_difficulty_target.GetCompact());
    maximum_new_target += 2;

    arith_uint256 minimum_new_target;
    minimum_new_target.SetCompact(smallest_difficulty_target.GetCompact());
    if (minimum_new_target > 1) {
        minimum_new_target -= 2;
    } else if (minimum_new_target > 0) {
        minimum_new_target -= 1;
    }

    if (observed_new_target < minimum_new_target) return false;
    if (observed_new_target > maximum_new_target) return false;

    return true;
}

// Bypasses the actual proof of work check during fuzz testing with a simplified validation checking whether
// the most significant bit of the last byte of the hash is set.
bool CheckProofOfWork(uint256 hash, unsigned int nBits, const Consensus::Params& params)
{
    if (EnableFuzzDeterminism()) return (hash.data()[31] & 0x80) == 0;
    return CheckProofOfWorkImpl(hash, nBits, params);
}

bool UseScryptPoW(const Consensus::Params& params, int height)
{
    // Preserve independently configured genesis PoW.
    if (height == 0 && params.fPowGenesisScrypt) {
        return true;
    }

    // An explicit disabled setting means native Yespower only.
    if (params.nScryptStartHeight == Consensus::AUXPOW_DISABLED) {
        return false;
    }

    return height >= params.ScryptActivationHeight();
}

uint256 GetPoWHashForHeight(const CBlockHeader& block, const Consensus::Params& params, int height)
{
    return UseScryptPoW(params, height) ? block.GetScryptPoWHash() : block.GetPoWHash();
}

bool CheckProofOfWork(const CBlockHeader& block, const Consensus::Params& params, int height)
{
    return CheckProofOfWork(GetPoWHashForHeight(block, params, height), block.nBits, params);
}

bool CheckProofOfWorkAny(const CBlockHeader& block, const Consensus::Params& params)
{
    if (CheckProofOfWork(block.GetPoWHash(), block.nBits, params)) {
        return true;
    }

    if (params.nScryptStartHeight == Consensus::AUXPOW_DISABLED &&
        !params.fPowGenesisScrypt) {
        return false;
    }

    return CheckProofOfWork(block.GetScryptPoWHash(), block.nBits, params);
}

std::optional<arith_uint256> DeriveTarget(unsigned int nBits, const uint256 pow_limit)
{
    bool fNegative;
    bool fOverflow;
    arith_uint256 bnTarget;

    bnTarget.SetCompact(nBits, &fNegative, &fOverflow);

    // Check range
    if (fNegative || bnTarget == 0 || fOverflow || bnTarget > UintToArith256(pow_limit))
        return {};

    return bnTarget;
}

bool CheckProofOfWorkImpl(uint256 hash, unsigned int nBits, const Consensus::Params& params)
{
    auto bnTarget{DeriveTarget(nBits, params.powLimit)};
    if (!bnTarget) return false;

    // Check proof of work matches claimed amount
    if (UintToArith256(hash) > bnTarget)
        return false;

    return true;
}
