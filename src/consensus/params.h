// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_PARAMS_H
#define BITCOIN_CONSENSUS_PARAMS_H

#include <uint256.h>
#include <algorithm>
#include <consensus/amount.h>

#include <array>
#include <chrono>
#include <limits>
#include <map>
#include <optional>
#include <vector>

namespace Consensus {

static constexpr int AUXPOW_DISABLED = std::numeric_limits<int>::max();

/**
 * A buried deployment is one where the height of the activation has been hardcoded into
 * the client implementation long after the consensus change has activated. See BIP 90.
 */
enum BuriedDeployment : int16_t {
    // buried deployments get negative values to avoid overlap with DeploymentPos
    DEPLOYMENT_HEIGHTINCB = std::numeric_limits<int16_t>::min(),
    DEPLOYMENT_CLTV,
    DEPLOYMENT_DERSIG,
    DEPLOYMENT_CSV,
    DEPLOYMENT_SEGWIT,
};
constexpr bool ValidDeployment(BuriedDeployment dep) { return dep <= DEPLOYMENT_SEGWIT; }

enum DeploymentPos : uint16_t {
    DEPLOYMENT_TESTDUMMY,
    // NOTE: Also add new deployments to VersionBitsDeploymentInfo in deploymentinfo.cpp
    MAX_VERSION_BITS_DEPLOYMENTS
};
constexpr bool ValidDeployment(DeploymentPos dep) { return dep < MAX_VERSION_BITS_DEPLOYMENTS; }

/**
 * Struct for each individual consensus rule change using BIP9.
 */
struct BIP9Deployment {
    /** Bit position to select the particular bit in nVersion. */
    int bit{28};
    /** Start MedianTime for version bits miner confirmation. Can be a date in the past */
    int64_t nStartTime{NEVER_ACTIVE};
    /** Timeout/expiry MedianTime for the deployment attempt. */
    int64_t nTimeout{NEVER_ACTIVE};
    /** If lock in occurs, delay activation until at least this block
     *  height.  Note that activation will only occur on a retarget
     *  boundary.
     */
    int min_activation_height{0};
    /** Period of blocks to check signalling in (usually retarget period, ie params.DifficultyAdjustmentInterval()) */
    uint32_t period{2016};
    /**
     * Minimum blocks including miner confirmation of the total of 2016 blocks in a retargeting period,
     * which is also used for BIP9 deployments.
     * Examples: 1916 for 95%, 1512 for testchains.
     */
    uint32_t threshold{1916};

    /** Constant for nTimeout very far in the future. */
    static constexpr int64_t NO_TIMEOUT = std::numeric_limits<int64_t>::max();

    /** Special value for nStartTime indicating that the deployment is always active.
     *  This is useful for testing, as it means tests don't need to deal with the activation
     *  process (which takes at least 3 BIP9 intervals). Only tests that specifically test the
     *  behaviour during activation cannot use this. */
    static constexpr int64_t ALWAYS_ACTIVE = -1;

    /** Special value for nStartTime indicating that the deployment is never active.
     *  This is useful for integrating the code changes for a new feature
     *  prior to deploying it on some or all networks. */
    static constexpr int64_t NEVER_ACTIVE = -2;
};

/**
 * Parameters that influence chain consensus.
 */
struct Params {
    uint256 hashGenesisBlock;

    // A mandatory prefix for the final main chain only. There is no run-time flag.
    static constexpr int LAST_LAUNCH_HEIGHT{8};
    using LaunchIDs = std::array<uint256, LAST_LAUNCH_HEIGHT + 1>;
    std::optional<LaunchIDs> launch_ids{};

    bool MatchesLaunchBlock(int height, const uint256& id, const uint256& parent) const
    {
        if (!launch_ids) return true;
        if (height < 0 || id.IsNull()) return false;
        const auto& pins = *launch_ids;
        if (height == 0) return parent.IsNull() && id == pins[0] && id == hashGenesisBlock;
        if (parent.IsNull()) return false;
        // At height 9 the parent is still fixed. Later ancestry follows by induction.
        if (height <= LAST_LAUNCH_HEIGHT + 1 && parent != pins[height - 1]) return false;
        return height > LAST_LAUNCH_HEIGHT || id == pins[height];
    }

    int nSubsidyHalvingInterval;
    bool fVirtualCoinTreasuryTest{false};

    // Set only in the private ceremony build and its final main-chain descendant.
    std::vector<unsigned char> launch_payee{};
    bool IsLaunchPayment(int height) const
    {
        return !launch_payee.empty() && height >= 1 && height <= LAST_LAUNCH_HEIGHT;
    }

    template <typename Outputs>
    bool LaunchPaymentMatches(int height, std::size_t count, CAmount fees, const Outputs& outputs) const
    {
        if (!IsLaunchPayment(height)) return true;
        if (count != 1 || fees != 0) return false;
        bool paid{false};
        for (const auto& out : outputs) {
            const auto& script = out.scriptPubKey;
            if (out.nValue == 0 && !script.empty() && script[0] == 0x6a) continue; // OP_RETURN
            if (paid || out.nValue != 19 * COIN ||
                !std::equal(script.begin(), script.end(), launch_payee.begin(), launch_payee.end())) {
                return false;
            }
            paid = true;
        }
        return paid;
    }

    // Independent monetary policy selection.
    // Production activation requires separate validation.
    bool fVirtualCoinMonetaryPolicy{false};

    // Canonical SHA-512 treasury witness commitment.
    // Unset means no treasury destination configured.
    std::optional<std::array<unsigned char, 64>>
        virtualcoinTreasuryCommitment{std::nullopt};
    /**
     * Hashes of blocks that
     * - are known to be consensus valid, and
     * - buried in the chain, and
     * - fail if the default script verify flags are applied.
     */
    std::map<uint256, uint32_t> script_flag_exceptions;
    /** Block height and hash at which BIP34 becomes active */
    int BIP34Height;
    uint256 BIP34Hash;
    /** Block height at which BIP65 becomes active */
    int BIP65Height;
    /** Block height at which BIP66 becomes active */
    int BIP66Height;
    /** Block height at which CSV (BIP68, BIP112 and BIP113) becomes active */
    int CSVHeight;
    /** Block height at which Segwit (BIP141, BIP143 and BIP147) becomes active.
     * Note that segwit v0 script rules are enforced on all blocks except the
     * BIP 16 exception blocks. */
    int SegwitHeight;
    /** Block height at which auxpow (and associated signature rules) activates. */
    int nAuxpowStartHeight{AUXPOW_DISABLED};

    /** Independent PQ script and signature activation height.
     *  Unset preserves historical activation behavior.
     */
    std::optional<int> nPQStartHeight{std::nullopt};

    int PQActivationHeight() const
    {
        return nPQStartHeight.value_or(nAuxpowStartHeight);
    }

    /** Independent windowed difficulty adjustment activation.
     *  Unset preserves historical activation behavior.
     */
    std::optional<int> nDAAStartHeight{std::nullopt};

    int DifficultyActivationHeight() const
    {
        return nDAAStartHeight.value_or(nAuxpowStartHeight);
    }

    /** Independent native Scrypt activation height.
     *  Unset preserves historical activation behavior.
     *  AUXPOW_DISABLED explicitly disables native Scrypt,
     *  except for an independently configured Scrypt genesis.
     */
    std::optional<int> nScryptStartHeight{std::nullopt};

    int ScryptActivationHeight() const
    {
        return nScryptStartHeight.value_or(nAuxpowStartHeight);
    }
    /** Auxpow chain ID (encoded in nVersion bits 16..20 when auxpow is set). */
    int32_t nAuxpowChainId{0};
    /** Enforce strict auxpow chain ID checks. */
    bool fStrictChainId{false};
    /** Don't warn about unknown BIP 9 activations below this height.
     * This prevents us from warning about the CSV and segwit activations. */
    int MinBIP9WarningHeight;
    std::array<BIP9Deployment,MAX_VERSION_BITS_DEPLOYMENTS> vDeployments;
    /** Proof of work parameters */
    uint256 powLimit;
    bool fPowAllowMinDifficultyBlocks;
    /**
     * Enforce BIP94 timewarp attack mitigation. This also enforces
      * the block storm mitigation.
      */
    bool enforce_BIP94;
    bool fPowNoRetargeting;
    /** Fixed genesis PoW is independent of configurable regtest activation. */
    bool fPowGenesisScrypt{false};
    int64_t nPowTargetSpacing;
    int64_t nPowTargetTimespan;
    std::optional<uint32_t> nPowAllowMinDifficultyBlocksAfterHeight;
    int64_t nPowAveragingWindow;

    /** Optional fixed target for the initial averaging window. */
    std::optional<uint32_t> nPowStartupBits{std::nullopt};

    /** Windowed difficulty adjustment damping divisor. */
    int64_t nPowDAADamping{4};
    int64_t nPowMaxAdjustDown;
    int64_t nPowMaxAdjustUp;
    std::chrono::seconds PowTargetSpacing() const
    {
        return std::chrono::seconds{nPowTargetSpacing};
    }
    std::chrono::seconds PoWTargetSpacing() const
    {
        return PowTargetSpacing();
    }
    int64_t DifficultyAdjustmentInterval() const { return nPowTargetTimespan / nPowTargetSpacing; }
    int64_t AveragingWindowTimespan() const { return nPowAveragingWindow * PoWTargetSpacing().count(); }
    int64_t MinActualTimespan() const { return (AveragingWindowTimespan() * (100 - nPowMaxAdjustUp)) / 100; }
    int64_t MaxActualTimespan() const { return (AveragingWindowTimespan() * (100 + nPowMaxAdjustDown)) / 100; }
    /** The best chain should have at least this much work */
    uint256 nMinimumChainWork;
    /** By default assume that the signatures in ancestors of this block are valid */
    uint256 defaultAssumeValid;

    int DeploymentHeight(BuriedDeployment dep) const
    {
        switch (dep) {
        case DEPLOYMENT_HEIGHTINCB:
            return BIP34Height;
        case DEPLOYMENT_CLTV:
            return BIP65Height;
        case DEPLOYMENT_DERSIG:
            return BIP66Height;
        case DEPLOYMENT_CSV:
            return CSVHeight;
        case DEPLOYMENT_SEGWIT:
            return SegwitHeight;
        } // no default case, so the compiler can warn about missing cases
        return std::numeric_limits<int>::max();
    }
};

} // namespace Consensus

#endif // BITCOIN_CONSENSUS_PARAMS_H
