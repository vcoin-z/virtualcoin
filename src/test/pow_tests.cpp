#include <script/script.h>
#include <primitives/transaction.h>
#include <primitives/block.h>
#include <consensus/merkle.h>
// Copyright (c) 2015-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <chainparams.h>
#include <common/args.h>
#include <pow.h>
#include <pq/pq_scheme.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <util/chaintype.h>

#include <optional>

#include <boost/test/unit_test.hpp>

namespace {
int64_t ClampTimespan(int64_t actual_timespan, const Consensus::Params& params)
{
    if (actual_timespan < params.nPowTargetTimespan / 4) {
        return params.nPowTargetTimespan / 4;
    }
    if (actual_timespan > params.nPowTargetTimespan * 4) {
        return params.nPowTargetTimespan * 4;
    }
    return actual_timespan;
}

arith_uint256 ScaleTarget(arith_uint256 target, int64_t actual_timespan, const Consensus::Params& params)
{
    const arith_uint256 pow_limit = UintToArith256(params.powLimit);
    int shift{0};
    if (actual_timespan > 0) {
        uint64_t timespan = static_cast<uint64_t>(actual_timespan);
        int actual_bits{0};
        while (timespan != 0) {
            ++actual_bits;
            timespan >>= 1;
        }
        const int target_bits = target.bits();
        if (target_bits + actual_bits > 256) {
            shift = target_bits + actual_bits - 256;
        }
    }
    if (shift > 0) {
        target >>= shift;
    }
    target *= actual_timespan;
    target /= params.nPowTargetTimespan;
    if (shift > 0) {
        target <<= shift;
    }
    if (target > pow_limit) {
        target = pow_limit;
    }
    return target;
}

arith_uint256 ScaleTargetLegacyOverflow(arith_uint256 target, int64_t actual_timespan, const Consensus::Params& params)
{
    const arith_uint256 pow_limit = UintToArith256(params.powLimit);
    const bool shift = target.bits() > pow_limit.bits() - 1;
    if (shift) {
        target >>= 1;
    }
    target *= actual_timespan;
    target /= params.nPowTargetTimespan;
    if (shift) {
        target <<= 1;
    }
    if (target > pow_limit) {
        target = pow_limit;
    }
    return target;
}

arith_uint256 CalculateExpectedTarget(uint32_t nBits, int64_t actual_timespan, const Consensus::Params& params)
{
    arith_uint256 target;
    target.SetCompact(nBits);
    return ScaleTargetLegacyOverflow(target, ClampTimespan(actual_timespan, params), params);
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(pow_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(regtest_auxpow_activation_override)
{
    ArgsManager args;
    BOOST_CHECK_EQUAL(CreateChainParams(args, ChainType::REGTEST)->GetConsensus().nAuxpowStartHeight, 0);
    BOOST_CHECK_EQUAL(CreateChainParams(args, ChainType::TESTNET)->GetConsensus().nAuxpowStartHeight, Consensus::AUXPOW_DISABLED);
    BOOST_CHECK_EQUAL(CreateChainParams(args, ChainType::MAIN)->GetConsensus().nAuxpowStartHeight, Consensus::AUXPOW_DISABLED);
    BOOST_CHECK(!CreateChainParams(args, ChainType::MAIN)->GetConsensus().fPowGenesisScrypt);
    BOOST_CHECK(!CreateChainParams(args, ChainType::TESTNET)->GetConsensus().fPowGenesisScrypt);

    for (const auto& [value, expected] : std::vector<std::pair<std::string, int>>{
             {"0", 0}, {"1", 1}, {"500", 500}, {"2147483646", 2147483646}, {"never", Consensus::AUXPOW_DISABLED}}) {
        args.ForceSetArg("-auxpowactivationheight", value);
        const auto params = CreateChainParams(args, ChainType::REGTEST);
        const auto& consensus = params->GetConsensus();
        BOOST_CHECK_EQUAL(consensus.nAuxpowStartHeight, expected);
        BOOST_CHECK(consensus.fPowNoRetargeting);
        BOOST_CHECK(consensus.fPowGenesisScrypt);
        BOOST_CHECK(CheckProofOfWork(params->GenesisBlock(), consensus, 0));
        BOOST_CHECK_EQUAL(params->GenesisBlock().GetHash(), CChainParams::RegTest({})->GenesisBlock().GetHash());
        BOOST_CHECK_THROW(CreateChainParams(args, ChainType::MAIN), std::runtime_error);
        BOOST_CHECK_THROW(CreateChainParams(args, ChainType::TESTNET), std::runtime_error);
    }
    for (const auto* value : {"", "-1", "neverx", "1.5", "2147483647", "2147483648", "99999999999999999999"}) {
        args.ForceSetArg("-auxpowactivationheight", value);
        BOOST_CHECK_THROW(CreateChainParams(args, ChainType::REGTEST), std::runtime_error);
    }
}

BOOST_AUTO_TEST_CASE(regtest_auxpow_override_pow_and_difficulty_boundary)
{
    ArgsManager args;
    args.ForceSetArg("-auxpowactivationheight", "20");
    auto params = CreateChainParams(args, ChainType::REGTEST)->GetConsensus();
    CBlockHeader header;
    header.nVersion = 1;
    header.nTime = 1000;
    header.nBits = UintToArith256(params.powLimit).GetCompact();
    const auto yespower = header.GetPoWHash();
    const auto scrypt = header.GetScryptPoWHash();
    BOOST_REQUIRE(yespower != scrypt);
    BOOST_CHECK(GetPoWHashForHeight(header, params, 19) == yespower);
    BOOST_CHECK(GetPoWHashForHeight(header, params, 20) == scrypt);
    BOOST_CHECK(GetPoWHashForHeight(header, params, 21) == scrypt);

    // Regtest keeps no-retargeting before, at and after the selected activation.
    CBlockIndex previous;
    previous.nBits = header.nBits;
    previous.nTime = header.nTime;
    for (const int height : {19, 20, 21}) {
        previous.nHeight = height - 1;
        BOOST_CHECK_EQUAL(GetNextWorkRequired(&previous, &header, params), previous.nBits);
    }

    args.ForceSetArg("-auxpowactivationheight", "never");
    params = CreateChainParams(args, ChainType::REGTEST)->GetConsensus();
    BOOST_CHECK(UseScryptPoW(params, 0));
    BOOST_CHECK(GetPoWHashForHeight(header, params, 0) == scrypt);
    for (const int height : {1, 19, 20, 21, 1000, Consensus::AUXPOW_DISABLED - 1}) {
        BOOST_CHECK(!UsePostAuxpowPowRules(params, height));
        BOOST_CHECK(GetPoWHashForHeight(header, params, height) == yespower);
    }
}

/* Test calculation of next difficulty target with no constraints applying */
BOOST_AUTO_TEST_CASE(get_next_work)
{
    const auto chainParams = CreateChainParams(*m_node.args, ChainType::MAIN);
    auto consensus = chainParams->GetConsensus();
    consensus.nDAAStartHeight.reset();
    consensus.nAuxpowStartHeight = Consensus::AUXPOW_DISABLED;
    CBlockIndex pindexLast;
    const arith_uint256 pow_limit = UintToArith256(consensus.powLimit);
    arith_uint256 start_target = pow_limit >> 16;
    pindexLast.nHeight = consensus.DifficultyAdjustmentInterval() - 1;
    pindexLast.nTime = 1'000'000;
    pindexLast.nBits = start_target.GetCompact();
    int64_t nLastRetargetTime = pindexLast.nTime - consensus.nPowTargetTimespan;

    const arith_uint256 expected_target = CalculateExpectedTarget(pindexLast.nBits, pindexLast.GetBlockTime() - nLastRetargetTime, consensus);
    unsigned int expected_nbits = expected_target.GetCompact();
    BOOST_CHECK_EQUAL(CalculateNextWorkRequired(&pindexLast, nLastRetargetTime, consensus), expected_nbits);
    BOOST_CHECK(PermittedDifficultyTransition(consensus, pindexLast.nHeight + 1, pindexLast.nBits, expected_nbits));
}

/* Test the constraint on the upper bound for next work */
BOOST_AUTO_TEST_CASE(get_next_work_pow_limit)
{
    const auto chainParams = CreateChainParams(*m_node.args, ChainType::MAIN);
    auto consensus = chainParams->GetConsensus();
    consensus.nDAAStartHeight.reset();
    consensus.nAuxpowStartHeight = Consensus::AUXPOW_DISABLED;
    CBlockIndex pindexLast;
    const arith_uint256 pow_limit = UintToArith256(consensus.powLimit);
    pindexLast.nHeight = consensus.DifficultyAdjustmentInterval() - 1;
    pindexLast.nTime = consensus.nPowTargetTimespan * 12;
    pindexLast.nBits = pow_limit.GetCompact();
    int64_t nLastRetargetTime = pindexLast.nTime - (consensus.nPowTargetTimespan * 10);

    const arith_uint256 expected_target = CalculateExpectedTarget(pindexLast.nBits, pindexLast.GetBlockTime() - nLastRetargetTime, consensus);
    unsigned int expected_nbits = expected_target.GetCompact();
    BOOST_CHECK_EQUAL(CalculateNextWorkRequired(&pindexLast, nLastRetargetTime, consensus), expected_nbits);
    BOOST_CHECK(PermittedDifficultyTransition(consensus, pindexLast.nHeight + 1, pindexLast.nBits, expected_nbits));
}

/* Test the constraint on the lower bound for actual time taken */
BOOST_AUTO_TEST_CASE(get_next_work_lower_limit_actual)
{
    const auto chainParams = CreateChainParams(*m_node.args, ChainType::MAIN);
    auto consensus = chainParams->GetConsensus();
    consensus.nDAAStartHeight.reset();
    consensus.nAuxpowStartHeight = Consensus::AUXPOW_DISABLED;
    CBlockIndex pindexLast;
    const arith_uint256 pow_limit = UintToArith256(consensus.powLimit);
    arith_uint256 start_target = pow_limit >> 16;
    pindexLast.nHeight = consensus.DifficultyAdjustmentInterval() - 1;
    pindexLast.nTime = 3'000'000;
    pindexLast.nBits = start_target.GetCompact();
    int64_t nLastRetargetTime = pindexLast.nTime - (consensus.nPowTargetTimespan / 10);

    const arith_uint256 expected_target = CalculateExpectedTarget(pindexLast.nBits, pindexLast.GetBlockTime() - nLastRetargetTime, consensus);
    unsigned int expected_nbits = expected_target.GetCompact();
    BOOST_CHECK_EQUAL(CalculateNextWorkRequired(&pindexLast, nLastRetargetTime, consensus), expected_nbits);
    BOOST_CHECK(PermittedDifficultyTransition(consensus, pindexLast.nHeight + 1, pindexLast.nBits, expected_nbits));
    // Test that reducing nbits further would not be a PermittedDifficultyTransition.
    arith_uint256 invalid_target = expected_target;
    invalid_target >>= 1;
    unsigned int invalid_nbits = invalid_target.GetCompact();
    BOOST_CHECK(!PermittedDifficultyTransition(consensus, pindexLast.nHeight + 1, pindexLast.nBits, invalid_nbits));
}

/* Test the constraint on the upper bound for actual time taken */
BOOST_AUTO_TEST_CASE(get_next_work_upper_limit_actual)
{
    const auto chainParams = CreateChainParams(*m_node.args, ChainType::MAIN);
    auto consensus = chainParams->GetConsensus();
    consensus.nDAAStartHeight.reset();
    consensus.nAuxpowStartHeight = Consensus::AUXPOW_DISABLED;
    CBlockIndex pindexLast;
    const arith_uint256 pow_limit = UintToArith256(consensus.powLimit);
    arith_uint256 start_target = pow_limit >> 16;
    pindexLast.nHeight = consensus.DifficultyAdjustmentInterval() - 1;
    pindexLast.nTime = consensus.nPowTargetTimespan * 12;
    pindexLast.nBits = start_target.GetCompact();
    int64_t nLastRetargetTime = pindexLast.nTime - (consensus.nPowTargetTimespan * 10);

    const arith_uint256 expected_target = CalculateExpectedTarget(pindexLast.nBits, pindexLast.GetBlockTime() - nLastRetargetTime, consensus);
    unsigned int expected_nbits = expected_target.GetCompact();
    BOOST_CHECK_EQUAL(CalculateNextWorkRequired(&pindexLast, nLastRetargetTime, consensus), expected_nbits);
    BOOST_CHECK(PermittedDifficultyTransition(consensus, pindexLast.nHeight + 1, pindexLast.nBits, expected_nbits));
    // Test that increasing nbits further would not be a PermittedDifficultyTransition.
    arith_uint256 invalid_target = expected_target;
    invalid_target <<= 1;
    unsigned int invalid_nbits = invalid_target.GetCompact();
    BOOST_CHECK(!PermittedDifficultyTransition(consensus, pindexLast.nHeight + 1, pindexLast.nBits, invalid_nbits));
}

BOOST_AUTO_TEST_CASE(get_next_work_first_retarget_period)
{
    Consensus::Params params = CreateChainParams(*m_node.args, ChainType::MAIN)->GetConsensus();
    params.nDAAStartHeight.reset();
    params.nPowTargetTimespan = 10;
    params.nPowTargetSpacing = 1;
    params.fPowAllowMinDifficultyBlocks = false;
    params.fPowNoRetargeting = false;

    const int interval = params.DifficultyAdjustmentInterval();
    std::vector<CBlockIndex> blocks(interval);
    for (int i = 0; i < interval; ++i) {
        blocks[i].nHeight = i;
        blocks[i].nTime = 1000 + i;
        blocks[i].nBits = UintToArith256(params.powLimit).GetCompact();
        blocks[i].pprev = i ? &blocks[i - 1] : nullptr;
        blocks[i].BuildSkip();
    }

    CBlockHeader dummy;
    dummy.nTime = blocks.back().nTime + params.nPowTargetSpacing;
    unsigned int expected = CalculateNextWorkRequired(&blocks.back(), blocks.front().GetBlockTime(), params);
    unsigned int actual = GetNextWorkRequired(&blocks.back(), &dummy, params);
    BOOST_CHECK_EQUAL(actual, expected);
}

BOOST_AUTO_TEST_CASE(get_next_work_mainnet_historical_first_retarget)
{
    Consensus::Params params = CreateChainParams(*m_node.args, ChainType::MAIN)->GetConsensus();
    params.nDAAStartHeight.reset();

    CBlockIndex pindex_last;
    pindex_last.nHeight = params.DifficultyAdjustmentInterval() - 1;
    pindex_last.nTime = 1'609'162'893; // historical height 7199
    pindex_last.nBits = 0x2001ffffU;

    const int64_t genesis_time = 1'609'074'580; // historical genesis timestamp
    const unsigned int expected_nbits = 0x1e43b698U; // historical height 7200

    BOOST_CHECK_EQUAL(CalculateNextWorkRequired(&pindex_last, genesis_time, params), expected_nbits);
    BOOST_CHECK(PermittedDifficultyTransition(params, pindex_last.nHeight + 1, pindex_last.nBits, expected_nbits));
}

BOOST_AUTO_TEST_CASE(get_next_work_new_insufficient_blocks)
{
    Consensus::Params params = CreateChainParams(*m_node.args, ChainType::MAIN)->GetConsensus();
    params.nDAAStartHeight.reset();
    params.nPowStartupBits.reset();
    params.nPowDAADamping = 4;
    params.nAuxpowStartHeight = 0;
    params.nPowAveragingWindow = 17;
    params.nPowMaxAdjustDown = 32;
    params.nPowMaxAdjustUp = 16;
    params.nPowAllowMinDifficultyBlocksAfterHeight = std::nullopt;
    params.fPowAllowMinDifficultyBlocks = false;
    params.fPowNoRetargeting = false;

    CBlockIndex genesis;
    genesis.nHeight = 0;
    genesis.nTime = 1000;
    genesis.nBits = UintToArith256(params.powLimit).GetCompact();
    genesis.pprev = nullptr;

    CBlockIndex pindexLast;
    pindexLast.nHeight = 1;
    pindexLast.nTime = genesis.nTime + params.nPowTargetSpacing;
    pindexLast.nBits = genesis.nBits;
    pindexLast.pprev = &genesis;

    CBlockHeader dummy;
    dummy.nTime = pindexLast.nTime + params.nPowTargetSpacing;

    unsigned int expected = UintToArith256(params.powLimit).GetCompact();
    BOOST_CHECK_EQUAL(GetNextWorkRequired(&pindexLast, &dummy, params), expected);
}

BOOST_AUTO_TEST_CASE(CheckProofOfWork_test_negative_target)
{
    const auto consensus = CreateChainParams(*m_node.args, ChainType::MAIN)->GetConsensus();
    uint256 hash;
    unsigned int nBits;
    nBits = UintToArith256(consensus.powLimit).GetCompact(true);
    hash = uint256{1};
    BOOST_CHECK(!CheckProofOfWork(hash, nBits, consensus));
}

BOOST_AUTO_TEST_CASE(CheckProofOfWork_test_overflow_target)
{
    const auto consensus = CreateChainParams(*m_node.args, ChainType::MAIN)->GetConsensus();
    uint256 hash;
    unsigned int nBits{~0x00800000U};
    hash = uint256{1};
    BOOST_CHECK(!CheckProofOfWork(hash, nBits, consensus));
}

BOOST_AUTO_TEST_CASE(CheckProofOfWork_test_too_easy_target)
{
    const auto consensus = CreateChainParams(*m_node.args, ChainType::MAIN)->GetConsensus();
    uint256 hash;
    unsigned int nBits;
    arith_uint256 nBits_arith = UintToArith256(consensus.powLimit);
    nBits_arith *= 2;
    nBits = nBits_arith.GetCompact();
    hash = uint256{1};
    BOOST_CHECK(!CheckProofOfWork(hash, nBits, consensus));
}

BOOST_AUTO_TEST_CASE(use_scrypt_pow_height_switch)
{
    auto params = CreateChainParams(*m_node.args, ChainType::MAIN)->GetConsensus();
    params.nScryptStartHeight.reset();
    params.nAuxpowStartHeight = 100;

    BOOST_REQUIRE(params.nAuxpowStartHeight > 0);
    BOOST_CHECK(!UseScryptPoW(params, params.nAuxpowStartHeight - 1));
    BOOST_CHECK(UseScryptPoW(params, params.nAuxpowStartHeight));
}

BOOST_AUTO_TEST_CASE(checkpow_height_selects_hash)
{
    auto params = CreateChainParams(*m_node.args, ChainType::MAIN)->GetConsensus();
    params.nScryptStartHeight.reset();
    params.nAuxpowStartHeight = 100;

    BOOST_REQUIRE(params.nAuxpowStartHeight > 0);

    CBlockHeader header;
    header.nVersion = 1;
    header.hashPrevBlock.SetNull();
    header.hashMerkleRoot.SetNull();
    header.nTime = 1;
    header.nBits = UintToArith256(params.powLimit).GetCompact();
    header.nNonce = 1;

    const bool expected_pre = CheckProofOfWork(header.GetPoWHash(), header.nBits, params);
    const bool expected_post = CheckProofOfWork(header.GetScryptPoWHash(), header.nBits, params);

    BOOST_CHECK_EQUAL(CheckProofOfWork(header, params, params.nAuxpowStartHeight - 1), expected_pre);
    BOOST_CHECK_EQUAL(CheckProofOfWork(header, params, params.nAuxpowStartHeight), expected_post);
}

BOOST_AUTO_TEST_CASE(pow_activation_boundary_switches_everything_at_candidate_height)
{
    auto params = CreateChainParams(*m_node.args, ChainType::MAIN)->GetConsensus();
    params.nDAAStartHeight.reset();
    params.nScryptStartHeight.reset();
    params.nAuxpowStartHeight = 100;
    params.fPowAllowMinDifficultyBlocks = false;
    params.fPowNoRetargeting = false;
    params.nPowAllowMinDifficultyBlocksAfterHeight = std::nullopt;

    auto legacy_params = params;
    legacy_params.nAuxpowStartHeight = Consensus::AUXPOW_DISABLED;

    arith_uint256 pow_limit = UintToArith256(params.powLimit);
    arith_uint256 fixed_target = pow_limit;
    fixed_target >>= 12;
    const unsigned int fixed_nbits = fixed_target.GetCompact();

    std::vector<CBlockIndex> blocks(103);
    for (int i = 0; i < 103; ++i) {
        blocks[i].nHeight = i;
        blocks[i].nTime = 1'000 + i * 120;
        blocks[i].nBits = fixed_nbits;
        blocks[i].pprev = i ? &blocks[i - 1] : nullptr;
        blocks[i].BuildSkip();
    }

    CBlockHeader final_pre_activation;
    final_pre_activation.nTime = blocks[98].nTime + 120;
    const unsigned int actual_pre_activation = GetNextWorkRequired(&blocks[98], &final_pre_activation, params);
    const unsigned int legacy_pre_activation = GetNextWorkRequired(&blocks[98], &final_pre_activation, legacy_params);

    CBlockHeader at_activation;
    at_activation.nTime = blocks[99].nTime + 120;
    const unsigned int actual_at_activation = GetNextWorkRequired(&blocks[99], &at_activation, params);
    const unsigned int legacy_at_activation = GetNextWorkRequired(&blocks[99], &at_activation, legacy_params);

    CBlockHeader first_post_activation;
    first_post_activation.nTime = blocks[100].nTime + 120;
    const unsigned int actual_first_post_activation = GetNextWorkRequired(&blocks[100], &first_post_activation, params);
    const unsigned int legacy_first_post_activation = GetNextWorkRequired(&blocks[100], &first_post_activation, legacy_params);

    BOOST_CHECK(!UsePostAuxpowPowRules(params, params.nAuxpowStartHeight - 1));
    BOOST_CHECK(UsePostAuxpowPowRules(params, params.nAuxpowStartHeight));
    BOOST_CHECK(UseScryptPoW(params, params.nAuxpowStartHeight));
    BOOST_CHECK_EQUAL(actual_pre_activation, legacy_pre_activation);
    BOOST_CHECK_EQUAL(actual_pre_activation, fixed_nbits);
    BOOST_CHECK(UseScryptPoW(params, params.nAuxpowStartHeight + 1));
    BOOST_CHECK_NE(actual_at_activation, legacy_at_activation);
    BOOST_CHECK_NE(actual_at_activation, fixed_nbits);
    BOOST_CHECK_NE(actual_first_post_activation, legacy_first_post_activation);
    BOOST_CHECK_NE(actual_first_post_activation, fixed_nbits);
    BOOST_CHECK_EQUAL(actual_at_activation, actual_first_post_activation);
}

BOOST_AUTO_TEST_CASE(permitted_difficulty_transition_switches_at_activation_height)
{
    auto params = CreateChainParams(*m_node.args, ChainType::MAIN)->GetConsensus();
    params.nDAAStartHeight.reset();
    params.nAuxpowStartHeight = 100;
    params.fPowAllowMinDifficultyBlocks = false;
    params.fPowNoRetargeting = false;

    arith_uint256 pow_limit = UintToArith256(params.powLimit);
    arith_uint256 old_target = pow_limit;
    old_target >>= 12;
    const unsigned int old_nbits = old_target.GetCompact();

    arith_uint256 allowed_new_target;
    allowed_new_target.SetCompact(old_nbits);
    const int64_t down_num_sq = (100LL + params.nPowMaxAdjustDown) * (100LL + params.nPowMaxAdjustDown);
    allowed_new_target *= down_num_sq;
    allowed_new_target /= 10000LL;
    if (allowed_new_target > pow_limit) {
        allowed_new_target = pow_limit;
    }
    const unsigned int allowed_new_nbits = allowed_new_target.GetCompact();

    BOOST_REQUIRE_NE(allowed_new_nbits, old_nbits);

    BOOST_CHECK(!PermittedDifficultyTransition(params, params.nAuxpowStartHeight - 1, old_nbits, allowed_new_nbits));
    BOOST_CHECK(PermittedDifficultyTransition(params, params.nAuxpowStartHeight, old_nbits, allowed_new_nbits));
}

BOOST_AUTO_TEST_CASE(CheckProofOfWork_test_biger_hash_than_target)
{
    const auto consensus = CreateChainParams(*m_node.args, ChainType::MAIN)->GetConsensus();
    uint256 hash;
    unsigned int nBits;
    arith_uint256 hash_arith = UintToArith256(consensus.powLimit);
    nBits = hash_arith.GetCompact();
    hash_arith *= 2; // hash > nBits
    hash = ArithToUint256(hash_arith);
    BOOST_CHECK(!CheckProofOfWork(hash, nBits, consensus));
}

BOOST_AUTO_TEST_CASE(CheckProofOfWork_test_zero_target)
{
    const auto consensus = CreateChainParams(*m_node.args, ChainType::MAIN)->GetConsensus();
    uint256 hash;
    unsigned int nBits;
    arith_uint256 hash_arith{0};
    nBits = hash_arith.GetCompact();
    hash = ArithToUint256(hash_arith);
    BOOST_CHECK(!CheckProofOfWork(hash, nBits, consensus));
}

BOOST_AUTO_TEST_CASE(GetBlockProofEquivalentTime_test)
{
    const auto chainParams = CreateChainParams(*m_node.args, ChainType::MAIN);
    std::vector<CBlockIndex> blocks(10000);
    for (int i = 0; i < 10000; i++) {
        blocks[i].pprev = i ? &blocks[i - 1] : nullptr;
        blocks[i].nHeight = i;
        blocks[i].nTime = 1269211443 + i * chainParams->GetConsensus().nPowTargetSpacing;
        blocks[i].nBits = 0x207fffff; /* target 0x7fffff000... */
        blocks[i].nChainWork = i ? blocks[i - 1].nChainWork + GetBlockProof(blocks[i - 1]) : arith_uint256(0);
    }

    for (int j = 0; j < 1000; j++) {
        CBlockIndex *p1 = &blocks[m_rng.randrange(10000)];
        CBlockIndex *p2 = &blocks[m_rng.randrange(10000)];
        CBlockIndex *p3 = &blocks[m_rng.randrange(10000)];

        int64_t tdiff = GetBlockProofEquivalentTime(*p1, *p2, *p3, chainParams->GetConsensus());
        BOOST_CHECK_EQUAL(tdiff, p1->GetBlockTime() - p2->GetBlockTime());
    }
}

void sanity_check_chainparams(const ArgsManager& args, ChainType chain_type)
{
    const auto chainParams = CreateChainParams(args, chain_type);
    const auto consensus = chainParams->GetConsensus();

    // hash genesis is correct
    BOOST_CHECK_EQUAL(consensus.hashGenesisBlock, chainParams->GenesisBlock().GetHash());

    // target timespan is an even multiple of spacing
    BOOST_CHECK_EQUAL(consensus.nPowTargetTimespan % consensus.nPowTargetSpacing, 0);

    // genesis nBits is positive, doesn't overflow and is lower than powLimit
    arith_uint256 pow_compact;
    bool neg, over;
    pow_compact.SetCompact(chainParams->GenesisBlock().nBits, &neg, &over);
    BOOST_CHECK(!neg && pow_compact != 0);
    BOOST_CHECK(!over);
    BOOST_CHECK(UintToArith256(consensus.powLimit) >= pow_compact);

    // ensure scaling doesn't exceed pow_limit and stays consistent with overflow guard
    if (!consensus.fPowNoRetargeting) {
        arith_uint256 pow_limit = UintToArith256(consensus.powLimit);
        arith_uint256 scaled = ScaleTarget(pow_limit, consensus.nPowTargetTimespan * 4, consensus);
        BOOST_CHECK_EQUAL(scaled, pow_limit);
    }
}

BOOST_AUTO_TEST_CASE(ChainParams_MAIN_sanity)
{
    sanity_check_chainparams(*m_node.args, ChainType::MAIN);
}

BOOST_AUTO_TEST_CASE(ChainParams_REGTEST_sanity)
{
    sanity_check_chainparams(*m_node.args, ChainType::REGTEST);
}

BOOST_AUTO_TEST_CASE(ChainParams_TESTNET_sanity)
{
    sanity_check_chainparams(*m_node.args, ChainType::TESTNET);
}

BOOST_AUTO_TEST_CASE(public_network_consensus_activation)
{
    ArgsManager args;

    for (const auto chain :
         {ChainType::MAIN, ChainType::TESTNET}) {

        const auto params =
            CreateChainParams(args, chain)->GetConsensus();

        BOOST_CHECK_EQUAL(params.BIP34Height, 1);
        BOOST_CHECK(params.BIP34Hash.IsNull());
        BOOST_CHECK_EQUAL(params.MinBIP9WarningHeight, 1);
        BOOST_CHECK(params.nMinimumChainWork.IsNull());
        BOOST_CHECK(params.defaultAssumeValid.IsNull());

        BOOST_CHECK_EQUAL(params.PQActivationHeight(), 1);
        BOOST_CHECK_EQUAL(params.DifficultyActivationHeight(), 1);
        BOOST_CHECK_EQUAL(params.nPowTargetSpacing, 60);
        BOOST_CHECK_EQUAL(params.nPowAveragingWindow, 17);
        BOOST_CHECK_EQUAL(params.nSubsidyHalvingInterval, 525000);

        BOOST_CHECK(!UseScryptPoW(params, 1));
        BOOST_CHECK(!UsePostAuxpowPowRules(params, 1));

        const auto falcon = pq::SchemeId::FALCON_512;
        const auto mldsa = static_cast<pq::SchemeId>(
            pq::kSchemePrefixMLDSA44);

        BOOST_CHECK(pq::IsSchemeAllowedAtHeight(falcon, params, 1));
        BOOST_CHECK(!pq::IsSchemeAllowedAtHeight(mldsa, params, 0));
        BOOST_CHECK(pq::IsSchemeAllowedAtHeight(mldsa, params, 1));

        // Verify startup difficulty and first complete window.
        const auto limit = UintToArith256(params.powLimit);
        const uint32_t limit_bits = limit.GetCompact();
        const uint32_t startup_bits =
            chain == ChainType::MAIN ? 0x1e036ab8U : limit_bits;

        if (chain == ChainType::MAIN) {
            BOOST_REQUIRE_EQUAL(
                params.nPowStartupBits.value_or(0),
                0x1e036ab8U);
            BOOST_CHECK_EQUAL(params.nPowDAADamping, 2);
            BOOST_CHECK_EQUAL(params.nPowMaxAdjustDown, 64);
        } else {
            BOOST_CHECK(!params.nPowStartupBits.has_value());
            BOOST_CHECK_EQUAL(params.nPowDAADamping, 4);
            BOOST_CHECK_EQUAL(params.nPowMaxAdjustDown, 32);
        }

        std::vector<CBlockIndex> blocks(18);

        for (int i = 0; i < 18; ++i) {
            blocks[i].nHeight = i;
            blocks[i].nTime = 1000 + i;
            blocks[i].nBits =
                i == 0 ? limit_bits : startup_bits;
            blocks[i].pprev = i ? &blocks[i - 1] : nullptr;
            blocks[i].BuildSkip();
        }

        CBlockHeader candidate;

        for (int height = 1; height <= 17; ++height) {
            candidate.nTime = blocks[height - 1].nTime + 1;

            BOOST_CHECK_EQUAL(
                GetNextWorkRequired(
                    &blocks[height - 1], &candidate, params),
                startup_bits);
        }

        candidate.nTime = blocks.back().nTime + 1;

        arith_uint256 expected;
        expected.SetCompact(startup_bits);
        expected /= params.AveragingWindowTimespan();
        expected *= params.MinActualTimespan();

        BOOST_REQUIRE_NE(expected.GetCompact(), startup_bits);

        BOOST_CHECK_EQUAL(
            GetNextWorkRequired(
                &blocks.back(), &candidate, params),
            expected.GetCompact());

        BOOST_CHECK_EQUAL(
            CalculateNextWorkRequired(
                &blocks.back(), 0, params),
            expected.GetCompact());
    }
}

BOOST_AUTO_TEST_CASE(virtualcoin_genesis_verification)
{
    ArgsManager args;

    {
        const auto chainparams =
            CreateChainParams(args, ChainType::MAIN);

        const auto& params = chainparams->GetConsensus();
        const auto& genesis = chainparams->GenesisBlock();

        BOOST_CHECK_EQUAL(genesis.nTime, 1798765635U);
        BOOST_CHECK_EQUAL(genesis.nNonce, 479U);
        BOOST_CHECK_EQUAL(genesis.nBits, 0x2001ffffU);
        BOOST_CHECK_EQUAL(genesis.nVersion, 1);

        BOOST_CHECK(genesis.hashPrevBlock.IsNull());

        BOOST_CHECK_EQUAL(
            genesis.GetHash().GetHex(),
            "842f63d32a5d81b244b70decac4e16f02c916d04d18be9ffe73e26b8b6b166f0");

        BOOST_CHECK_EQUAL(
            params.hashGenesisBlock.GetHex(),
            "842f63d32a5d81b244b70decac4e16f02c916d04d18be9ffe73e26b8b6b166f0");

        BOOST_CHECK_EQUAL(
            genesis.hashMerkleRoot.GetHex(),
            "416ad703b5686456bef6de96c89ba2b26c83ddbd12ceb6f679a74f8a7356156c");

        BOOST_CHECK(
            BlockMerkleRoot(genesis) == genesis.hashMerkleRoot);

        BOOST_CHECK_EQUAL(
            genesis.GetPoWHash().GetHex(),
            "01dbd98eafb0c8bcacbe7f775e3fae8eb5329b71d5f18d7cdc404f800d372602");

        BOOST_CHECK(!UseScryptPoW(params, 0));
        BOOST_CHECK(!genesis.IsAuxpow());
        BOOST_CHECK(CheckProofOfWork(genesis, params, 0));
        BOOST_CHECK(CheckProofOfWorkAny(genesis, params));

        BOOST_REQUIRE_EQUAL(genesis.vtx.size(), 1U);
        BOOST_REQUIRE_EQUAL(genesis.vtx[0]->vout.size(), 1U);

        BOOST_CHECK_EQUAL(genesis.vtx[0]->vout[0].nValue, 0);
        BOOST_CHECK(
            genesis.vtx[0]->vout[0].scriptPubKey.IsUnspendable());
    }

    {
        const auto chainparams =
            CreateChainParams(args, ChainType::TESTNET);

        const auto& params = chainparams->GetConsensus();
        const auto& genesis = chainparams->GenesisBlock();

        BOOST_CHECK_EQUAL(genesis.nTime, 1796872377U);
        BOOST_CHECK_EQUAL(genesis.nNonce, 31U);
        BOOST_CHECK_EQUAL(genesis.nBits, 0x2001ffffU);
        BOOST_CHECK_EQUAL(genesis.nVersion, 1);

        BOOST_CHECK(genesis.hashPrevBlock.IsNull());

        BOOST_CHECK_EQUAL(
            genesis.GetHash().GetHex(),
            "7accb21d973d4111ae3247ada4f20b7812451f0e49e6b2dd29609f53a7433d2f");

        BOOST_CHECK_EQUAL(
            params.hashGenesisBlock.GetHex(),
            "7accb21d973d4111ae3247ada4f20b7812451f0e49e6b2dd29609f53a7433d2f");

        BOOST_CHECK_EQUAL(
            genesis.hashMerkleRoot.GetHex(),
            "12b2dec5a8b80e6f8dea65143f256646000a86601473a335b2de3fdda70fef6d");

        BOOST_CHECK(
            BlockMerkleRoot(genesis) == genesis.hashMerkleRoot);

        BOOST_CHECK_EQUAL(
            genesis.GetPoWHash().GetHex(),
            "01de449f82d2732b36b78edad17143ab16f61444f541421ec5a83c9a7bde5e1b");

        BOOST_CHECK(!UseScryptPoW(params, 0));
        BOOST_CHECK(!genesis.IsAuxpow());
        BOOST_CHECK(CheckProofOfWork(genesis, params, 0));
        BOOST_CHECK(CheckProofOfWorkAny(genesis, params));

        BOOST_REQUIRE_EQUAL(genesis.vtx.size(), 1U);
        BOOST_REQUIRE_EQUAL(genesis.vtx[0]->vout.size(), 1U);

        BOOST_CHECK_EQUAL(genesis.vtx[0]->vout[0].nValue, 0);
        BOOST_CHECK(
            genesis.vtx[0]->vout[0].scriptPubKey.IsUnspendable());
    }

    BOOST_CHECK(
        CChainParams::Main()->GenesisBlock().GetHash() !=
        CChainParams::TestNet()->GenesisBlock().GetHash());

    BOOST_CHECK(
        CChainParams::Main()->GenesisBlock().GetHash() !=
        CChainParams::RegTest({})->GenesisBlock().GetHash());

    BOOST_CHECK(
        CChainParams::TestNet()->GenesisBlock().GetHash() !=
        CChainParams::RegTest({})->GenesisBlock().GetHash());
}

BOOST_AUTO_TEST_CASE(public_network_yespower_only)
{
    ArgsManager args;

    for (const auto chain :
         {ChainType::MAIN, ChainType::TESTNET}) {

        const auto params =
            CreateChainParams(args, chain)->GetConsensus();

        BOOST_CHECK_EQUAL(
            params.nAuxpowStartHeight,
            Consensus::AUXPOW_DISABLED);

        BOOST_REQUIRE(params.nScryptStartHeight.has_value());

        BOOST_CHECK_EQUAL(
            params.ScryptActivationHeight(),
            Consensus::AUXPOW_DISABLED);

        BOOST_CHECK(!params.fPowGenesisScrypt);

        for (const int height :
             {0, 1, 999, 1000, 1001, 525000,
              1000000, Consensus::AUXPOW_DISABLED}) {

            BOOST_CHECK(!UseScryptPoW(params, height));
            BOOST_CHECK(!UsePostAuxpowPowRules(
                params, height));
        }
    }

    // Regtest retains its historical mining defaults.
    const auto regtest =
        CreateChainParams(args, ChainType::REGTEST)
            ->GetConsensus();

    BOOST_CHECK(!regtest.nScryptStartHeight.has_value());
    BOOST_CHECK(regtest.fPowGenesisScrypt);
    BOOST_CHECK(UseScryptPoW(regtest, 1));
    BOOST_CHECK(UsePostAuxpowPowRules(regtest, 1));
}

BOOST_AUTO_TEST_CASE(independent_scrypt_activation)
{
    auto params = CChainParams::RegTest({})->GetConsensus();

    params.nAuxpowStartHeight = 100;
    params.fPowGenesisScrypt = false;

    // Unset preserves the original activation behavior.
    BOOST_CHECK_EQUAL(params.ScryptActivationHeight(), 100);
    BOOST_CHECK(!UseScryptPoW(params, 99));
    BOOST_CHECK(UseScryptPoW(params, 100));

    // Native Scrypt can activate independently of AuxPoW.
    params.nScryptStartHeight = 20;

    BOOST_CHECK_EQUAL(params.ScryptActivationHeight(), 20);
    BOOST_CHECK(!UseScryptPoW(params, 19));
    BOOST_CHECK(UseScryptPoW(params, 20));
    BOOST_CHECK(!UsePostAuxpowPowRules(params, 20));

    // Explicitly disable native Scrypt.
    params.nScryptStartHeight = Consensus::AUXPOW_DISABLED;

    for (const int height :
         {0, 1, 19, 20, 99, 100, 101, 1000000,
          Consensus::AUXPOW_DISABLED}) {
        BOOST_CHECK(!UseScryptPoW(params, height));
    }

    // AuxPoW activation remains independent.
    BOOST_CHECK(UsePostAuxpowPowRules(params, 100));

    CBlockHeader header;
    header.nVersion = 1;
    header.nTime = 1000;
    header.nBits = UintToArith256(params.powLimit).GetCompact();

    // Find a deterministic test header that satisfies
    // Scrypt proof of work but not Yespower.
    bool found = false;

    for (uint32_t nonce = 0; nonce < 1024; ++nonce) {
        header.nNonce = nonce;

        if (CheckProofOfWork(
                header.GetScryptPoWHash(), header.nBits, params) &&
            !CheckProofOfWork(
                header.GetPoWHash(), header.nBits, params)) {
            found = true;
            break;
        }
    }

    BOOST_REQUIRE(found);

    BOOST_CHECK(
        GetPoWHashForHeight(header, params, 100) ==
        header.GetPoWHash());

    BOOST_CHECK(!CheckProofOfWork(header, params, 100));
    BOOST_CHECK(!CheckProofOfWorkAny(header, params));

    // Preserve support for an independently configured
    // Scrypt genesis in compatibility tests.
    params.fPowGenesisScrypt = true;

    BOOST_CHECK(UseScryptPoW(params, 0));
    BOOST_CHECK(!UseScryptPoW(params, 1));
    BOOST_CHECK(CheckProofOfWork(header, params, 0));
    BOOST_CHECK(CheckProofOfWorkAny(header, params));

    params.fPowGenesisScrypt = false;
    params.nScryptStartHeight.reset();

    BOOST_CHECK_EQUAL(params.ScryptActivationHeight(), 100);
    BOOST_CHECK(UseScryptPoW(params, 100));
    BOOST_CHECK(CheckProofOfWork(header, params, 100));
    BOOST_CHECK(CheckProofOfWorkAny(header, params));
}

BOOST_AUTO_TEST_CASE(independent_difficulty_activation)
{
    auto params = CChainParams::Main()->GetConsensus();
    params.nDAAStartHeight.reset();

    params.nAuxpowStartHeight = Consensus::AUXPOW_DISABLED;
    params.fPowAllowMinDifficultyBlocks = false;
    params.fPowNoRetargeting = false;
    params.nPowAllowMinDifficultyBlocksAfterHeight = std::nullopt;

    BOOST_CHECK_EQUAL(
        params.DifficultyActivationHeight(),
        Consensus::AUXPOW_DISABLED);

    params.nDAAStartHeight = 100;

    BOOST_CHECK_EQUAL(
        params.DifficultyActivationHeight(), 100);

    BOOST_CHECK(!UsePostAuxpowPowRules(params, 100));
    BOOST_CHECK(!UseScryptPoW(params, 100));

    arith_uint256 target = UintToArith256(params.powLimit);
    target >>= 12;

    const uint32_t fixed_bits = target.GetCompact();

    std::vector<CBlockIndex> blocks(103);

    for (int i = 0; i < 103; ++i) {
        blocks[i].nHeight = i;
        blocks[i].nTime = 1000 + i * 120;
        blocks[i].nBits = fixed_bits;
        blocks[i].pprev = i ? &blocks[i - 1] : nullptr;
        blocks[i].BuildSkip();
    }

    CBlockHeader candidate;

    candidate.nTime = blocks[98].nTime + 120;

    BOOST_CHECK_EQUAL(
        GetNextWorkRequired(&blocks[98], &candidate, params),
        fixed_bits);

    candidate.nTime = blocks[99].nTime + 120;

    const uint32_t adjusted_bits =
        GetNextWorkRequired(&blocks[99], &candidate, params);

    BOOST_CHECK_NE(adjusted_bits, fixed_bits);

    BOOST_CHECK_EQUAL(
        CalculateNextWorkRequired(&blocks[99], 0, params),
        adjusted_bits);

    BOOST_CHECK(!PermittedDifficultyTransition(
        params, 99, fixed_bits, adjusted_bits));

    BOOST_CHECK(PermittedDifficultyTransition(
        params, 100, fixed_bits, adjusted_bits));

    params.nDAAStartHeight.reset();

    BOOST_CHECK_EQUAL(
        params.DifficultyActivationHeight(),
        Consensus::AUXPOW_DISABLED);
}

BOOST_AUTO_TEST_CASE(target_average_overflow_safe)
{
    constexpr uint32_t high_bits = 0x207fffff;

    arith_uint256 high_target;
    high_target.SetCompact(high_bits);

    // Summing these targets directly requires 260 bits.
    std::vector<uint32_t> targets(17, high_bits);

    BOOST_CHECK_EQUAL(
        CalculateAverageTarget(targets), high_target);

    // Independently calculated arbitrary-precision mean.
    targets.back() = 0x01010000;

    BOOST_CHECK_EQUAL(
        CalculateAverageTarget(targets).GetHex(),
        "7878778787878787878787878787878787878787878787878787878787878787");

    // Verify remainder handling and integer rounding.
    BOOST_CHECK_EQUAL(
        CalculateAverageTarget({
            0x01010000, 0x01020000,
            0x01020000, 0x01030000}),
        arith_uint256{2});

    BOOST_CHECK_EQUAL(
        CalculateAverageTarget({
            0x01010000, 0x01020000}),
        arith_uint256{1});

    BOOST_CHECK_EQUAL(
        CalculateAverageTarget({high_bits}),
        high_target);
}

BOOST_AUTO_TEST_CASE(shared_retarget_overflow_safe)
{
    auto params = CChainParams::Main()->GetConsensus();

    const arith_uint256 maximum{~arith_uint256{0}};
    params.powLimit = ArithToUint256(maximum);

    const int64_t span = params.AveragingWindowTimespan();

    // Extreme targets must saturate instead of wrapping.
    BOOST_CHECK_EQUAL(
        CalculateNextWorkRequiredNew(
            maximum, span * 4, 0, params),
        maximum.GetCompact());

    // Normal targets retain historical rounding.
    arith_uint256 target = maximum >> 32;
    arith_uint256 expected = target;
    expected /= span;
    expected *= span;

    BOOST_CHECK_EQUAL(
        CalculateNextWorkRequiredNew(
            target, span, 0, params),
        expected.GetCompact());

    // Fast blocks reach the minimum timespan clamp.
    expected = target;
    expected /= span;
    expected *= params.MinActualTimespan();

    BOOST_CHECK_EQUAL(
        CalculateNextWorkRequiredNew(
            target, 1, 0, params),
        expected.GetCompact());
}

BOOST_AUTO_TEST_CASE(difficulty_transition_overflow_safe)
{
    auto params = CChainParams::Main()->GetConsensus();
    params.nDAAStartHeight.reset();

    params.nAuxpowStartHeight = 0;
    params.fPowAllowMinDifficultyBlocks = false;
    params.fPowNoRetargeting = false;
    params.nPowMaxAdjustDown = 32;
    params.nPowMaxAdjustUp = 16;

    constexpr uint32_t limit = 0x2001ffff;
    constexpr uint32_t minimum = 0x20016943;

    BOOST_REQUIRE_EQUAL(
        UintToArith256(params.powLimit).GetCompact(), limit);

    BOOST_CHECK(PermittedDifficultyTransition(
        params, 100, limit, limit));

    BOOST_CHECK(PermittedDifficultyTransition(
        params, 100, limit, minimum));

    BOOST_CHECK(!PermittedDifficultyTransition(
        params, 100, limit, minimum - 1));

    BOOST_CHECK(!PermittedDifficultyTransition(
        params, 100, limit, limit + 1));

    constexpr uint32_t old_target = 0x2000ffff;
    constexpr uint32_t lower = 0x2000b4a1;
    constexpr uint32_t upper = 0x2001be0c;

    BOOST_CHECK(PermittedDifficultyTransition(
        params, 100, old_target, lower));

    BOOST_CHECK(PermittedDifficultyTransition(
        params, 100, old_target, upper));

    BOOST_CHECK(!PermittedDifficultyTransition(
        params, 100, old_target, lower - 1));

    BOOST_CHECK(!PermittedDifficultyTransition(
        params, 100, old_target, upper + 1));
}

BOOST_AUTO_TEST_CASE(independent_pq_activation_height)
{
    auto params = CChainParams::Main()->GetConsensus();
    params.nPQStartHeight.reset();

    BOOST_CHECK_EQUAL(params.PQActivationHeight(),
                      params.nAuxpowStartHeight);

    params.nAuxpowStartHeight = 100;

    BOOST_CHECK_EQUAL(params.PQActivationHeight(), 100);

    params.nPQStartHeight = 1;

    BOOST_CHECK_EQUAL(params.PQActivationHeight(), 1);
    BOOST_CHECK(!UsePostAuxpowPowRules(params, 1));
    BOOST_CHECK(!UseScryptPoW(params, 1));

    params.nAuxpowStartHeight = Consensus::AUXPOW_DISABLED;

    BOOST_CHECK_EQUAL(params.PQActivationHeight(), 1);
    BOOST_CHECK(!UseScryptPoW(params, 100));

    // PQ schemes must follow PQ activation, not mining activation.
    const auto falcon = pq::SchemeId::FALCON_512;
    const auto mldsa = static_cast<pq::SchemeId>(
        pq::kSchemePrefixMLDSA44);

    BOOST_CHECK(pq::IsSchemeAllowedAtHeight(falcon, params, 0));
    BOOST_CHECK(!pq::IsSchemeAllowedAtHeight(mldsa, params, 0));
    BOOST_CHECK(pq::IsSchemeAllowedAtHeight(mldsa, params, 1));

    params.nPQStartHeight.reset();

    BOOST_CHECK_EQUAL(params.PQActivationHeight(),
                      Consensus::AUXPOW_DISABLED);
}

BOOST_AUTO_TEST_CASE(ChainParams_message_start_uniqueness)
{
    const auto main = CChainParams::Main();
    const auto testnet = CChainParams::TestNet();
    const auto regtest = CChainParams::RegTest({});

    BOOST_CHECK(main->MessageStart() != testnet->MessageStart());
    BOOST_CHECK(main->MessageStart() != regtest->MessageStart());
    BOOST_CHECK(testnet->MessageStart() != regtest->MessageStart());

    BOOST_CHECK(GetNetworkForMagic(main->MessageStart()).value() == ChainType::MAIN);
    BOOST_CHECK(GetNetworkForMagic(testnet->MessageStart()).value() == ChainType::TESTNET);
    BOOST_CHECK(GetNetworkForMagic(regtest->MessageStart()).value() == ChainType::REGTEST);
}


BOOST_AUTO_TEST_CASE(virtualcoin_fixed_pow_consensus_vectors)
{
    ArgsManager args;

    const auto main =
        CreateChainParams(args, ChainType::MAIN);

    const auto testnet =
        CreateChainParams(args, ChainType::TESTNET);

    CBlockHeader header;

    header.nVersion = 0x20000000;
    // Preserve the historical development-chain header.
    header.hashPrevBlock = uint256::FromHex(
        "c167e8a4b33a6423ed833516901a6c2b9d608aef5db1fe4a585c44cd76ca337e").value();

    header.hashMerkleRoot = uint256::FromHex(
        "e1a12043e497536f9d20eee66186545371c2f08ffa3d6695537161e614c1345e").value();

    header.nTime = 1796872437U;
    header.nBits = 0x2001ffffU;
    header.nNonce = 138U;

    BOOST_REQUIRE(!header.IsAuxpow());

    BOOST_CHECK_EQUAL(
        header.GetHash().GetHex(),
        "db1a9d73dc69476997d6366f79255753dcdbbfaafffb776c8bfabb45f86015aa");

    BOOST_CHECK_EQUAL(
        header.GetPoWHash().GetHex(),
        "00edb3195ef712319fdb34518b8acf8d09baa127406253f2888a28e2993f64d2");

    BOOST_CHECK_EQUAL(
        header.GetScryptPoWHash().GetHex(),
        "4611f30f1217915d6d4f318699f66ac45bcc7561b5eb10ee2b0ca537970222fc");

    // Check the PoW algorithm policy under both public
    // network parameter sets. This is not a testnet block
    // linkage or full block acceptance test.
    for (const auto* chain : {main.get(), testnet.get()}) {
        const auto& params = chain->GetConsensus();

        BOOST_CHECK(!UseScryptPoW(params, 1));

        BOOST_CHECK(CheckProofOfWork(
            header.GetPoWHash(), header.nBits, params));

        BOOST_CHECK(!CheckProofOfWork(
            header.GetScryptPoWHash(), header.nBits, params));

        BOOST_CHECK(
            GetPoWHashForHeight(header, params, 1) ==
            header.GetPoWHash());

        BOOST_CHECK(CheckProofOfWork(header, params, 1));
        BOOST_CHECK(CheckProofOfWorkAny(header, params));
    }

    // Change only the nonce. This header satisfies Scrypt
    // difficulty but must fail native Yespower consensus.
    header.nNonce = 1U;

    BOOST_CHECK_EQUAL(
        header.GetHash().GetHex(),
        "8ab4d007f75108c034fdbca71286c3536120e1ba39c396e74822788d955ae034");

    BOOST_CHECK_EQUAL(
        header.GetPoWHash().GetHex(),
        "d48573039ce35dd740c2b89ea8422ca22c0e50a8683eb7b925207e76350fea9d");

    BOOST_CHECK_EQUAL(
        header.GetScryptPoWHash().GetHex(),
        "0077da2159f50421219e0cbef22787dfc0d1f738850c608d90e01dced45c8c71");

    for (const auto* chain : {main.get(), testnet.get()}) {
        const auto& params = chain->GetConsensus();

        BOOST_CHECK(CheckProofOfWork(
            header.GetScryptPoWHash(), header.nBits, params));

        BOOST_CHECK(!CheckProofOfWork(
            header.GetPoWHash(), header.nBits, params));

        for (const int height :
             {0, 1, 525000, 1000000,
              Consensus::AUXPOW_DISABLED}) {

            BOOST_CHECK(!UseScryptPoW(params, height));

            BOOST_CHECK(
                GetPoWHashForHeight(header, params, height) ==
                header.GetPoWHash());

            BOOST_CHECK(
                !CheckProofOfWork(header, params, height));
        }

        BOOST_CHECK(!CheckProofOfWorkAny(header, params));
    }
}

BOOST_AUTO_TEST_SUITE_END()

// Isolated Phase 3.16 Candidate A regression.

namespace {

struct CandidateARow {
    uint32_t time;
    uint32_t bits;
    int64_t previous_mtp;
};

struct CandidateACase {
    const char* name;
    CandidateARow rows[400];
};

#include "phase316_candidate_a_vectors.inc"

} // namespace

BOOST_FIXTURE_TEST_SUITE(phase316_candidate_a, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(native_yespower_genesis_hash)
{
    const auto mainnet = CreateChainParams(
        *m_node.args, ChainType::MAIN);

    const auto& genesis = mainnet->GenesisBlock();
    const CBlockHeader& header = genesis;

    BOOST_CHECK_EQUAL(
        header.GetPoWHash().GetHex(),
        "01dbd98eafb0c8bcacbe7f775e3fae8eb5329b71d5f18d7cdc404f800d372602");

    BOOST_CHECK_EQUAL(
        header.GetHash().GetHex(),
        "842f63d32a5d81b244b70decac4e16f02c916d04d18be9ffe73e26b8b6b166f0");
}

BOOST_AUTO_TEST_CASE(startup_parameters_and_vectors)
{
    const auto chainparams =
        CreateChainParams(*m_node.args, ChainType::MAIN);

    const auto params = chainparams->GetConsensus();

    BOOST_REQUIRE_EQUAL(
        params.nPowStartupBits.value_or(0), 0x1e036ab8U);

    BOOST_REQUIRE_EQUAL(params.nPowDAADamping, 2);
    BOOST_REQUIRE_EQUAL(params.nPowMaxAdjustDown, 64);

    // Verify backward-compatible parameter defaults.
    const Consensus::Params defaults{};
    BOOST_CHECK(!defaults.nPowStartupBits.has_value());
    BOOST_CHECK_EQUAL(defaults.nPowDAADamping, 4);

    // Explicit legacy configuration for comparison tests.
    auto original = params;
    original.nPowStartupBits.reset();
    original.nPowDAADamping = 4;
    original.nPowMaxAdjustDown = 32;

    constexpr uint32_t startup{0x1e036ab8};
    constexpr uint32_t genesis_bits{0x2001ffff};

    BOOST_CHECK(!GetStartupWorkRequired(params, 0).has_value());

    for (int height = 1; height <= 17; ++height) {
        BOOST_REQUIRE_EQUAL(
            GetStartupWorkRequired(params, height).value_or(0),
            startup
        );

        BOOST_CHECK(PermittedDifficultyTransition(
            params, height, genesis_bits, startup));

        BOOST_CHECK(!PermittedDifficultyTransition(
            params, height, startup, genesis_bits));

        BOOST_CHECK(!PermittedDifficultyTransition(
            params, height, startup, 0));
    }

    BOOST_CHECK(!GetStartupWorkRequired(params, 18).has_value());

    auto disabled = params;
    disabled.fPowNoRetargeting = true;

    BOOST_CHECK(!GetStartupWorkRequired(disabled, 1).has_value());

    disabled = params;
    disabled.nDAAStartHeight = 100;

    BOOST_CHECK(!GetStartupWorkRequired(disabled, 1).has_value());

    CBlockIndex genesis;
    genesis.nHeight = 0;
    genesis.nTime = 1796872377;
    genesis.nBits = genesis_bits;

    CBlockHeader first{};
    first.nTime = genesis.nTime + 60;

    BOOST_CHECK_EQUAL(
        GetNextWorkRequired(&genesis, &first, original),
        genesis_bits
    );

    BOOST_CHECK_EQUAL(
        CalculateNextWorkRequired(&genesis, 0, original),
        genesis_bits
    );

    BOOST_CHECK_EQUAL(
        GetNextWorkRequired(&genesis, &first, params),
        startup
    );

    uint64_t checked = 0;

    for (const auto& scenario : CANDIDATE_A_CASES) {
        std::vector<CBlockIndex> chain(401);

        chain[0].nHeight = 0;
        chain[0].nTime = 1796872377;
        chain[0].nBits = genesis_bits;

        for (int height = 1; height <= 400; ++height) {
            const auto& row = scenario.rows[height - 1];
            auto& previous = chain[height - 1];

            CBlockHeader header{};
            header.nTime = row.time;

            BOOST_TEST_CONTEXT(
                scenario.name << " height=" << height
            ) {
                BOOST_REQUIRE_EQUAL(
                    previous.GetMedianTimePast(),
                    row.previous_mtp
                );

                BOOST_REQUIRE_EQUAL(
                    GetNextWorkRequired(
                        &previous, &header, params),
                    row.bits
                );

                BOOST_REQUIRE_EQUAL(
                    CalculateNextWorkRequired(
                        &previous, 0, params),
                    row.bits
                );

                BOOST_REQUIRE(
                    PermittedDifficultyTransition(
                        params, height, previous.nBits, row.bits)
                );

                BOOST_REQUIRE(
                    DeriveTarget(row.bits, params.powLimit)
                        .has_value()
                );
            }

            auto& current = chain[height];

            current.pprev = &previous;
            current.nHeight = height;
            current.nTime = row.time;
            current.nBits = row.bits;

            ++checked;
        }

        BOOST_TEST_MESSAGE(
            "PASS: " << scenario.name
            << " -- 400 candidate vectors"
        );
    }

    // Regression: genesis delay leaving the averaging interval.
    BOOST_CHECK(PermittedDifficultyTransition(
        params, 19, 0x1e0599da, 0x1e02f9ad));

    // Exact upper bound for the same known averaging history.
    BOOST_CHECK(PermittedDifficultyTransition(
        params, 19, 0x1e0599da, 0x1e05cfc4));

    // Reject targets immediately outside the calculated bounds.
    BOOST_CHECK(!PermittedDifficultyTransition(
        params, 19, 0x1e0599da, 0x1e02f9ac));

    BOOST_CHECK(!PermittedDifficultyTransition(
        params, 19, 0x1e0599da, 0x1e05cfc5));

    BOOST_CHECK(!PermittedDifficultyTransition(
        params, 19, 0x1e0599da, 0x2001ffff));

    BOOST_CHECK(!PermittedDifficultyTransition(
        params, 19, 0x1e0599da, 0));

    BOOST_REQUIRE_EQUAL(checked, 7200U);

    BOOST_TEST_MESSAGE(
        "PASS: All 7,200 Candidate A difficulty vectors matched."
    );
}

BOOST_AUTO_TEST_SUITE_END()
