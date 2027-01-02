// Copyright (c) 2014-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <fresh-reward-coinbase.h>
#include <consensus/amount.h>
#include <consensus/virtualcoin_rewards.h>
#include <consensus/virtualcoin_treasury.h>
#include <initializer_list>
#include <consensus/merkle.h>
#include <core_io.h>
#include <hash.h>
#include <net.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <validation.h>

#include <algorithm>
#include <limits>
#include <string>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(validation_tests, TestingSetup)

static void TestBlockSubsidyHalvings(int interval)
{
    BOOST_REQUIRE(interval > 0);
    Consensus::Params consensusParams{};
    consensusParams.nSubsidyHalvingInterval = interval;
    const CAmount initial_subsidy{20 * COIN};
    BOOST_CHECK_EQUAL(GetBlockSubsidy(0, consensusParams), initial_subsidy);
    BOOST_CHECK_EQUAL(GetBlockSubsidy(-1, consensusParams), 0);
    CAmount previous{initial_subsidy};
    for (int era = 1; era <= 64; ++era) {
        const int64_t boundary64{int64_t{era} * interval};
        if (boundary64 > std::numeric_limits<int>::max()) break;
        const int boundary{static_cast<int>(boundary64)};
        const CAmount expected{previous / 2};
        BOOST_TEST_CONTEXT("era=" << era << " interval=" << interval) {
            BOOST_CHECK_EQUAL(GetBlockSubsidy(boundary - 1, consensusParams), previous);
            BOOST_CHECK_EQUAL(GetBlockSubsidy(boundary, consensusParams), expected);
        }
        previous = expected;
    }
    BOOST_CHECK_EQUAL(GetBlockSubsidy(std::numeric_limits<int>::max(), consensusParams), 0);
}

BOOST_AUTO_TEST_CASE(block_subsidy_test)
{
    const auto main = CreateChainParams(*m_node.args, ChainType::MAIN);
    const auto test = CreateChainParams(*m_node.args, ChainType::TESTNET);
    const auto regtest = CreateChainParams(*m_node.args, ChainType::REGTEST);
    BOOST_CHECK_EQUAL(main->GetConsensus().nSubsidyHalvingInterval, 525000);
    BOOST_CHECK_EQUAL(test->GetConsensus().nSubsidyHalvingInterval, 525000);
    BOOST_CHECK_EQUAL(main->GetConsensus().nPowTargetSpacing, 60);
    BOOST_CHECK_EQUAL(test->GetConsensus().nPowTargetSpacing, 60);
    TestBlockSubsidyHalvings(main->GetConsensus().nSubsidyHalvingInterval);
    TestBlockSubsidyHalvings(test->GetConsensus().nSubsidyHalvingInterval);
    TestBlockSubsidyHalvings(regtest->GetConsensus().nSubsidyHalvingInterval);
    TestBlockSubsidyHalvings(150);
    TestBlockSubsidyHalvings(1000);
}


BOOST_AUTO_TEST_CASE(virtualcoin_221m_reward_schedule)
{
    using namespace VirtualCoinRewards;

    BOOST_CHECK_EQUAL(MAX_MONEY, SUPPLY_LIMIT);
    BOOST_CHECK(MoneyRange(MAX_MONEY));
    BOOST_CHECK(MoneyRange(MAX_MONEY - 1));
    BOOST_CHECK(!MoneyRange(MAX_MONEY + 1));
    BOOST_CHECK(!MoneyRange(-1));
    BOOST_CHECK(MoneyRange(TREASURY_SUBSIDY));


    BOOST_CHECK_EQUAL(Subsidy(-1), 0);
    BOOST_CHECK_EQUAL(Subsidy(0), 0);
    BOOST_CHECK_EQUAL(Subsidy(1), 20 * COIN);
    BOOST_CHECK_EQUAL(Subsidy(48), 20 * COIN);
    BOOST_CHECK_EQUAL(Subsidy(49), 20 * COIN);
    BOOST_CHECK_EQUAL(TREASURY_HEIGHT, 50000);
    BOOST_CHECK_EQUAL(Subsidy(4999), 20 * COIN);
    BOOST_CHECK_EQUAL(Split(4999).miner, 19 * COIN);
    BOOST_CHECK_EQUAL(Split(4999).participation, COIN);
    BOOST_CHECK_EQUAL(Split(4999).treasury, 0);
    BOOST_CHECK_EQUAL(Subsidy(5000), 20 * COIN);
    BOOST_CHECK_EQUAL(Split(5000).miner, 19 * COIN);
    BOOST_CHECK_EQUAL(Split(5000).participation, COIN);
    BOOST_CHECK_EQUAL(Split(5000).treasury, 0);
    BOOST_CHECK_EQUAL(Subsidy(5001), 20 * COIN);
    BOOST_CHECK_EQUAL(Split(5001).miner, 19 * COIN);
    BOOST_CHECK_EQUAL(Split(5001).participation, COIN);
    BOOST_CHECK_EQUAL(Split(5001).treasury, 0);
    BOOST_CHECK_EQUAL(Subsidy(49999), 20 * COIN);
    BOOST_CHECK_EQUAL(Subsidy(50000), TREASURY_SUBSIDY);
    BOOST_CHECK_EQUAL(Subsidy(50001), 20 * COIN);
    BOOST_CHECK_EQUAL(Subsidy(50), 6006825000LL);
    BOOST_CHECK_EQUAL(Subsidy(51), 20 * COIN);

    BOOST_CHECK_EQUAL(Split(1).miner, 19 * COIN);
    BOOST_CHECK_EQUAL(Split(1).participation, COIN);

    BOOST_CHECK_EQUAL(Split(49).miner, 19 * COIN);
    BOOST_CHECK_EQUAL(Split(49).participation, COIN);
    BOOST_CHECK_EQUAL(Split(49).treasury, 0);

    BOOST_CHECK_EQUAL(Split(49999).miner, 19 * COIN);
    BOOST_CHECK_EQUAL(Split(49999).participation, COIN);
    BOOST_CHECK_EQUAL(Split(49999).treasury, 0);

    BOOST_CHECK_EQUAL(Split(50000).miner, 0);
    BOOST_CHECK_EQUAL(Split(50000).participation, 0);
    BOOST_CHECK_EQUAL(Split(50000).treasury, TREASURY_SUBSIDY);

    BOOST_CHECK_EQUAL(Split(50001).miner, 19 * COIN);
    BOOST_CHECK_EQUAL(Split(50001).participation, COIN);
    BOOST_CHECK_EQUAL(Split(50001).treasury, 0);

    BOOST_CHECK_EQUAL(Split(50).miner, 5906825000LL);
    BOOST_CHECK_EQUAL(Split(50).participation, COIN);

    BOOST_CHECK_EQUAL(
        Subsidy(HALVING_INTERVAL - 1), 20 * COIN
    );

    BOOST_CHECK_EQUAL(
        Subsidy(HALVING_INTERVAL), 10 * COIN
    );

    BOOST_CHECK_EQUAL(
        Split(4 * HALVING_INTERVAL).participation,
        62500000
    );

    BOOST_CHECK_EQUAL(
        Subsidy(31 * HALVING_INTERVAL - 1), 1
    );

    BOOST_CHECK_EQUAL(
        Subsidy(31 * HALVING_INTERVAL), 0
    );

    BOOST_CHECK_EQUAL(
        Split(31 * HALVING_INTERVAL - 1).participation,
        0
    );

    BOOST_CHECK_EQUAL(
        Subsidy(std::numeric_limits<int>::max()), 0
    );

    CAmount miners{0};
    CAmount participation{0};
    CAmount treasury{0};
    CAmount total{0};

    int first_invalid_height{-1};

    // Exhaustively evaluate every scheduled issuance height.
    for (int height = 0;
         height <= 31 * HALVING_INTERVAL;
         ++height) {

        const auto allocation = Split(height);

        if (allocation.miner < 0 ||
            allocation.participation < 0 ||
            allocation.treasury < 0 ||
            allocation.miner +
                allocation.participation +
                allocation.treasury != Subsidy(height)) {

            first_invalid_height = height;
            break;
        }

        miners += allocation.miner;
        participation += allocation.participation;
        treasury += allocation.treasury;
        total += Subsidy(height);

        if (total > SUPPLY_LIMIT) {
            first_invalid_height = height;
            break;
        }
    }

    BOOST_REQUIRE_EQUAL(first_invalid_height, -1);

    BOOST_CHECK_EQUAL(miners, 1824375206825000LL);
    BOOST_CHECK_EQUAL(participation, 275624793175000LL);
    BOOST_CHECK_EQUAL(treasury, TREASURY_SUBSIDY);
    BOOST_CHECK_EQUAL(total, SUPPLY_LIMIT);

    BOOST_CHECK_EQUAL(
        miners + participation + treasury,
        SUPPLY_LIMIT
    );

    BOOST_CHECK_EQUAL(total, 22100000000000000LL);
}


BOOST_AUTO_TEST_CASE(virtualcoin_mandatory_treasury_payment)
{
    using namespace VirtualCoinRewards;

    // Synthetic scripts for unit tests only.
    const CScript treasury = CScript() << OP_TRUE;
    const CScript miner = CScript() << OP_2;
    const CScript commitment = CScript() << OP_RETURN;

    const CAmount reward{TREASURY_SUBSIDY};
    const CAmount fees{25000};

    const auto check = [&](
        std::initializer_list<CTxOut> outputs,
        CAmount available_fees = 0)
    {
        return CheckTreasuryPayment(
            std::span<const CTxOut>{
                outputs.begin(), outputs.size()
            },
            treasury,
            available_fees
        );
    };

    // Valid payments.
    BOOST_CHECK(check({
        {reward, treasury}
    }));

    BOOST_CHECK(check({
        {reward, treasury},
        {fees, miner}
    }, fees));

    BOOST_CHECK(check({
        {fees, miner},
        {reward, treasury},
        {0, commitment}
    }, fees));

    BOOST_CHECK(check({
        {reward, treasury},
        {fees / 2, miner},
        {fees - fees / 2, miner}
    }, fees));

    // Unclaimed fees remain permitted.
    BOOST_CHECK(check({
        {reward, treasury}
    }, fees));

    // Missing or redirected allocation.
    BOOST_CHECK(!check({}));

    BOOST_CHECK(!check({
        {reward, miner}
    }));

    BOOST_CHECK(!check({
        {reward - 1, treasury}
    }));

    BOOST_CHECK(!check({
        {reward + 1, treasury}
    }));

    // Splitting or duplicating the required treasury output.
    BOOST_CHECK(!check({
        {reward / 2, treasury},
        {reward / 2, treasury}
    }));

    BOOST_CHECK(!check({
        {reward, treasury},
        {0, treasury}
    }));

    BOOST_CHECK(!check({
        {reward, treasury},
        {reward, treasury}
    }));

    // The miner receives only fees at the treasury height.
    BOOST_CHECK(!check({
        {reward, treasury},
        {1, miner}
    }));

    BOOST_CHECK(!check({
        {reward, treasury},
        {fees + 1, miner}
    }, fees));

    BOOST_CHECK(!check({
        {reward, treasury},
        {fees, miner},
        {1, miner}
    }, fees));

    // Invalid monetary values.
    BOOST_CHECK(!check({
        {reward, treasury},
        {-1, miner}
    }, fees));

    BOOST_CHECK(!check({
        {reward, treasury},
        {MAX_MONEY + 1, miner}
    }, MAX_MONEY));

    BOOST_CHECK(!check({
        {reward, treasury},
        {std::numeric_limits<CAmount>::max(), miner}
    }, MAX_MONEY));

    BOOST_CHECK(!check({
        {reward, treasury},
        {MAX_MONEY - reward + 1, miner}
    }, MAX_MONEY));

    BOOST_CHECK(!check({
        {reward, treasury}
    }, -1));

    BOOST_CHECK(!check({
        {reward, treasury}
    }, MAX_MONEY + 1));

    // Reject absent and provably unspendable treasury scripts.
    const std::vector<CTxOut> empty_script_output{
        {reward, CScript{}}
    };

    BOOST_CHECK(!CheckTreasuryPayment(
        empty_script_output,
        CScript{},
        0
    ));

    const std::vector<CTxOut> burned_treasury{
        {reward, commitment}
    };

    BOOST_CHECK(!CheckTreasuryPayment(
        burned_treasury,
        commitment,
        0
    ));

    BOOST_CHECK_EQUAL(Subsidy(TREASURY_HEIGHT), reward);
    BOOST_CHECK_EQUAL(Split(TREASURY_HEIGHT).miner, 0);
    BOOST_CHECK_EQUAL(Split(TREASURY_HEIGHT).participation, 0);
    BOOST_CHECK_EQUAL(Split(TREASURY_HEIGHT).treasury, reward);
}

BOOST_AUTO_TEST_CASE(
    virtualcoin_canonical_treasury_configuration)
{
    using namespace VirtualCoinRewards;

    Consensus::Params params{};

    // Unconfigured networks must not inherit a test script.
    BOOST_CHECK(TreasuryScript(params).empty());

    params.virtualcoinTreasuryCommitment =
        std::array<unsigned char, 64>{};

    BOOST_CHECK(TreasuryScript(params).empty());

    params.virtualcoinTreasuryCommitment =
        RegtestTreasuryCommitment();

    const auto configured = TreasuryScript(params);

    BOOST_CHECK_EQUAL(configured.size(), 66U);
    BOOST_CHECK(configured == RegtestTreasuryScript());

    std::vector<CTxOut> outputs{
        CTxOut(TREASURY_SUBSIDY, configured)
    };

    BOOST_CHECK(CheckTreasuryPayment(
        outputs, configured, 0));

    BOOST_CHECK(!CheckTreasuryPayment(
        outputs, CScript{}, 0));

    const auto main_params =
        CreateChainParams(*m_node.args, ChainType::MAIN);

    const auto main_output = TreasuryScript(main_params->GetConsensus());
    BOOST_REQUIRE_EQUAL(main_output.size(), 66U);
    BOOST_CHECK_EQUAL(main_output[0], OP_1);
    BOOST_CHECK_EQUAL(main_output[1], 64);
    BOOST_CHECK(main_output != RegtestTreasuryScript());
}

BOOST_AUTO_TEST_CASE(
    virtualcoin_monetary_policy_configuration)
{
    Consensus::Params defaults{};

    BOOST_CHECK(!defaults.fVirtualCoinMonetaryPolicy);
    BOOST_CHECK(!defaults.fVirtualCoinTreasuryTest);

    defaults.fVirtualCoinMonetaryPolicy = true;

    BOOST_CHECK(defaults.fVirtualCoinMonetaryPolicy);
    BOOST_CHECK(!defaults.fVirtualCoinTreasuryTest);

    const auto main =
        CreateChainParams(*m_node.args, ChainType::MAIN);

    BOOST_CHECK(
        main->GetConsensus().fVirtualCoinMonetaryPolicy);

    BOOST_CHECK(
        !main->GetConsensus().fVirtualCoinTreasuryTest);

    BOOST_REQUIRE(main->GetConsensus().virtualcoinTreasuryCommitment.has_value());
    BOOST_CHECK_EQUAL(VirtualCoinRewards::TreasuryScript(main->GetConsensus()).size(), 66U);
    const auto& launch = main->GetConsensus();
    BOOST_REQUIRE(launch.launch_ids.has_value());
    const auto& ids = *launch.launch_ids;
    BOOST_REQUIRE_EQUAL(ids.size(), 9U);
    BOOST_CHECK(launch.MatchesLaunchBlock(0, launch.hashGenesisBlock, uint256{}));
    for (int height = 1; height <= 8; ++height) {
        BOOST_CHECK_EQUAL(GetBlockSubsidy(height, launch), 19 * COIN);
        BOOST_CHECK(launch.MatchesLaunchBlock(height, ids[height], ids[height - 1]));
        BOOST_CHECK(!launch.MatchesLaunchBlock(height, ids[height - 1], ids[height - 1]));
        BOOST_CHECK(!launch.MatchesLaunchBlock(height, ids[height], ids[height]));
    }
    BOOST_CHECK(!launch.IsLaunchPayment(9));
    BOOST_CHECK_EQUAL(GetBlockSubsidy(9, launch), 20 * COIN);
    BOOST_CHECK(launch.MatchesLaunchBlock(9, uint256{81}, ids[8]));
    BOOST_CHECK(!launch.MatchesLaunchBlock(9, uint256{81}, ids[7]));

    const auto testnet =
        CreateChainParams(*m_node.args, ChainType::TESTNET);

    BOOST_CHECK(
        !testnet->GetConsensus().fVirtualCoinMonetaryPolicy);

    const auto regtest =
        CreateChainParams(*m_node.args, ChainType::REGTEST);

    BOOST_CHECK_EQUAL(
        regtest->GetConsensus().fVirtualCoinMonetaryPolicy,
        regtest->GetConsensus().fVirtualCoinTreasuryTest);
}

BOOST_AUTO_TEST_CASE(
    virtualcoin_independent_monetary_subsidy)
{
    Consensus::Params params{};

    params.nSubsidyHalvingInterval = 525000;
    params.fVirtualCoinTreasuryTest = false;
    params.fVirtualCoinMonetaryPolicy = true;

    BOOST_CHECK_EQUAL(
        GetBlockSubsidy(0, params), 0);

    BOOST_CHECK_EQUAL(
        GetBlockSubsidy(1, params), 20 * COIN);

    BOOST_CHECK_EQUAL(
        GetBlockSubsidy(49, params), 20 * COIN);

    BOOST_CHECK_EQUAL(
        GetBlockSubsidy(50, params),
        CAmount{6006825000LL});

    BOOST_CHECK_EQUAL(
        GetBlockSubsidy(51, params), 20 * COIN);

    BOOST_CHECK_EQUAL(
        GetBlockSubsidy(49999, params), 20 * COIN);

    BOOST_CHECK_EQUAL(
        GetBlockSubsidy(50000, params),
        CAmount{200000000} * COIN);

    BOOST_CHECK_EQUAL(
        GetBlockSubsidy(50001, params), 20 * COIN);

    BOOST_CHECK_EQUAL(
        GetBlockSubsidy(524999, params), 20 * COIN);

    BOOST_CHECK_EQUAL(
        GetBlockSubsidy(525000, params), 10 * COIN);

    BOOST_CHECK_EQUAL(
        GetBlockSubsidy(1050000, params), 5 * COIN);

    BOOST_CHECK_EQUAL(
        GetBlockSubsidy(
            std::numeric_limits<int>::max(), params),
        0);

    CAmount total{0};

    for (int height = 0;
         height <= 16275000;
         ++height) {

        total += GetBlockSubsidy(height, params);
    }

    BOOST_CHECK_EQUAL(
        total, CAmount{221000000} * COIN);

    params.fVirtualCoinMonetaryPolicy = false;

    BOOST_CHECK_EQUAL(
        GetBlockSubsidy(50000, params), 20 * COIN);
}

BOOST_AUTO_TEST_CASE(virtualcoin_pinned_policy)
{
    using namespace VirtualCoinRewards;
    const auto main = CChainParams::Main();
    const auto& p = main->GetConsensus();
    BOOST_REQUIRE(p.launch_ids && p.fVirtualCoinMonetaryPolicy && !p.fVirtualCoinTreasuryTest);
    BOOST_CHECK_EQUAL(main->GetDefaultPort(), 28755);
    BOOST_REQUIRE_EQUAL(main->DNSSeeds().size(), 2U);
    BOOST_CHECK_EQUAL(main->DNSSeeds()[0], "node1.virtualcoin.ca");
    BOOST_CHECK_EQUAL(main->DNSSeeds()[1], "node2.virtualcoin.ca");
    BOOST_CHECK_EQUAL(GetBlockSubsidy(0, p), 0);
    BOOST_CHECK_EQUAL(GetBlockSubsidy(50, p), 6006825000LL);
    BOOST_CHECK_EQUAL(GetBlockSubsidy(50000, p), 200000000LL * COIN);

    const CScript mining{p.launch_payee.begin(), p.launch_payee.end()};
    const CScript destination = TreasuryScript(p);
    BOOST_REQUIRE(mining != destination && destination.size() == 66);
    BOOST_CHECK(destination != RegtestTreasuryScript());
    for (const int h : {1, 8, 9, 49, 50, 51, 59, 60, 61, 1560, 49999, 50000, 50001, 50040, 525000, 16275000}) {
        for (const CAmount fees : {CAmount{0}, CAmount{37}}) {
            if (h <= 8 && fees) continue;
            RewardPrototype::Result reward{};
            if (h == 1560 || h == 50040) {
                const auto atoms = (h == 1560 ? 5 : 59) * COIN;
                reward.payout.emplace(RewardPrototype::Key{std::string(64,'a'), "5140" + std::string(128,'1')}, atoms);
            }
            CMutableTransaction cb;
            cb.vin.resize(1);
            cb.vout.emplace_back(fees, mining);
            if (h == TREASURY_HEIGHT) cb.vout.emplace_back(TREASURY_SUBSIDY, destination);
            FreshRewardCoinbase::Build(cb, reward, h, fees, p);
            const auto valid = [&] {
                CBlock b;
                b.vtx.push_back(MakeTransactionRef(cb));
                return FreshRewardCoinbase::Check(b, reward, h, fees, p) &&
                    (h != TREASURY_HEIGHT || CheckTreasuryPayment(cb.vout, destination, fees));
            };
            BOOST_REQUIRE(valid());
            BOOST_CHECK_EQUAL(cb.vout[0].nValue, Split(h).miner + fees);
            const auto expected = Split(h).miner + Split(h).treasury + RewardPrototype::Sum(reward.payout);
            BOOST_CHECK_EQUAL(IssuedSubsidy(h, CTransaction{cb}), expected);
            BOOST_CHECK_EQUAL(FreshRewardCoinbase::Limit(reward, h, fees), expected + fees);
            if (h <= 9) BOOST_CHECK_EQUAL(expected, 19 * COIN);
            if (h == 50) BOOST_CHECK_EQUAL(expected, 5906825000LL);
            if (h == 1560) BOOST_CHECK_EQUAL(expected, 24 * COIN);
            if (h == 50040) BOOST_CHECK_EQUAL(expected, 78 * COIN);
            if (h == TREASURY_HEIGHT) {
                BOOST_CHECK_EQUAL(expected, 200000000LL * COIN);
                BOOST_CHECK_EQUAL(cb.vout[0].nValue, fees);
                cb.vout[0].scriptPubKey = destination;
                BOOST_CHECK(!valid());
                cb.vout[0].scriptPubKey = mining;
            }
            ++cb.vout[0].nValue;
            BOOST_CHECK(!valid());
            --cb.vout[0].nValue;
            if (cb.vout.size() > 1) {
                const auto payment = cb.vout.at(1);
                cb.vout.pop_back();
                BOOST_CHECK(!valid());
                cb.vout.push_back(payment);
                cb.vout[1].scriptPubKey.back() ^= 1;
                BOOST_CHECK(!valid());
                cb.vout[1] = payment;
                --cb.vout[1].nValue;
                BOOST_CHECK(!valid());
                cb.vout[1] = payment;
                cb.vout.push_back(payment);
                BOOST_CHECK(!valid());
                cb.vout.pop_back();
            }
            std::vector<unsigned char> marker{0xaa, 0x21, 0xa9, 0xed};
            marker.resize(36);
            cb.vout.emplace_back(0, CScript() << OP_RETURN << marker);
            BOOST_REQUIRE(valid());
            BOOST_CHECK_EQUAL(IssuedSubsidy(h, CTransaction{cb}), expected);
            cb.vout.back().nValue = 1;
            BOOST_CHECK(!valid());
        }
    }
}

BOOST_AUTO_TEST_CASE(subsidy_limit_test)
{
    const auto chainParams = CreateChainParams(*m_node.args, ChainType::MAIN);
    const auto& consensus{chainParams->GetConsensus()};
    BOOST_REQUIRE_EQUAL(consensus.nSubsidyHalvingInterval, 525000);
    BOOST_CHECK_EQUAL(MAX_MONEY, CAmount{221000000} * COIN);
    BOOST_CHECK(MoneyRange(MAX_MONEY));
    BOOST_CHECK(!MoneyRange(MAX_MONEY + 1));

    // This is an allocation ceiling, not circulating supply.
    // The prefix withholds its eight participation amounts permanently.
    constexpr CAmount expected_total{MAX_MONEY - 8 * COIN};
    CAmount sum{0};
    for (int h = 0; h <= 31 * 525000; ++h) {
        const CAmount amount = GetBlockSubsidy(h, consensus);
        const CAmount expected = h >= 1 && h <= 8 ? 19 * COIN : VirtualCoinRewards::Subsidy(h);
        if (amount != expected || !MoneyRange(amount) || amount > MAX_MONEY - sum) {
            BOOST_FAIL("Unexpected main-chain allocation at height " << h);
        }
        sum += amount;
    }
    BOOST_CHECK_EQUAL(sum, expected_total);
    BOOST_CHECK_EQUAL(GetBlockSubsidy(30 * 525000, consensus), 1);
    BOOST_CHECK_EQUAL(GetBlockSubsidy(31 * 525000, consensus), 0);
    BOOST_CHECK(sum < MAX_MONEY);
}

BOOST_AUTO_TEST_CASE(header_pow_worker_pool_reuses_threads)
{
    ChainstateManager& chainman = *Assert(m_node.chainman);
    const CBlockHeader header = chainman.GetParams().GenesisBlock().GetBlockHeader();
    std::vector<CBlockHeader> headers(256, header);

    BOOST_CHECK(chainman.HasValidHeadersProofOfWork(headers));
    BOOST_CHECK(chainman.HasValidHeadersProofOfWork(headers));
}

//! Test retrieval of valid assumeutxo values.
BOOST_AUTO_TEST_CASE(test_assumeutxo)
{
    const auto params = CreateChainParams(*m_node.args, ChainType::REGTEST);

    // These heights don't have assumeutxo configurations associated, per the contents
    // of kernel/chainparams.cpp.
    std::vector<int> bad_heights{0, 100, 111, 115, 209, 211};

    for (auto empty : bad_heights) {
        const auto out = params->AssumeutxoForHeight(empty);
        BOOST_CHECK(!out);
    }

    const auto snapshot110 = params->AssumeutxoForHeight(110);
    BOOST_REQUIRE(snapshot110.has_value());
    const auto out110 = *snapshot110;
    BOOST_CHECK_EQUAL(out110.hash_serialized.ToString(), "01fcc18bc2b80e2c74cdb00bb64ee5145d7ba419a6f83ab6643171599d5bf3aa");
    BOOST_CHECK_EQUAL(out110.m_chain_tx_count, 111U);

    const auto snapshot110_2 = params->AssumeutxoForBlockhash(uint256{"03aec7da1e762e3d44d1b3680a8366e977e4a493313e87ac47d4c9fbfeea27d1"});
    BOOST_REQUIRE(snapshot110_2.has_value());
    const auto out110_2 = *snapshot110_2;
    BOOST_CHECK_EQUAL(out110_2.hash_serialized.ToString(), "01fcc18bc2b80e2c74cdb00bb64ee5145d7ba419a6f83ab6643171599d5bf3aa");
    BOOST_CHECK_EQUAL(out110_2.m_chain_tx_count, 111U);
}

BOOST_AUTO_TEST_CASE(block_malleation)
{
    // Test utilities that calls `IsBlockMutated` and then clears the validity
    // cache flags on `CBlock`.
    auto is_mutated = [](CBlock& block, bool check_witness_root) {
        bool mutated{IsBlockMutated(block, check_witness_root)};
        block.fChecked = false;
        block.m_checked_witness_commitment = false;
        block.m_checked_merkle_root = false;
        return mutated;
    };
    auto is_not_mutated = [&is_mutated](CBlock& block, bool check_witness_root) {
        return !is_mutated(block, check_witness_root);
    };

    // Test utilities to create coinbase transactions and insert witness
    // commitments.
    //
    // Note: this will not include the witness stack by default to avoid
    // triggering the "no witnesses allowed for blocks that don't commit to
    // witnesses" rule when testing other malleation vectors.
    auto create_coinbase_tx = [](bool include_witness = false) {
        CMutableTransaction coinbase;
        coinbase.vin.resize(1);
        if (include_witness) {
            coinbase.vin[0].scriptWitness.stack.resize(1);
            coinbase.vin[0].scriptWitness.stack[0] = std::vector<unsigned char>(32, 0x00);
        }

        coinbase.vout.resize(1);
        coinbase.vout[0].scriptPubKey.resize(MINIMUM_WITNESS_COMMITMENT);
        coinbase.vout[0].scriptPubKey[0] = OP_RETURN;
        coinbase.vout[0].scriptPubKey[1] = 0x24;
        coinbase.vout[0].scriptPubKey[2] = 0xaa;
        coinbase.vout[0].scriptPubKey[3] = 0x21;
        coinbase.vout[0].scriptPubKey[4] = 0xa9;
        coinbase.vout[0].scriptPubKey[5] = 0xed;

        auto tx = MakeTransactionRef(coinbase);
        assert(tx->IsCoinBase());
        return tx;
    };
    auto insert_witness_commitment = [](CBlock& block, uint256 commitment) {
        assert(!block.vtx.empty() && block.vtx[0]->IsCoinBase() && !block.vtx[0]->vout.empty());

        CMutableTransaction mtx{*block.vtx[0]};
        CHash256().Write(commitment).Write(std::vector<unsigned char>(32, 0x00)).Finalize(commitment);
        memcpy(&mtx.vout[0].scriptPubKey[6], commitment.begin(), 32);
        block.vtx[0] = MakeTransactionRef(mtx);
    };

    {
        CBlock block;

        // Empty block is expected to have merkle root of 0x0.
        BOOST_CHECK(block.vtx.empty());
        block.hashMerkleRoot = uint256{1};
        BOOST_CHECK(is_mutated(block, /*check_witness_root=*/false));
        block.hashMerkleRoot = uint256{};
        BOOST_CHECK(is_not_mutated(block, /*check_witness_root=*/false));

        // Block with a single coinbase tx is mutated if the merkle root is not
        // equal to the coinbase tx's hash.
        block.vtx.push_back(create_coinbase_tx());
        BOOST_CHECK(block.vtx[0]->GetHash().ToUint256() != block.hashMerkleRoot);
        BOOST_CHECK(is_mutated(block, /*check_witness_root=*/false));
        block.hashMerkleRoot = block.vtx[0]->GetHash().ToUint256();
        BOOST_CHECK(is_not_mutated(block, /*check_witness_root=*/false));

        // Block with two transactions is mutated if the merkle root does not
        // match the double sha256 of the concatenation of the two transaction
        // hashes.
        block.vtx.push_back(MakeTransactionRef(CMutableTransaction{}));
        BOOST_CHECK(is_mutated(block, /*check_witness_root=*/false));
        HashWriter hasher;
        hasher.write(block.vtx[0]->GetHash());
        hasher.write(block.vtx[1]->GetHash());
        block.hashMerkleRoot = hasher.GetHash();
        BOOST_CHECK(is_not_mutated(block, /*check_witness_root=*/false));

        // Block with two transactions is mutated if any node is duplicate.
        {
            block.vtx[1] = block.vtx[0];
            HashWriter hasher;
            hasher.write(block.vtx[0]->GetHash());
            hasher.write(block.vtx[1]->GetHash());
            block.hashMerkleRoot = hasher.GetHash();
            BOOST_CHECK(is_mutated(block, /*check_witness_root=*/false));
        }

        // Blocks with 64-byte coinbase transactions are not considered mutated
        block.vtx.clear();
        {
            CMutableTransaction mtx;
            mtx.vin.resize(1);
            mtx.vout.resize(1);
            mtx.vout[0].scriptPubKey.resize(4);
            block.vtx.push_back(MakeTransactionRef(mtx));
            block.hashMerkleRoot = block.vtx.back()->GetHash().ToUint256();
            assert(block.vtx.back()->IsCoinBase());
            assert(GetSerializeSize(TX_NO_WITNESS(block.vtx.back())) == 64);
        }
        BOOST_CHECK(is_not_mutated(block, /*check_witness_root=*/false));
    }

    {
        // Test merkle root malleation

        // Pseudo code to mine transactions tx{1,2,3}:
        //
        // ```
        // loop {
        //   tx1 = random_tx()
        //   tx2 = random_tx()
        //   tx3 = deserialize_tx(txid(tx1) || txid(tx2));
        //   if serialized_size_without_witness(tx3) == 64 {
        //     print(hex(tx3))
        //     break
        //   }
        // }
        // ```
        //
        // The `random_tx` function used to mine the txs below simply created
        // empty transactions with a random version field.
        CMutableTransaction tx1;
        BOOST_CHECK(DecodeHexTx(tx1, "ff204bd0000000000000", /*try_no_witness=*/true, /*try_witness=*/false));
        CMutableTransaction tx2;
        BOOST_CHECK(DecodeHexTx(tx2, "8ae53c92000000000000", /*try_no_witness=*/true, /*try_witness=*/false));
        CMutableTransaction tx3;
        BOOST_CHECK(DecodeHexTx(tx3, "cdaf22d00002c6a7f848f8ae4d30054e61dcf3303d6fe01d282163341f06feecc10032b3160fcab87bdfe3ecfb769206ef2d991b92f8a268e423a6ef4d485f06", /*try_no_witness=*/true, /*try_witness=*/false));
        {
            // Verify that double_sha256(txid1||txid2) == txid3
            HashWriter hasher;
            hasher.write(tx1.GetHash());
            hasher.write(tx2.GetHash());
            assert(hasher.GetHash() == tx3.GetHash().ToUint256());
            // Verify that tx3 is 64 bytes in size (without witness).
            assert(GetSerializeSize(TX_NO_WITNESS(tx3)) == 64);
        }

        CBlock block;
        block.vtx.push_back(MakeTransactionRef(tx1));
        block.vtx.push_back(MakeTransactionRef(tx2));
        uint256 merkle_root = block.hashMerkleRoot = BlockMerkleRoot(block);
        BOOST_CHECK(is_not_mutated(block, /*check_witness_root=*/false));

        // Mutate the block by replacing the two transactions with one 64-byte
        // transaction that serializes into the concatenation of the txids of
        // the transactions in the unmutated block.
        block.vtx.clear();
        block.vtx.push_back(MakeTransactionRef(tx3));
        BOOST_CHECK(!block.vtx.back()->IsCoinBase());
        BOOST_CHECK(BlockMerkleRoot(block) == merkle_root);
        BOOST_CHECK(is_mutated(block, /*check_witness_root=*/false));
    }

    {
        CBlock block;
        block.vtx.push_back(create_coinbase_tx(/*include_witness=*/true));
        {
            CMutableTransaction mtx;
            mtx.vin.resize(1);
            mtx.vin[0].scriptWitness.stack.resize(1);
            mtx.vin[0].scriptWitness.stack[0] = {0};
            block.vtx.push_back(MakeTransactionRef(mtx));
        }
        block.hashMerkleRoot = BlockMerkleRoot(block);
        // Block with witnesses is considered mutated if the witness commitment
        // is not validated.
        BOOST_CHECK(is_mutated(block, /*check_witness_root=*/false));
        // Block with invalid witness commitment is considered mutated.
        BOOST_CHECK(is_mutated(block, /*check_witness_root=*/true));

        // Block with valid commitment is not mutated
        {
            auto commitment{BlockWitnessMerkleRoot(block)};
            insert_witness_commitment(block, commitment);
            block.hashMerkleRoot = BlockMerkleRoot(block);
        }
        BOOST_CHECK(is_not_mutated(block, /*check_witness_root=*/true));

        // Malleating witnesses should be caught by `IsBlockMutated`.
        {
            CMutableTransaction mtx{*block.vtx[1]};
            assert(!mtx.vin[0].scriptWitness.stack[0].empty());
            ++mtx.vin[0].scriptWitness.stack[0][0];
            block.vtx[1] = MakeTransactionRef(mtx);
        }
        // Without also updating the witness commitment, the merkle root should
        // not change when changing one of the witnesses.
        BOOST_CHECK(block.hashMerkleRoot == BlockMerkleRoot(block));
        BOOST_CHECK(is_mutated(block, /*check_witness_root=*/true));
        {
            auto commitment{BlockWitnessMerkleRoot(block)};
            insert_witness_commitment(block, commitment);
            block.hashMerkleRoot = BlockMerkleRoot(block);
        }
        BOOST_CHECK(is_not_mutated(block, /*check_witness_root=*/true));

        // Test malleating the coinbase witness reserved value
        {
            CMutableTransaction mtx{*block.vtx[0]};
            mtx.vin[0].scriptWitness.stack.resize(0);
            block.vtx[0] = MakeTransactionRef(mtx);
            block.hashMerkleRoot = BlockMerkleRoot(block);
        }
        BOOST_CHECK(is_mutated(block, /*check_witness_root=*/true));
    }
}

BOOST_AUTO_TEST_SUITE_END()
