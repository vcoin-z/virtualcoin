"""Main-chain 4.71 source changes on the authenticated Step 11 inventory.

The caller verifies the entire input map and stages the returned byte strings.
The separate native audit builds in a scratch directory. Neither step chooses
a payee or changes either identity header.
"""
from review import need

SEEDS = ("node1.virtualcoin.ca", "node2.virtualcoin.ca")
PORT = 28755

_ACTIVATE = """        virtualcoin_launch::SetPayee(consensus, pchMessageStart);

        // Bind and SetPayee verified the network, all nine IDs, the
        // independent mining key and the 3-of-5 destination.
        // Replay accrual from height 1. The first eight missing allocations
        // remain unissued. Height 9 is the first unpinned candidate.
        static_assert(Consensus::Params::LAST_LAUNCH_HEIGHT == 8);
        static_assert(VirtualCoinRewards::Split(1).miner == 19 * COIN);
        static_assert(VirtualCoinRewards::Split(9).miner == 19 * COIN);
        if (consensus.fVirtualCoinTreasuryTest ||
            !consensus.launch_ids || consensus.launch_payee.size() != 66 ||
            consensus.virtualcoinTreasuryCommitment != virtualcoin_launch::kCommitment ||
            VirtualCoinRewards::TreasuryScript(consensus).size() != 66 ||
            consensus.PQActivationHeight() != 1 ||
            consensus.nSubsidyHalvingInterval != VirtualCoinRewards::HALVING_INTERVAL) {
            throw std::runtime_error("VirtualCoin main-chain reward binding mismatch");
        }
        consensus.fVirtualCoinMonetaryPolicy = true;"""

_RESERVE = """    nHeight = pindexPrev->nHeight + 1;

    // A mature epoch can have many mandatory 66-byte witness destinations.
    // Reserve their full serialized weight before choosing mempool transactions.
    const auto& policy = chainparams.GetConsensus();
    if (policy.launch_ids && policy.fVirtualCoinMonetaryPolicy) {
        constexpr uint64_t payment_weight = (8 + 1 + 66) * WITNESS_SCALE_FACTOR;
        if (nHeight == VirtualCoinRewards::TREASURY_HEIGHT) {
            nBlockWeight += payment_weight;
        } else if (nHeight % VirtualCoinVPoP::EPOCH_BLOCKS == 0) {
            // The active composite state caps epoch outputs at MAX_IDENTITIES.
            // Include CompactSize growth when the output count passes 252.
            nBlockWeight += payment_weight * VirtualCoinRegistry::MAX_IDENTITIES
                + 2 * WITNESS_SCALE_FACTOR;
        }
    }"""

_ISSUED = """
// Indexing and RPC reporting only, on an already consensus-validated block.
// The first output includes the fees. All subsequent outputs are mandated
// settlements, a treasury payment or a zero-value witness commitment.
// The allocation ceiling would count unissued rewards and would understate
// a later epoch settlement. It must never be used to index these blocks.
inline CAmount IssuedSubsidy(int height, const CTransaction& coinbase)
{
    if (height == 0) return coinbase.GetValueOut();
    return Split(height).miner + (coinbase.GetValueOut() - coinbase.vout.at(0).nValue);
}

"""

_GBT_HELP = """                {RPCResult::Type::NUM, "coinbasevalue", "Miner output at index 0, including fees. Scheduled outputs are additional."},
                {RPCResult::Type::ARR, "vpop_required_outputs", true, "Copy these mandatory outputs in order before the optional final witness commitment",
                {
                    {RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::NUM, "index", "Zero-based output position"},
                        {RPCResult::Type::NUM, "value", "Exact amount in atoms"},
                        {RPCResult::Type::STR_HEX, "scriptPubKey", "Exact output script"},
                    }},
                }},
                {RPCResult::Type::NUM, "vpop_required_total", true, "Total of the mandatory outputs in atoms"},
                {RPCResult::Type::NUM, "vpop_epoch_blocks", true, "Settlement interval in blocks"},
                {RPCResult::Type::NUM, "vpop_template_version", true, "Version of the required outputs interface"},"""

_GBT_RULES = """    // Monetary templates commit to the selected transaction set, fees,
    // parent and spent bonds. Request a new template to change any of them.
    const bool scheduled = consensusParams.launch_ids.has_value() &&
        consensusParams.fVirtualCoinMonetaryPolicy;
    const bool treasury = scheduled &&
        pindexPrev->nHeight + 1 == VirtualCoinRewards::TREASURY_HEIGHT;
    if (!scheduled) {
        aMutable.push_back("transactions");
        aMutable.push_back("prevblock");
    }"""

_GBT_GATE = """    if (scheduled) {
        const auto& outputs = block.vtx.at(0)->vout;
        const bool payments = outputs.size() > 1 && outputs[1].nValue > 0;
        if (treasury) {
            if (!setClientRules.count("vc-treasury") || !setClientRules.count("vpop")) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Treasury block requires the vpop and vc-treasury rules or integrated mining");
            }
            const auto destination = VirtualCoinRewards::TreasuryScript(consensusParams);
            if (!payments || outputs[1].scriptPubKey != destination ||
                !VirtualCoinRewards::CheckTreasuryPayment(outputs, destination, outputs[0].nValue)) {
                throw JSONRPCError(RPC_INTERNAL_ERROR, "Missing or incorrect scheduled treasury output");
            }
            aRules.push_back("!vc-treasury");
        }
        if (payments) aRules.push_back("!vpop");
    }
    result.pushKV("rules", std::move(aRules));"""

# Kept in the native source test suite. The standalone compile check can run
# the very same test body without a Boost test runner or an active chain.
NATIVE_CASE = r"""BOOST_AUTO_TEST_CASE(virtualcoin_pinned_policy)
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

"""


def overlay(get):
    """Return only changed files. Fail on mismatched or ambiguous edit sites."""
    result = {}

    def edit(path, *changes):
        name = 'src/' + path
        need(name not in result, "Duplicate policy target " + path)
        data = get(name)
        for old, new in changes:
            token = old.encode('utf-8')
            need(data.count(token) == 1, "Unexpected policy source in " + path)
            data = data.replace(token, new.encode('utf-8'), 1)
        result[name] = data

    edit("kernel/chainparams.cpp",
         ("vSeeds.clear(); // No VirtualCoin DNS seeds configured.",
          'vSeeds = {"' + '", "'.join(SEEDS) + '"};'),
         ("        virtualcoin_launch::SetPayee(consensus, pchMessageStart);", _ACTIVATE))
    main = result["src/kernel/chainparams.cpp"].split(b"class CMainParams", 1)[1].split(b"class CTestNetParams", 1)[0]
    need(b"nDefaultPort = 28755;" in main and
         main.index(b"virtualcoin_launch::Bind(") < main.index(b"virtualcoin_launch::SetPayee(")
         < main.index(b"consensus.fVirtualCoinMonetaryPolicy = true;") and
         b"consensus.fVirtualCoinTreasuryTest =" not in main and
         b"RegtestTreasury" not in main, "Main-chain launch binding mismatch.")

    # These are host records, not service-filtering DNS seed servers. Preserve
    # DNS-disable, proxy and address-manager behavior, including the default port.
    edit("net.cpp", ('std::string host = strprintf("x%x.%s", requiredServiceBits, seed);',
                     '''const std::string host = m_params.IsTestChain()
                    ? strprintf("x%x.%s", requiredServiceBits, seed) : seed;'''))
    edit("validation.cpp",
         ("""if (consensus_params.fVirtualCoinTreasuryTest &&
            consensus_params.fVirtualCoinMonetaryPolicy && block_count >= 32)""",
          """if ((consensus_params.launch_ids || consensus_params.fVirtualCoinTreasuryTest) &&
            consensus_params.fVirtualCoinMonetaryPolicy && block_count >= 32)"""),
         ("Fresh reward experiment requires fresh monetary history",
          "VPoP requires the verified monetary history and an unpruned chainstate"))
    edit("node/chainstate.cpp",
         ("""// Shadow mode is experimental and confined to
            // the already isolated treasury regtest mode.""",
          "// Reward validation needs the complete UTXO and registry history."),
         ("Experimental VPoP shadow mode requires ", "VPoP reward validation requires "),
         ("Experimental VPoP shadow storage enabled", "VPoP registry and reward storage enabled"))
    edit("node/miner.cpp", ("    nHeight = pindexPrev->nHeight + 1;", _RESERVE))
    edit("rpc/mining.cpp",
         ("#include <consensus/virtualcoin_rewards.h>",
          "#include <consensus/virtualcoin_treasury.h>"),
         ('"other client side supported softfork deployment"',
          '"Include vpop to process mandatory settlement outputs. Height 50000 also requires vc-treasury on main."'),
         ('                {RPCResult::Type::NUM, "coinbasevalue", "maximum allowable input to coinbase transaction, including the generation award and transaction fees (in satoshis)"},',
          _GBT_HELP),
         ('    aMutable.push_back("transactions");\n    aMutable.push_back("prevblock");', _GBT_RULES),
         ('    result.pushKV("rules", std::move(aRules));', _GBT_GATE),
         ("""    if (consensusParams.fVirtualCoinMonetaryPolicy &&
        pindexPrev->nHeight + 1 ==""",
          """    if (!scheduled && consensusParams.fVirtualCoinMonetaryPolicy &&
        pindexPrev->nHeight + 1 =="""),
         ("""    // Private VirtualCoin mining template experiment.
    // Preserve the existing treasury-specific restriction.""",
          "    // Expose the exact ordered outputs already chosen by the block assembler."))
    edit("consensus/virtualcoin_treasury.h",
         ("} // namespace VirtualCoinRewards", _ISSUED + "} // namespace VirtualCoinRewards"))
    include = ("#include <chainparams.h>", "#include <chainparams.h>\n#include <consensus/virtualcoin_treasury.h>")
    edit("index/coinstatsindex.cpp", include,
         ("const CAmount block_subsidy{block.height == 0 ? Params().GenesisBlock().vtx[0]->GetValueOut() : GetBlockSubsidy(block.height, Params().GetConsensus())};",
          """const auto& consensus = Params().GetConsensus();
    const CAmount block_subsidy{block.height == 0 ? Params().GenesisBlock().vtx[0]->GetValueOut() :
        consensus.launch_ids && consensus.fVirtualCoinMonetaryPolicy ?
            VirtualCoinRewards::IssuedSubsidy(block.height, *Assert(block.data)->vtx.at(0)) :
            GetBlockSubsidy(block.height, consensus)};"""))
    edit("rpc/blockchain.cpp", include,
         ("""    // Report the actual genesis value without changing the subsidy schedule.
    ret_all.pushKV("subsidy", pindex.nHeight == 0 ? block.vtx[0]->GetValueOut() : GetBlockSubsidy(pindex.nHeight, chainman.GetParams().GetConsensus()));""",
          """    const auto& reward_params = chainman.GetParams().GetConsensus();
    ret_all.pushKV("subsidy", pindex.nHeight == 0 ? block.vtx[0]->GetValueOut() :
        reward_params.launch_ids && reward_params.fVirtualCoinMonetaryPolicy ?
            VirtualCoinRewards::IssuedSubsidy(pindex.nHeight, *block.vtx.at(0)) :
            GetBlockSubsidy(pindex.nHeight, reward_params));"""))
    edit("test/validation_tests.cpp",
         ("#include <chainparams.h>", "#include <chainparams.h>\n#include <fresh-reward-coinbase.h>"),
         ("!main->GetConsensus().fVirtualCoinMonetaryPolicy);",
          "main->GetConsensus().fVirtualCoinMonetaryPolicy);"),
         ("BOOST_AUTO_TEST_CASE(subsidy_limit_test)", NATIVE_CASE + "BOOST_AUTO_TEST_CASE(subsidy_limit_test)"),
         ("""    // Sum the actual subsidy at every era boundary. This includes the
    // theoretical height-zero subsidy, not a spendable genesis output.
    constexpr CAmount expected_total{2099999993175000LL};""",
          """    // This is an allocation ceiling, not circulating supply.
    // The prefix withholds its eight participation amounts permanently.
    constexpr CAmount expected_total{MAX_MONEY - 8 * COIN};"""),
         ("""    for (int era = 0; era < 64; ++era) {
        const int height{era * 525000};
        const CAmount subsidy{GetBlockSubsidy(height, consensus)};
        BOOST_REQUIRE(subsidy >= 0 && subsidy <= 20 * COIN);
        BOOST_CHECK_EQUAL(GetBlockSubsidy(height + 525000 - 1, consensus), subsidy);
        sum += subsidy * 525000;
        BOOST_CHECK(MoneyRange(sum));
    }""",
          """    for (int h = 0; h <= 31 * 525000; ++h) {
        const CAmount amount = GetBlockSubsidy(h, consensus);
        const CAmount expected = h >= 1 && h <= 8 ? 19 * COIN : VirtualCoinRewards::Subsidy(h);
        if (amount != expected || !MoneyRange(amount) || amount > MAX_MONEY - sum) {
            BOOST_FAIL("Unexpected main-chain allocation at height " << h);
        }
        sum += amount;
    }"""))
    return result


# Standalone harness for the Linux acceptance run. It links the actual main
# parameters and transaction logic, without opening a database or solving a
# block. The RPC excerpts only format an already constructed coinbase.
_AUDIT_HEADER = r"""#ifdef NDEBUG
#error The policy tests require assertions
#endif
#include <fresh-reward-coinbase.h>
#include <kernel/chainparams.h>
#include <rpc/protocol.h>
#include <rpc/request.h>
#include <univalue.h>
#include <cassert>
#include <iostream>

#define BOOST_AUTO_TEST_CASE(name) static void name()
#define BOOST_REQUIRE(x) assert(x)
#define BOOST_REQUIRE_EQUAL(x,y) assert((x)==(y))
#define BOOST_CHECK(x) assert(x)
#define BOOST_CHECK_EQUAL(x,y) assert((x)==(y))
#define BOOST_FAIL(x) do { std::cerr << x << std::endl; std::abort(); } while (0)

"""

_AUDIT_FORMAT = r"""
static UniValue FormatPayments(const Consensus::Params& consensusParams, int height,
                               const CBlock& block, const std::set<std::string>& setClientRules)
{
    CBlockIndex previous;
    previous.nHeight = height - 1;
    const auto* pindexPrev = &previous;
    const bool fPreSegWit = false;
    UniValue aCaps(UniValue::VARR);
"""

_AUDIT_MAIN = r"""
    result.pushKV("mutable", std::move(aMutable));
    return result;
}

int main()
{
    using namespace VirtualCoinRewards;
    virtualcoin_pinned_policy();
    subsidy_limit_test();
    const auto mainnet = CChainParams::Main();
    const auto& p = mainnet->GetConsensus();
    const std::set<std::string> all_rules{"segwit", "vpop", "vc-treasury"};
    for (int h : {9, 50, 1560, 50000, 50040}) {
        const CAmount fees = h == TREASURY_HEIGHT ? 37 : 0;
        CMutableTransaction cb;
        cb.vin.resize(1);
        cb.vout.emplace_back(fees, CScript() << OP_TRUE);
        if (h == TREASURY_HEIGHT) cb.vout.emplace_back(TREASURY_SUBSIDY, TreasuryScript(p));
        RewardPrototype::Result reward{};
        if (h == 1560 || h == 50040) {
            reward.payout.emplace(RewardPrototype::Key{std::string(64,'a'), "5140" + std::string(128,'1')},
                                  (h == 1560 ? 5 : 59) * COIN);
        }
        FreshRewardCoinbase::Build(cb, reward, h, fees, p);
        std::vector<unsigned char> marker{0xaa, 0x21, 0xa9, 0xed};
        marker.resize(36);
        cb.vout.emplace_back(0, CScript() << OP_RETURN << marker);
        CBlock block;
        block.vtx.push_back(MakeTransactionRef(cb));
        assert(FreshRewardCoinbase::Check(block, reward, h, fees, p));
        auto rejects = [&](std::set<std::string> rules, int reason) {
            try {
                FormatPayments(p, h, block, rules);
            } catch (const UniValue& error) {
                return error["code"].getInt<int>() == reason;
            }
            return false;
        };
        const auto data = FormatPayments(p, h, block, all_rules);
        assert(data["vpop_template_version"].getInt<int>() == 1);
        assert(data["vpop_epoch_blocks"].getInt<int>() == 60);
        assert(data["mutable"].size() == 1 && data["mutable"][0].get_str() == "time");
        assert(data["coinbasevalue"].getInt<int64_t>() == cb.vout.at(0).nValue);
        const auto& outputs = data["vpop_required_outputs"];
        assert(outputs.size() == cb.vout.size() - 2);
        if (outputs.size()) {
            assert(outputs[0]["index"].getInt<int>() == 1);
            assert(outputs[0]["value"].getInt<int64_t>() == cb.vout.at(1).nValue);
            assert(outputs[0]["scriptPubKey"].get_str() == HexStr(cb.vout.at(1).scriptPubKey));
        }
        const auto amount = data["vpop_required_total"].getInt<int64_t>();
        if (h == TREASURY_HEIGHT) {
            assert(rejects({"segwit","vpop"}, RPC_INVALID_PARAMETER));
            assert(rejects({"segwit","vc-treasury"}, RPC_INVALID_PARAMETER));
            assert(amount == 200000000LL * COIN);
            assert(outputs[0]["scriptPubKey"].get_str() == HexStr(TreasuryScript(p)));
            --cb.vout.at(1).nValue;
            block.vtx[0] = MakeTransactionRef(cb);
            assert(rejects(all_rules, RPC_INTERNAL_ERROR));
        } else if (h == 1560 || h == 50040) {
            assert(rejects({"segwit"}, RPC_INVALID_PARAMETER));
            assert(amount == RewardPrototype::Sum(reward.payout));
        } else {
            assert(amount == 0 && outputs.empty());
            assert(data["coinbasevalue"].getInt<int64_t>() == (h == 9 ? 1900000000LL : 5906825000LL));
        }
    }
    std::cout << "PASS main policy, allocations, coinbase layouts, issued amounts, seeds and template payments\n";
}
"""


def native_audit(src, work, launch, objects):
    """Run against staged sources, using the existing native audit support objects."""
    from review import read_file, new_file

    def load(name):
        return read_file(src / name, 8 * 1024**2).decode('utf-8')

    def piece(text, start, end):
        need(text.count(start) == 1, "Native policy check missing " + start)
        a = text.index(start)
        b = text.find(end, a + len(start))
        need(b > a, "Native policy check missing " + end)
        return text[a:b]

    tests = piece(load('test/validation_tests.cpp'),
                  'BOOST_AUTO_TEST_CASE(virtualcoin_pinned_policy)',
                  'BOOST_AUTO_TEST_CASE(header_pow_worker_pool_reuses_threads)')
    factory = 'CreateChainParams(*m_node.args, ChainType::MAIN)'
    need(tests.count(factory) == 1 and NATIVE_CASE in tests, "Unexpected pinned test body.")
    tests = tests.replace(factory, 'CChainParams::Main()')
    subsidy = piece(load('validation.cpp'), 'CAmount GetBlockSubsidy(', 'CoinsViews::CoinsViews(')
    rpc = load('rpc/mining.cpp')
    generated = (_AUDIT_HEADER + subsidy + tests + _AUDIT_FORMAT +
                 piece(rpc, '    UniValue aMutable(UniValue::VARR);', '    UniValue vbavailable(') +
                 piece(rpc, '    result.pushKV("version", block.nVersion);', '    result.pushKV("vbavailable"') +
                 piece(rpc, '    if (!scheduled && consensusParams.fVirtualCoinMonetaryPolicy', '    result.pushKV("longpollid"') +
                 _AUDIT_MAIN)
    unit = work / 'main_policy_audit.cpp'
    new_file(unit, generated.encode('utf-8'))
    units = ('kernel/chainparams.cpp', 'pubkey.cpp', 'script/solver.cpp', 'script/script.cpp',
             'crypto/sha512.cpp', 'crypto/sha256.cpp', 'primitives/transaction.cpp',
             'primitives/block.cpp', 'primitives/pureheader.cpp', 'uint256.cpp',
             'consensus/merkle.cpp', 'crypto/hex_base.cpp', 'util/strencodings.cpp',
             'arith_uint256.cpp', 'rpc/request.cpp', 'univalue/lib/univalue.cpp',
             'univalue/lib/univalue_get.cpp', 'univalue/lib/univalue_read.cpp', 'univalue/lib/univalue_write.cpp')
    exe = work / 'main_policy_audit'
    launch(work, 'main-policy-link',
           ['g++', '-std=c++20', '-O1', '-ffunction-sections', '-fdata-sections',
            '-I', src, '-I', src / 'univalue/include', '-I', src / 'leveldb/include',
            unit, *(src / name for name in units), *objects, '-Wl,--gc-sections', '-o', exe])
    launch(work, 'main-policy-run', [exe])
    need(read_file(work / 'main-policy-run.log', 512) ==
         b'PASS main policy, allocations, coinbase layouts, issued amounts, seeds and template payments\n',
         "Native main-chain policy checks did not complete.")
