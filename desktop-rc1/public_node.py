"""Build the native mainnet daemon overlay against the exact Step 11 inputs.

All changes are in memory. The caller verifies and stages the complete tree.
"""
from hashlib import sha256

MARKER = b"VC471 public mainnet wallet and mining"
BEFORE = {
    "src/init.cpp": "1436bb8f979aa2bb75779249fa242c4231ca169e4ea9a7e47df53c7897e5009b",
    "src/rpc/server.cpp": "662448cee4bafaaa2a9867cb0144eddb50225f0bf9d71937100e894affcb5c01",
}

# Keep registration identical across wallet profiles, so even an isolated
# acceptance run checks the actual linked transaction and mining groups.
_CORE = (
    "getbestblockhash", "getblock", "getblockchaininfo", "getblockcount", "getblockhash",
    "getchaintips", "getnetworkinfo", "getpeerinfo", "getrawmempool", "validateaddress",
    "verifychain", "help", "stop", "getvc471policy", "getmininginfo", "getnetworkhashps",
    "gettxout", "getmempoolinfo", "getaddednodeinfo", "getblockheader", "estimatesmartfee",
    "getblocktemplate", "submitblock", "generatetoaddress",
    "decodepsbt", "finalizepsbt", "decoderawtransaction", "testmempoolaccept", "sendrawtransaction",
)
_WALLET = (
    "listwallets", "listwalletdir", "getwalletinfo", "createwallet", "loadwallet", "unloadwallet",
    "walletpassphrase", "walletlock", "getnewaddress", "getaddressinfo", "backupwallet",
    "getbalances", "listtransactions", "listunspent", "gettransaction", "restorewallet",
    "walletcreatefundedpsbt", "walletprocesspsbt", "sendtoaddress",
)
RPC_METHODS = _CORE + _WALLET
_PUBLIC_ONLY = (
    "getblocktemplate", "submitblock", "generatetoaddress", "sendrawtransaction", "testmempoolaccept",
    "walletcreatefundedpsbt", "walletprocesspsbt", "finalizepsbt", "sendtoaddress", "restorewallet",
)


def _names(items):
    return "".join("        " + ", ".join('"' + n + '"' for n in items[i:i+4]) + ",\n"
                   for i in range(0, len(items), 4))


_GUARD = r'''// The build binds the same main-chain rules in all three runtime profiles.
#if defined(VIRTUALCOIN_471_PRIVATE_BOOTSTRAP) || defined(VIRTUALCOIN_471_PAYMENTS_ENABLED)
#error Do not mix private ceremony switches with the VC471 public mainnet build.
#endif
static bool CheckVC471Mainnet(const ArgsManager& args, const CChainParams& network)
{
    const auto& c = network.GetConsensus();
    if (network.GetChainType() != ChainType::MAIN || c.fVirtualCoinTreasuryTest ||
        !c.fVirtualCoinMonetaryPolicy || c.nPQStartHeight != 1 ||
        network.MessageStart() != MessageStartChars{0xcf, 0x07, 0x7c, 0x45} ||
        network.GetDefaultPort() != 28755 ||
        network.DNSSeeds() != std::vector<std::string>{"node1.virtualcoin.ca", "node2.virtualcoin.ca"} ||
        c.virtualcoinTreasuryCommitment != virtualcoin_launch::kCommitment ||
        c.hashGenesisBlock != uint256{"842f63d32a5d81b244b70decac4e16f02c916d04d18be9ffe73e26b8b6b166f0"} ||
        !c.launch_ids || c.launch_payee.size() != 66 || (*c.launch_ids)[0] != c.hashGenesisBlock ||
        (*c.launch_ids)[8] != uint256{"efa9beea83f7797e684178f71cd79fc65708f880b067f013189f5eda96294f46"} ||
        !g_wallet_init_interface.HasWalletSupport()) {
        return InitError(Untranslated("@MARKER@ requires the pinned main chain and payment policy"));
    }

    // Default HTTP binds to loopback. When explicitly set, require both
    // settings to name only IPv4 loopback. Retain per-user cookie auth.
    const auto binds = args.GetArgs("-rpcbind");
    const auto allow = args.GetArgs("-rpcallowip");
    const std::vector<std::string> loopback{"127.0.0.1"};
    if ((!binds.empty() || !allow.empty()) && (binds != loopback || allow != loopback)) {
        return InitError(Untranslated("VC471 requires localhost-only RPC"));
    }
    if (args.GetBoolArg("-rest", false) || args.GetBoolArg("-walletcrosschain", false) ||
        args.GetArg("-prune", "0") != "0" || args.GetArg("-assumevalid", "0") != "0") {
        return InitError(Untranslated("VC471 requires full main-chain validation with REST disabled"));
    }
    for (const auto* key : {"-rpcuser", "-rpcpassword", "-rpcauth", "-rpccookiefile", "-rpccookieperms",
                            "-ipcbind", "-signer", "-signet", "-test", "-mocktime", "-checkpoints",
                            "-testactivationheight", "-auxpowactivationheight", "-vbparams"}) {
        if (args.IsArgSet(key)) return InitError(Untranslated(strprintf("Unsupported VC471 option: %s", key)));
    }

    const bool active = args.GetBoolArg("-networkactive", true);
    const auto rpc = args.GetIntArg("-rpcport", 28754);
    const bool pair = rpc == 29454 || rpc == 29455;
    if (active && !pair) {
        // Full P2P, normal peer discovery and manual -addnode connections.
        // A seed server can disable the wallet while keeping validation and mining.
        if (!args.GetBoolArg("-disablewallet", false) && !args.GetBoolArg("-walletbroadcast", true)) {
            return InitError(Untranslated("Use wallet broadcasting for public wallets or disable the wallet"));
        }
        return true;
    }

    // Dedicated acceptance profiles. Disabled P2P and the reserved Linux pair
    // ports never implicitly fall through to public-node operation.
    if (args.GetBoolArg("-disablewallet", true) || !args.IsArgNegated("-wallet") ||
        !args.GetArgs("-wallet").empty() || args.GetBoolArg("-walletbroadcast", true) ||
        !args.IsArgNegated("-conf") || !args.IsArgNegated("-settings") ||
        !args.GetPathArg("-datadir").is_absolute() || !args.GetBoolArg("-server", false) ||
        args.GetBoolArg("-dnsseed", true) || args.GetBoolArg("-fixedseeds", true) ||
        args.GetBoolArg("-discover", true) || args.GetBoolArg("-listenonion", true) ||
        args.GetBoolArg("-dns", true) || args.GetBoolArg("-daemon", false) ||
        args.GetBoolArg("-natpmp", false) || args.GetBoolArg("-i2pacceptincoming", false) ||
        args.GetBoolArg("-daemonwait", false) || binds != loopback || allow != loopback ||
        args.GetArg("-assumevalid", "") != "0" || args.GetArg("-prune", "") != "0" ||
        args.GetArg("-checklevel", "") != "4" || args.GetArg("-checkblocks", "") != "0" ||
        (args.IsArgSet("-loadblock") && (args.GetArgs("-loadblock").size() != 1 ||
                                         !args.GetPathArg("-loadblock").is_absolute()))) {
        return InitError(Untranslated("VC471 requires a complete isolated test profile"));
    }
    for (const auto* key : {"-port", "-addnode", "-seednode", "-whitebind", "-whitelist", "-proxy",
                            "-onion", "-i2psam", "-externalip", "-walletdir", "-blocksdir",
                            "-walletnotify", "-blocknotify", "-alertnotify", "-pid"}) {
        if (args.IsArgSet(key)) return InitError(Untranslated("Unexpected isolated test option"));
    }
    const auto peers = args.GetArgs("-connect");
    if (!active) {
        if (args.GetBoolArg("-listen", true) || args.IsArgSet("-bind") ||
            peers != std::vector<std::string>{"0"} || rpc != 28754) {
            return InitError(Untranslated("VC471 offline test requires peer networking disabled"));
        }
        return true;
    }
#ifdef __linux__
    const bool serve = rpc == 29454 && args.GetBoolArg("-listen", false) &&
        args.GetArgs("-bind") == std::vector<std::string>{"127.0.0.1:29444"} &&
        peers == std::vector<std::string>{"0"} && args.IsArgSet("-loadblock");
    const bool follow = rpc == 29455 && !args.GetBoolArg("-listen", true) &&
        !args.IsArgSet("-bind") && !args.IsArgSet("-loadblock") &&
        peers == std::vector<std::string>{"127.0.0.1:29444"};
    if (!args.IsArgSet("-networkactive") || (!serve && !follow) ||
        args.GetArgs("-onlynet") != std::vector<std::string>{"ipv4"} ||
        args.GetBoolArg("-natpmp", true) || args.GetBoolArg("-i2pacceptincoming", true)) {
        return InitError(Untranslated("VC471 requires an isolated loopback pair profile"));
    }
    struct ifaddrs* all{nullptr};
    if (::getifaddrs(&all) != 0) return InitError(Untranslated("Cannot verify local interfaces"));
    bool up_loopback{false}, other_up{false};
    for (auto* entry = all; entry; entry = entry->ifa_next) {
        if (!(entry->ifa_flags & IFF_UP)) continue;
        if (entry->ifa_flags & IFF_LOOPBACK) up_loopback = true;
        else other_up = true;
    }
    ::freeifaddrs(all);
    if (!up_loopback || other_up) return InitError(Untranslated("Only loopback may be up"));
    return true;
#else
    return InitError(Untranslated("VC471 peer test requires Linux isolation"));
#endif
}

'''

_POLICY = r'''static std::string VC471Profile(const ArgsManager& args)
{
    if (!args.GetBoolArg("-networkactive", true)) return "offline";
    const auto port = args.GetIntArg("-rpcport", 28754);
    return port == 29454 || port == 29455 ? "pair" : "public";
}

static RPCHelpMan getvc471policy()
{
    return RPCHelpMan{
        "getvc471policy",
        "Return the running node's immutable main-chain parameters and startup profile.\n",
        {},
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR, "chain", "Active chain"},
            {RPCResult::Type::BOOL, "monetary_policy", "Scheduled rewards enabled"},
            {RPCResult::Type::BOOL, "treasury_test", "Test-only treasury rules enabled"},
            {RPCResult::Type::STR_HEX, "launch_tip", "Pinned block at height 8"},
            {RPCResult::Type::STR_HEX, "genesis", "Genesis block ID"},
            {RPCResult::Type::NUM, "pq_height", "Post-quantum rules activation height"},
            {RPCResult::Type::NUM, "p2p_port", "Default peer port"},
            {RPCResult::Type::ARR, "seeds", "Built-in DNS seeds", {{RPCResult::Type::STR, "", "DNS name"}}},
            {RPCResult::Type::STR_HEX, "treasury_commitment", "Witness program of the scheduled destination"},
            {RPCResult::Type::STR, "profile", "Startup profile (public, offline or pair)"},
        }},
        RPCExamples{HelpExampleCli("getvc471policy", "")},
        [](const RPCHelpMan&, const JSONRPCRequest& request) -> UniValue
        {
            const auto& network = EnsureAnyChainman(request.context).GetParams();
            const auto& c = network.GetConsensus();
            if (!c.launch_ids || !c.virtualcoinTreasuryCommitment) {
                throw JSONRPCError(RPC_INTERNAL_ERROR, "Incomplete main-chain policy");
            }
            UniValue seeds(UniValue::VARR);
            for (const auto& host : network.DNSSeeds()) seeds.push_back(host);
            UniValue result(UniValue::VOBJ);
            result.pushKV("chain", network.GetChainTypeString());
            result.pushKV("monetary_policy", c.fVirtualCoinMonetaryPolicy);
            result.pushKV("treasury_test", c.fVirtualCoinTreasuryTest);
            result.pushKV("launch_tip", (*c.launch_ids)[8].GetHex());
            result.pushKV("genesis", c.hashGenesisBlock.GetHex());
            result.pushKV("pq_height", c.PQActivationHeight());
            result.pushKV("p2p_port", int{network.GetDefaultPort()});
            result.pushKV("seeds", std::move(seeds));
            result.pushKV("treasury_commitment", HexStr(*c.virtualcoinTreasuryCommitment));
            result.pushKV("profile", VC471Profile(EnsureAnyArgsman(request.context)));
            return result;
        },
    };
}

'''

_PARAMETERS = r'''static bool VC471FileStem(const std::string& name, bool backup)
{
    auto alpha = [](char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); };
    if (name.empty() || name.size() > (backup ? 80U : 32U) || (!backup && !alpha(name[0]))) return false;
    std::string upper;
    for (char c : name) {
        if (!alpha(c) && !(c >= '0' && c <= '9') && !(backup && (c == '-' || c == '_'))) return false;
        upper.push_back(c >= 'a' && c <= 'z' ? char(c - 'a' + 'A') : c);
    }
    if (!backup && (upper == "WALLETS" || upper == "CHAINSTATE" || upper == "BLOCKS" ||
                    upper == "INDEXES" || upper == "EXPORT" || upper == "REGTEST" ||
                    (upper == "VC471PROBE" && name != "VC471Probe"))) return false;
    if (upper == "AUX" || upper == "PRN" || upper == "CON" || upper == "NUL") return false;
    if (upper.size() == 4 && (upper.starts_with("COM") || upper.starts_with("LPT")) &&
        upper[3] >= '0' && upper[3] <= '9') return false;
    return true;
}

static bool VC471FreshExport(const std::string& value)
{
    if (value.empty() || value.find('\0') != std::string::npos) return false;
    const auto path = fs::u8path(value);
    const auto name = path.filename().utf8string();
    if (!name.ends_with(".dat") || !VC471FileStem(name.substr(0, name.size() - 4), true)) return false;
    const auto parent = gArgs.GetDataDirNet() / "export";
    if (!path.is_absolute() || path.parent_path() != parent || path != parent / path.filename()) return false;
    std::error_code ec;
    if (!std::filesystem::is_directory(std::filesystem::symlink_status(parent, ec)) || ec) return false;
    if (std::filesystem::canonical(parent, ec) != parent || ec) return false;
    const auto status = std::filesystem::symlink_status(path, ec);
    return status.type() == std::filesystem::file_type::not_found &&
           (!ec || ec == std::errc::no_such_file_or_directory);
}

static bool VC471BackupFile(const std::string& value)
{
    if (value.empty() || value.find('\0') != std::string::npos) return false;
    const auto path = fs::u8path(value);
    const auto name = path.filename().utf8string();
    if (!path.is_absolute() || name.size() <= 4 || !ToLower(name).ends_with(".dat") ||
        name.find(':') != std::string::npos) return false;
    std::error_code ec;
    return std::filesystem::is_regular_file(std::filesystem::symlink_status(path, ec)) && !ec &&
           std::filesystem::canonical(path, ec) == path && !ec;
}

// Apply profile checks before converting named parameters. Keep the blank
// no-key probe exclusive to acceptance testing. Live creation is encrypted.
static bool VC471Parameters(const std::string& method, const UniValue& params)
{
    static const std::set<std::string> public_only{
@PUBLIC@    };
    const auto profile = VC471Profile(gArgs);
    if (profile != "public" && public_only.contains(method)) return false;
    auto count = [&](unsigned n) { return params.isArray() && params.size() == n; };
    auto secret = [](const UniValue& arg) {
        if (!arg.isStr()) return false;
        const auto& text = arg.get_str();
        return text.size() >= 20 && text.size() <= 512 && text.front() != ' ' && text.back() != ' ' &&
               std::all_of(text.begin(), text.end(), [](unsigned char c){return c >= 32 && c <= 126;});
    };
    if (method == "restorewallet") {
        return count(2) && params[0].isStr() && params[0].get_str() != "VC471Probe" &&
               VC471FileStem(params[0].get_str(), false) && params[1].isStr() &&
               VC471BackupFile(params[1].get_str());
    }
    if (method == "createwallet" || method == "loadwallet" || method == "unloadwallet") {
        if (profile == "pair" || !params.isArray() || params.size() == 0 ||
            !params[0].isStr() || !VC471FileStem(params[0].get_str(), false)) return false;
        if (params[0].get_str() == "VC471Probe" && profile != "offline") return false;
        if (method != "createwallet") return count(1);
        if (params[0].get_str() == "VC471Probe") return count(3) && params[1].isTrue() && params[2].isTrue();
        // The CLI also accepts explicit default avoid_reuse and descriptors flags.
        const bool encrypted = count(4) || (count(6) && params[4].isFalse() && params[5].isTrue());
        return encrypted && params[1].isFalse() && params[2].isFalse() && secret(params[3]);
    }
    if (method == "walletpassphrase") {
        if (!count(2) || !secret(params[0]) || !params[1].isNum()) return false;
        const auto& timeout = params[1].getValStr();
        for (int n = 1; n <= 120; ++n) if (timeout == std::to_string(n)) return true;
        return false;
    }
    if (method == "walletlock") return count(0);
    if (method == "getnewaddress") return count(3) && params[0].isStr() && params[0].get_str().size() <= 80 &&
        params[1].isStr() && params[1].get_str() == "bech32pq" &&
        params[2].isStr() && params[2].get_str() == "ml-dsa-44";
    if (method == "backupwallet") return count(1) && params[0].isStr() && VC471FreshExport(params[0].get_str());
    return true;
}

'''


def _between(source, begin, end, fragment):
    if source.count(begin) != 1 or source.count(end) != 1:
        raise ValueError("The expected VC471 native section was not found.")
    start = source.index(begin)
    return source[:start] + fragment + source[source.index(end, start):]


def overlay(get):
    """Return only changed source files. Refuse other revisions or partial inputs."""
    sources = {}
    for path, digest in BEFORE.items():
        data = get(path)
        if sha256(data).hexdigest() != digest:
            raise ValueError("Unexpected Step 11 source for " + path)
        sources[path] = data.decode("utf-8")

    init = sources["src/init.cpp"]
    init = init.replace("#include <kernel/checks.h>",
                        "#include <kernel/checks.h>\n#include <kernel/virtualcoin_payee.h>")
    init = _between(init, "// Step 11 uses", "bool AppInitParameterInteraction(",
                    _GUARD.replace("@MARKER@", MARKER.decode("ascii")))
    init = init.replace("CheckVC471Candidate(", "CheckVC471Mainnet(").replace(
        "Enforce the offline wallet profile", "Enforce the main-chain and RPC profile")
    init = _between(init, "    const std::set<std::string> expected_methods{",
                    "    if (std::set<std::string>(registered.begin()", '''
    std::set<std::string> expected_methods{
''' + _names(_CORE) + '''    };
    if (!args.GetBoolArg("-disablewallet", false)) {
        expected_methods.insert({
''' + _names(_WALLET) + '''        });
    }
''').replace("unexpected Step 11 RPC table", "unexpected VC471 RPC table")
    rpc = sources["src/rpc/server.cpp"]
    rpc = rpc.replace("#include <sync.h>", "#include <sync.h>\n#include <util/fs.h>")
    rpc = rpc.replace("#include <memory>", "#include <filesystem>\n#include <memory>")
    rpc = rpc.replace("static const CRPCCommand vRPCCommands[]{",
                      _POLICY + 'static const CRPCCommand vRPCCommands[]{\n    {"control", &getvc471policy},')
    rpc = _between(rpc, "    // Step 11 is an isolated", "    if (allowed.count(name)", '''
    // All profiles verify the linked groups at startup. Dispatch checks
    // below keep the offline and pair profiles isolated.
    static const std::set<std::string> allowed{
''' + _names(RPC_METHODS) + '''    };
''')
    rpc = _between(rpc, "// Only an empty descriptor", "UniValue CRPCTable::execute(",
                   _PARAMETERS.replace("@PUBLIC@", _names(_PUBLIC_ONLY)))
    rpc = rpc.replace("VC471ProbeParameters(", "VC471Parameters(").replace(
        "Step 11 permits only the blank VC471Probe wallet", "Unsupported VC471 profile or wallet parameters")
    return {"src/init.cpp": init.encode("utf-8"), "src/rpc/server.cpp": rpc.encode("utf-8")}
