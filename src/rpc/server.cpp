// Copyright (c) 2010 Satoshi Nakamoto
// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <virtualcoin-build-config.h> // IWYU pragma: keep

#include <rpc/server.h>

#include <common/args.h>
#include <common/system.h>
#include <logging.h>
#include <node/context.h>
#include <node/kernel_notifications.h>
#include <rpc/server_util.h>
#include <rpc/util.h>
#include <sync.h>
#include <util/fs.h>
#include <util/signalinterrupt.h>
#include <util/strencodings.h>
#include <util/string.h>
#include <util/time.h>
#include <validation.h>

#include <algorithm>
#include <cassert>
#include <chrono>
#include <filesystem>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <unordered_map>

using util::SplitString;

static GlobalMutex g_rpc_warmup_mutex;
static std::atomic<bool> g_rpc_running{false};
static bool fRPCInWarmup GUARDED_BY(g_rpc_warmup_mutex) = true;
static std::string rpcWarmupStatus GUARDED_BY(g_rpc_warmup_mutex) = "RPC server started";
static bool ExecuteCommand(const CRPCCommand& command, const JSONRPCRequest& request, UniValue& result, bool last_handler);

struct RPCCommandExecutionInfo
{
    std::string method;
    SteadyClock::time_point start;
};

struct RPCServerInfo
{
    Mutex mutex;
    std::list<RPCCommandExecutionInfo> active_commands GUARDED_BY(mutex);
};

static RPCServerInfo g_rpc_server_info;

struct RPCCommandExecution
{
    std::list<RPCCommandExecutionInfo>::iterator it;
    explicit RPCCommandExecution(const std::string& method)
    {
        LOCK(g_rpc_server_info.mutex);
        it = g_rpc_server_info.active_commands.insert(g_rpc_server_info.active_commands.end(), {method, SteadyClock::now()});
    }
    ~RPCCommandExecution()
    {
        LOCK(g_rpc_server_info.mutex);
        g_rpc_server_info.active_commands.erase(it);
    }
};

std::string CRPCTable::help(const std::string& strCommand, const JSONRPCRequest& helpreq) const
{
    std::string strRet;
    std::string category;
    std::set<intptr_t> setDone;
    std::vector<std::pair<std::string, const CRPCCommand*> > vCommands;
    vCommands.reserve(mapCommands.size());

    for (const auto& entry : mapCommands)
        vCommands.emplace_back(entry.second.front()->category + entry.first, entry.second.front());
    std::ranges::sort(vCommands);

    JSONRPCRequest jreq = helpreq;
    jreq.mode = JSONRPCRequest::GET_HELP;
    jreq.params = UniValue();

    for (const auto& [_, pcmd] : vCommands) {
        std::string strMethod = pcmd->name;
        if ((strCommand != "" || pcmd->category == "hidden") && strMethod != strCommand)
            continue;
        jreq.strMethod = strMethod;
        try
        {
            UniValue unused_result;
            if (setDone.insert(pcmd->unique_id).second)
                pcmd->actor(jreq, unused_result, /*last_handler=*/true);
        } catch (const HelpResult& e) {
            std::string strHelp{e.what()};
            if (strCommand == "")
            {
                if (strHelp.find('\n') != std::string::npos)
                    strHelp = strHelp.substr(0, strHelp.find('\n'));

                if (category != pcmd->category)
                {
                    if (!category.empty())
                        strRet += "\n";
                    category = pcmd->category;
                    strRet += "== " + Capitalize(category) + " ==\n";
                }
            }
            strRet += strHelp + "\n";
        }
    }
    if (strRet == "")
        strRet = strprintf("help: unknown command: %s\n", strCommand);
    strRet = strRet.substr(0,strRet.size()-1);
    return strRet;
}

static RPCHelpMan help()
{
    return RPCHelpMan{
        "help",
        "List all commands, or get help for a specified command.\n",
                {
                    {"command", RPCArg::Type::STR, RPCArg::DefaultHint{"all commands"}, "The command to get help on"},
                },
                {
                    RPCResult{RPCResult::Type::STR, "", "The help text"},
                    RPCResult{RPCResult::Type::ANY, "", ""},
                },
                RPCExamples{""},
        [&](const RPCHelpMan& self, const JSONRPCRequest& jsonRequest) -> UniValue
{
    std::string strCommand;
    if (jsonRequest.params.size() > 0) {
        strCommand = jsonRequest.params[0].get_str();
    }
    if (strCommand == "dump_all_command_conversions") {
        // Used for testing only, undocumented
        return tableRPC.dumpArgMap(jsonRequest);
    }

    return tableRPC.help(strCommand, jsonRequest);
},
    };
}

static RPCHelpMan stop()
{
    static const std::string RESULT{CLIENT_NAME " stopping"};
    return RPCHelpMan{
        "stop",
    // Also accept the hidden 'wait' integer argument (milliseconds)
    // For instance, 'stop 1000' makes the call wait 1 second before returning
    // to the client (intended for testing)
        "Request a graceful shutdown of " CLIENT_NAME ".",
                {
                    {"wait", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "how long to wait in ms", RPCArgOptions{.hidden=true}},
                },
                RPCResult{RPCResult::Type::STR, "", "A string with the content '" + RESULT + "'"},
                RPCExamples{""},
        [&](const RPCHelpMan& self, const JSONRPCRequest& jsonRequest) -> UniValue
{
    // Event loop will exit after current HTTP requests have been handled, so
    // this reply will get back to the client.
    CHECK_NONFATAL((CHECK_NONFATAL(EnsureAnyNodeContext(jsonRequest.context).shutdown_request))());
    if (jsonRequest.params[0].isNum()) {
        UninterruptibleSleep(std::chrono::milliseconds{jsonRequest.params[0].getInt<int>()});
    }
    return RESULT;
},
    };
}

static RPCHelpMan uptime()
{
    return RPCHelpMan{
        "uptime",
        "Returns the total uptime of the server.\n",
                            {},
                            RPCResult{
                                RPCResult::Type::NUM, "", "The number of seconds that the server has been running"
                            },
                RPCExamples{
                    HelpExampleCli("uptime", "")
                + HelpExampleRpc("uptime", "")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    return GetTime() - GetStartupTime();
}
    };
}

static RPCHelpMan getrpcinfo()
{
    return RPCHelpMan{
        "getrpcinfo",
        "Returns details of the RPC server.\n",
                {},
                RPCResult{
                    RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::ARR, "active_commands", "All active commands",
                        {
                            {RPCResult::Type::OBJ, "", "Information about an active command",
                            {
                                 {RPCResult::Type::STR, "method", "The name of the RPC command"},
                                 {RPCResult::Type::NUM, "duration", "The running time in microseconds"},
                            }},
                        }},
                        {RPCResult::Type::STR, "logpath", "The complete file path to the debug log"},
                    }
                },
                RPCExamples{
                    HelpExampleCli("getrpcinfo", "")
                + HelpExampleRpc("getrpcinfo", "")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    LOCK(g_rpc_server_info.mutex);
    UniValue active_commands(UniValue::VARR);
    for (const RPCCommandExecutionInfo& info : g_rpc_server_info.active_commands) {
        UniValue entry(UniValue::VOBJ);
        entry.pushKV("method", info.method);
        entry.pushKV("duration", int64_t{Ticks<std::chrono::microseconds>(SteadyClock::now() - info.start)});
        active_commands.push_back(std::move(entry));
    }

    UniValue result(UniValue::VOBJ);
    result.pushKV("active_commands", std::move(active_commands));

    const std::string path = LogInstance().m_file_path.utf8string();
    UniValue log_path(UniValue::VSTR, path);
    result.pushKV("logpath", std::move(log_path));

    return result;
}
    };
}

static std::string VC471Profile(const ArgsManager& args)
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

static const CRPCCommand vRPCCommands[]{
    {"control", &getvc471policy},
    /* Overall control/query calls */
    {"control", &getrpcinfo},
    {"control", &help},
    {"control", &stop},
    {"control", &uptime},
};

CRPCTable::CRPCTable()
{
    for (const auto& c : vRPCCommands) {
        appendCommand(c.name, &c);
    }
}

void CRPCTable::appendCommand(const std::string& name, const CRPCCommand* pcmd)
{
    CHECK_NONFATAL(!IsRPCRunning()); // Only add commands before rpc is running


    // All profiles verify the linked groups at startup. Dispatch checks
    // below keep the offline and pair profiles isolated.
    static const std::set<std::string> allowed{
        "getbestblockhash", "getblock", "getblockchaininfo", "getblockcount",
        "getblockhash", "getchaintips", "getnetworkinfo", "getpeerinfo",
        "getrawmempool", "validateaddress", "verifychain", "help",
        "stop", "getvc471policy", "getmininginfo", "getnetworkhashps",
        "gettxout", "getmempoolinfo", "getaddednodeinfo", "getblockheader",
        "estimatesmartfee", "getblocktemplate", "submitblock", "generatetoaddress",
        "decodepsbt", "finalizepsbt", "decoderawtransaction", "testmempoolaccept",
        "sendrawtransaction", "listwallets", "listwalletdir", "getwalletinfo",
        "createwallet", "loadwallet", "unloadwallet", "walletpassphrase",
        "walletlock", "getnewaddress", "getaddressinfo", "backupwallet",
        "getbalances", "listtransactions", "listunspent", "gettransaction",
        "restorewallet", "walletcreatefundedpsbt", "walletprocesspsbt", "sendtoaddress",
    };
    if (allowed.count(name) == 0) return;
    mapCommands[name].push_back(pcmd);
}

bool CRPCTable::removeCommand(const std::string& name, const CRPCCommand* pcmd)
{
    auto it = mapCommands.find(name);
    if (it != mapCommands.end()) {
        auto new_end = std::remove(it->second.begin(), it->second.end(), pcmd);
        if (it->second.end() != new_end) {
            it->second.erase(new_end, it->second.end());
            return true;
        }
    }
    return false;
}

void StartRPC()
{
    LogDebug(BCLog::RPC, "Starting RPC\n");
    g_rpc_running = true;
}

void InterruptRPC()
{
    static std::once_flag g_rpc_interrupt_flag;
    // This function could be called twice if the GUI has been started with -server=1.
    std::call_once(g_rpc_interrupt_flag, []() {
        LogDebug(BCLog::RPC, "Interrupting RPC\n");
        // Interrupt e.g. running longpolls
        g_rpc_running = false;
    });
}

void StopRPC()
{
    static std::once_flag g_rpc_stop_flag;
    // This function could be called twice if the GUI has been started with -server=1.
    assert(!g_rpc_running);
    std::call_once(g_rpc_stop_flag, [&]() {
        LogDebug(BCLog::RPC, "Stopping RPC\n");
        DeleteAuthCookie();
        LogDebug(BCLog::RPC, "RPC stopped.\n");
    });
}

bool IsRPCRunning()
{
    return g_rpc_running;
}

void RpcInterruptionPoint()
{
    if (!IsRPCRunning()) throw JSONRPCError(RPC_CLIENT_NOT_CONNECTED, "Shutting down");
}

void SetRPCWarmupStatus(const std::string& newStatus)
{
    LOCK(g_rpc_warmup_mutex);
    rpcWarmupStatus = newStatus;
}

void SetRPCWarmupStarting()
{
    LOCK(g_rpc_warmup_mutex);
    fRPCInWarmup = true;
}

void SetRPCWarmupFinished()
{
    LOCK(g_rpc_warmup_mutex);
    assert(fRPCInWarmup);
    fRPCInWarmup = false;
}

bool RPCIsInWarmup(std::string *outStatus)
{
    LOCK(g_rpc_warmup_mutex);
    if (outStatus)
        *outStatus = rpcWarmupStatus;
    return fRPCInWarmup;
}

bool IsDeprecatedRPCEnabled(const std::string& method)
{
    const std::vector<std::string> enabled_methods = gArgs.GetArgs("-deprecatedrpc");

    return find(enabled_methods.begin(), enabled_methods.end(), method) != enabled_methods.end();
}

UniValue JSONRPCExec(const JSONRPCRequest& jreq, bool catch_errors)
{
    UniValue result;
    if (catch_errors) {
        try {
            result = tableRPC.execute(jreq);
        } catch (UniValue& e) {
            return JSONRPCReplyObj(NullUniValue, std::move(e), jreq.id, jreq.m_json_version);
        } catch (const std::exception& e) {
            return JSONRPCReplyObj(NullUniValue, JSONRPCError(RPC_MISC_ERROR, e.what()), jreq.id, jreq.m_json_version);
        }
    } else {
        result = tableRPC.execute(jreq);
    }

    return JSONRPCReplyObj(std::move(result), NullUniValue, jreq.id, jreq.m_json_version);
}

/**
 * Process named arguments into a vector of positional arguments, based on the
 * passed-in specification for the RPC call's arguments.
 */
static inline JSONRPCRequest transformNamedArguments(const JSONRPCRequest& in, const std::vector<std::pair<std::string, bool>>& argNames)
{
    JSONRPCRequest out = in;
    out.params = UniValue(UniValue::VARR);
    // Build a map of parameters, and remove ones that have been processed, so that we can throw a focused error if
    // there is an unknown one.
    const std::vector<std::string>& keys = in.params.getKeys();
    const std::vector<UniValue>& values = in.params.getValues();
    std::unordered_map<std::string, const UniValue*> argsIn;
    for (size_t i=0; i<keys.size(); ++i) {
        auto [_, inserted] = argsIn.emplace(keys[i], &values[i]);
        if (!inserted) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Parameter " + keys[i] + " specified multiple times");
        }
    }
    // Process expected parameters. If any parameters were left unspecified in
    // the request before a parameter that was specified, null values need to be
    // inserted at the unspecified parameter positions, and the "hole" variable
    // below tracks the number of null values that need to be inserted.
    // The "initial_hole_size" variable stores the size of the initial hole,
    // i.e. how many initial positional arguments were left unspecified. This is
    // used after the for-loop to add initial positional arguments from the
    // "args" parameter, if present.
    int hole = 0;
    int initial_hole_size = 0;
    const std::string* initial_param = nullptr;
    UniValue options{UniValue::VOBJ};
    for (const auto& [argNamePattern, named_only]: argNames) {
        std::vector<std::string> vargNames = SplitString(argNamePattern, '|');
        auto fr = argsIn.end();
        for (const std::string & argName : vargNames) {
            fr = argsIn.find(argName);
            if (fr != argsIn.end()) {
                break;
            }
        }

        // Handle named-only parameters by pushing them into a temporary options
        // object, and then pushing the accumulated options as the next
        // positional argument.
        if (named_only) {
            if (fr != argsIn.end()) {
                if (options.exists(fr->first)) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Parameter " + fr->first + " specified multiple times");
                }
                options.pushKVEnd(fr->first, *fr->second);
                argsIn.erase(fr);
            }
            continue;
        }

        if (!options.empty() || fr != argsIn.end()) {
            for (int i = 0; i < hole; ++i) {
                // Fill hole between specified parameters with JSON nulls,
                // but not at the end (for backwards compatibility with calls
                // that act based on number of specified parameters).
                out.params.push_back(UniValue());
            }
            hole = 0;
            if (!initial_param) initial_param = &argNamePattern;
        } else {
            hole += 1;
            if (out.params.empty()) initial_hole_size = hole;
        }

        // If named input parameter "fr" is present, push it onto out.params. If
        // options are present, push them onto out.params. If both are present,
        // throw an error.
        if (fr != argsIn.end()) {
            if (!options.empty()) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Parameter " + fr->first + " conflicts with parameter " + options.getKeys().front());
            }
            out.params.push_back(*fr->second);
            argsIn.erase(fr);
        }
        if (!options.empty()) {
            out.params.push_back(std::move(options));
            options = UniValue{UniValue::VOBJ};
        }
    }
    // If leftover "args" param was found, use it as a source of positional
    // arguments and add named arguments after. This is a convenience for
    // clients that want to pass a combination of named and positional
    // arguments as described in doc/JSON-RPC-interface.md#parameter-passing
    auto positional_args{argsIn.extract("args")};
    if (positional_args && positional_args.mapped()->isArray()) {
        if (initial_hole_size < (int)positional_args.mapped()->size() && initial_param) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Parameter " + *initial_param + " specified twice both as positional and named argument");
        }
        // Assign positional_args to out.params and append named_args after.
        UniValue named_args{std::move(out.params)};
        out.params = *positional_args.mapped();
        for (size_t i{out.params.size()}; i < named_args.size(); ++i) {
            out.params.push_back(named_args[i]);
        }
    }
    // If there are still arguments in the argsIn map, this is an error.
    if (!argsIn.empty()) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Unknown named parameter " + argsIn.begin()->first);
    }
    // Return request with named arguments transformed to positional arguments
    return out;
}

static bool ExecuteCommands(const std::vector<const CRPCCommand*>& commands, const JSONRPCRequest& request, UniValue& result)
{
    for (const auto& command : commands) {
        if (ExecuteCommand(*command, request, result, &command == &commands.back())) {
            return true;
        }
    }
    return false;
}

static bool VC471FileStem(const std::string& name, bool backup)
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
        "getblocktemplate", "submitblock", "generatetoaddress", "sendrawtransaction",
        "testmempoolaccept", "walletcreatefundedpsbt", "walletprocesspsbt", "finalizepsbt",
        "sendtoaddress", "restorewallet",
    };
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

UniValue CRPCTable::execute(const JSONRPCRequest &request) const
{
    // Return immediately if in warmup
    {
        LOCK(g_rpc_warmup_mutex);
        if (fRPCInWarmup)
            throw JSONRPCError(RPC_IN_WARMUP, rpcWarmupStatus);
    }

    if (!VC471Parameters(request.strMethod, request.params)) {
        throw JSONRPCError(RPC_INVALID_PARAMS, "Unsupported VC471 profile or wallet parameters");
    }

    // Find method
    auto it = mapCommands.find(request.strMethod);
    if (it != mapCommands.end()) {
        UniValue result;
        if (ExecuteCommands(it->second, request, result)) {
            return result;
        }
    }
    throw JSONRPCError(RPC_METHOD_NOT_FOUND, "Method not found");
}

static bool ExecuteCommand(const CRPCCommand& command, const JSONRPCRequest& request, UniValue& result, bool last_handler)
{
    try {
        RPCCommandExecution execution(request.strMethod);
        // Execute, convert arguments to array if necessary
        if (request.params.isObject()) {
            return command.actor(transformNamedArguments(request, command.argNames), result, last_handler);
        } else {
            return command.actor(request, result, last_handler);
        }
    } catch (const UniValue::type_error& e) {
        throw JSONRPCError(RPC_TYPE_ERROR, e.what());
    } catch (const std::exception& e) {
        throw JSONRPCError(RPC_MISC_ERROR, e.what());
    }
}

std::vector<std::string> CRPCTable::listCommands() const
{
    std::vector<std::string> commandList;
    commandList.reserve(mapCommands.size());
    for (const auto& i : mapCommands) commandList.emplace_back(i.first);
    return commandList;
}

UniValue CRPCTable::dumpArgMap(const JSONRPCRequest& args_request) const
{
    JSONRPCRequest request = args_request;
    request.mode = JSONRPCRequest::GET_ARGS;

    UniValue ret{UniValue::VARR};
    for (const auto& cmd : mapCommands) {
        UniValue result;
        if (ExecuteCommands(cmd.second, request, result)) {
            for (const auto& values : result.getValues()) {
                ret.push_back(values);
            }
        }
    }
    return ret;
}

CRPCTable tableRPC;
