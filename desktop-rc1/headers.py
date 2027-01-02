"""C++ headers for the isolated, locally reviewed candidate only."""
import json, hashlib
import fixture as f
from review import need, SLOTS, sha
def octets(value):
    data = bytes.fromhex(value)
    return ",\n        ".join(", ".join("0x%02x"%b for b in data[i:i+16]) for i in range(0, len(data), 16))


def render(policy, keys, treasury, mining, slots):
    f.require(len(keys) == 5 and list(keys) == sorted(set(keys)) and all(
        len(k) == 1313 and k[0] == 9 and any(k[1:]) for k in keys), "Five distinct sorted ML-DSA-44 public keys required")
    witness = b"\x53" + b"".join(b"\x4d\x21\x05" + k for k in keys) + b"\x55\xae"
    f.require(treasury == "5140" + hashlib.sha512(witness).hexdigest()
              and treasury != policy["payout_script"], "Treasury script mismatch")
    for k in keys:
        single = "5140" + hashlib.sha512(b"\x4d\x21\x05" + k + b"\xac").hexdigest()
        f.require(single != policy["payout_script"], "Custody key reused for mining")
    need(set(slots)==set(SLOTS) and len(slots)==5, "Unexpected slot labels.")
    need(len(mining)==1313 and mining[0]==9 and any(mining[1:]) and mining not in keys
         and "5140"+hashlib.sha512(b"\x4d\x21\x05"+mining+b"\xac").hexdigest()==policy["payout_script"],
         "The sixth tagged public key differs from the payout script.")
    contents = ",\n".join("    {{ // "+slot+"\n        " + octets(k.hex()) + "\n    }}"
                           for slot,k in zip(slots,keys,strict=True))
    return ("""// VirtualCoin 4.71. Candidate public keys and payment rules. Signed enrollment and release approval pending.
#ifndef VIRTUALCOIN_PAYEE_H
#define VIRTUALCOIN_PAYEE_H
#include <consensus/params.h>
#include <crypto/sha512.h>
#include <kernel/messagestartchars.h>
#include <pq/pq_scheme.h>
#include <pubkey.h>
#include <script/solver.h>
#include <array>
#include <stdexcept>
#include <string_view>
#include <vector>
namespace virtualcoin_launch {
inline constexpr std::string_view kDecision{""" + json.dumps(policy["consensus_sha256"]) + """};
inline constexpr std::array<unsigned char, 1313> kMining{{
        """ + octets(mining.hex()) + """
}};
inline constexpr std::array<std::array<unsigned char, 1313>, 5> kCustodians{{
""" + contents + """
}};
inline constexpr std::array<unsigned char, 64> kCommitment{
        """ + octets(treasury[4:]) + """
};
inline void SetPayee(Consensus::Params& p, const MessageStartChars& network)
{
    const MessageStartChars expected{"""+octets(policy["magic"])+"""};
    if (network != expected || p.hashGenesisBlock != uint256{"""+json.dumps(policy["genesis"])+"""} ||
        p.PQActivationHeight() > 1 || p.fVirtualCoinTreasuryTest || p.fVirtualCoinMonetaryPolicy) {
        throw std::runtime_error("Launch network, policy or witness activation mismatch");
    }
    std::vector<CPubKey> keys;
    for (const auto& raw : kCustodians) {
        const CPubKey key(raw.begin(), raw.end());
        if (raw.front() != pq::kSchemePrefixMLDSA44 || key.size() != raw.size() ||
            !key.IsFullyValid() || (!keys.empty() && !(keys.back() < key))) {
            throw std::runtime_error("Unexpected launch public key or order");
        }
        keys.push_back(key);
    }
    const CScript script = GetScriptForMultisig(3, keys);
    std::array<unsigned char, 64> actual{};
    CSHA512().Write(script.data(), script.size()).Finalize(actual.data());
    if (script.size() != 6583 || actual != kCommitment ||
        (p.virtualcoinTreasuryCommitment && *p.virtualcoinTreasuryCommitment != actual)) {
        throw std::runtime_error("Launch 3-of-5 commitment mismatch");
    }
    const CPubKey miner(kMining.begin(), kMining.end());
    if (kMining.front() != pq::kSchemePrefixMLDSA44 || miner.size() != kMining.size() ||
        !miner.IsFullyValid() || std::find(keys.begin(), keys.end(), miner) != keys.end()) {
        throw std::runtime_error("Mining identity missing or reused");
    }
    const CScript single = GetScriptForRawPubKey(miner);
    std::array<unsigned char, 64> checked{};
    CSHA512().Write(single.data(), single.size()).Finalize(checked.data());
    const std::array<unsigned char, 64> expected_mining{""" + octets(policy["payout_script"][4:]) + """};
    if (single.size() != 1317 || checked != expected_mining || checked == actual) {
        throw std::runtime_error("Mining public key and payout do not match");
    }
    // Configure a destination only. No issuance or activation is implied.
    p.virtualcoinTreasuryCommitment = actual;
    p.launch_payee = {
        """+octets(policy["payout_script"])+"""
    };
}
} // namespace virtualcoin_launch
#endif
""").encode("ascii")

def header(ids, magic, pin, rules):
    need(ids==f.KNOWN and len(ids)==len(set(ids))==9 and all(f.digest(i) for i in ids) and ids[0]==f.GENESIS
         and magic==f.MAGIC and f.digest(pin) and f.digest(rules), "Incomplete checkpoint table.")
    literals = ",\n".join('        uint256{"' + h + '"}' for h in ids)
    octets = ", ".join(f"0x{b:02x}" for b in bytes.fromhex(magic))
    return ("""// VirtualCoin 4.71 candidate. One verified history, pending independent release approval.
// Manifest SHA-256 """ + pin + """
// Consensus record SHA-256 """ + rules + """
#ifndef VIRTUALCOIN_FIRST8_H
#define VIRTUALCOIN_FIRST8_H
#include <consensus/params.h>
#include <kernel/messagestartchars.h>
#include <kernel/virtualcoin_payee.h>
#include <stdexcept>

namespace virtualcoin_launch {
static_assert(kDecision == """ + json.dumps(rules) + """, "Prefix and payee headers use different decisions");
inline void Bind(Consensus::Params& consensus, const uint256& genesis, const MessageStartChars& magic)
{
    const MessageStartChars expected{""" + octets + """};
    static_assert(Consensus::Params::LAST_LAUNCH_HEIGHT == 8);
    static constexpr Consensus::Params::LaunchIDs ids{
""" + literals + """
    };
    if (magic != expected || genesis != ids[0] || consensus.hashGenesisBlock != ids[0]) {
        throw std::runtime_error("VirtualCoin genesis or network mismatch");
    }
    for (unsigned i = 0; i < ids.size(); ++i) {
        if (ids[i].IsNull()) throw std::runtime_error("Missing launch block ID");
        for (unsigned j = 0; j < i; ++j) {
            if (ids[i] == ids[j]) throw std::runtime_error("Duplicate launch block ID");
        }
    }
    consensus.launch_ids = ids;
}
} // namespace virtualcoin_launch
#endif
""").encode("ascii")


