#pragma once

#include "selected-codec.h"
#include <vpop/virtualcoin_vpop_state_codec.h>

#include <iomanip>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace CompositeReward {

namespace R = VirtualCoinRegistry;
namespace V = VirtualCoinVPoP;
namespace P = RewardPrototype;
namespace C = PrototypeCodec;
namespace S = VPoPStateCodec;

constexpr size_t MAX_BYTES = 16 * 1024 * 1024;

struct Record {
    R::State registry;
    C::Record reward;
    P::Credits payout;
};

inline std::string Hex(const std::string& data)
{
    static constexpr char digits[] = "0123456789abcdef";

    std::string result;

    result.reserve(data.size() * 2);

    for (unsigned char c : data) {
        result += digits[c >> 4];
        result += digits[c & 15];
    }

    return result;
}

inline unsigned Nibble(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';

    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;

    throw std::invalid_argument("Invalid hexadecimal record");
}

inline std::string Unhex(const std::string& data)
{
    R::Require(data.size() % 2 == 0,
               "Invalid hexadecimal length");

    std::string result;

    result.reserve(data.size()/2);

    for (size_t i=0; i<data.size(); i+=2) {
        result += static_cast<char>(
            (Nibble(data[i]) << 4) | Nibble(data[i+1])
        );
    }

    return result;
}

inline void Validate(const Record& r)
{
    R::ValidateState(r.registry);
    P::Validate(r.reward.state);

    R::Require(
        r.registry.height == r.reward.state.height,
        "Registry and reward height mismatch"
    );

    R::Require(
        r.registry.tip == r.reward.tip,
        "Registry and reward tip mismatch"
    );

    R::Require(
        R::ValidHash(r.reward.parent),
        "Invalid reward parent"
    );

    R::Require(
        r.reward.state.pending.size() <= R::MAX_IDENTITIES,
        "Experimental pending beneficiary limit"
    );

    R::Require(
        r.payout.size() <= R::MAX_IDENTITIES,
        "Experimental payout beneficiary limit"
    );

    R::Require(
        P::Sum(r.payout) <= r.reward.state.settled,
        "Settlement exceeds settled accounting"
    );

    R::Require(
        r.registry.height % V::EPOCH_BLOCKS == 0
        || r.payout.empty(),
        "Settlement outside epoch boundary"
    );

    if (r.registry.height == 0) {
        R::Require(
            r.reward.parent == std::string(64,'0')
            && r.registry.anchor == r.registry.tip
            && r.registry.records.empty()
            && r.reward.state.budget == 0
            && r.payout.empty(),
            "Invalid composite genesis state"
        );
    }
}

/*
 * Legacy S1 is reused only as a registry projection.
 * Its accounting fields must remain empty.
 *
 * Real experimental accounting remains in VRP1.
 * VCR1 is not a production database format.
 */
inline std::string Encode(const Record& r)
{
    Validate(r);

    S::Snapshot projection;

    projection.registry = r.registry;
    projection.parent = r.reward.parent;
    projection.accounting.height = r.registry.height;

    std::ostringstream out;

    out << "VCR1"
        << ' ' << std::quoted(S::Encode(projection))
        << ' ' << Hex(C::Encode(r.reward))
        << ' ' << r.payout.size();

    for (const auto& [key, amount] : r.payout) {
        out << ' ' << key.first
            << ' ' << key.second
            << ' ' << amount;
    }

    auto result = out.str();

    R::Require(result.size() <= MAX_BYTES,
               "Composite record too large");

    return result;
}

inline Record Decode(const std::string& raw)
{
    R::Require(raw.size() <= MAX_BYTES,
               "Composite record too large");

    std::istringstream in(raw);

    std::string version;
    std::string projection;
    std::string reward_bytes;

    size_t count{0};

    R::Require(
        bool(in >> version
                >> std::quoted(projection)
                >> reward_bytes
                >> count),
        "Incomplete composite record"
    );

    R::Require(version == "VCR1",
               "Unknown composite version");

    R::Require(count <= R::MAX_IDENTITIES,
               "Composite payout capacity exceeded");

    const auto registry = S::Decode(projection);

    V::State empty_accounting;
    empty_accounting.height = registry.registry.height;

    R::Require(
        registry.accounting == empty_accounting
        && registry.payout.empty(),
        "Legacy accounting must be empty"
    );

    Record result;

    result.registry = registry.registry;
    result.reward = C::Decode(Unhex(reward_bytes));

    R::Require(
        result.reward.parent == registry.parent,
        "Composite parent mismatch"
    );

    for (size_t i=0; i<count; ++i) {

        P::Key key;
        CAmount amount{0};

        R::Require(
            bool(in >> key.first >> key.second >> amount),
            "Incomplete settlement entry"
        );

        R::Require(
            result.payout.emplace(key,amount).second,
            "Duplicate settlement entry"
        );
    }

    std::string extra;

    R::Require(!(in >> extra),
               "Unexpected composite trailing data");

    Validate(result);

    R::Require(
        Encode(result) == raw,
        "Noncanonical composite record"
    );

    return result;
}

inline Record Restore(
    const std::string& raw,
    int height,
    const std::string& tip,
    const std::string& parent
)
{
    auto record = Decode(raw);

    R::Require(
        record.registry.height == height
        && record.registry.tip == tip
        && record.reward.parent == parent,
        "Unexpected composite block context"
    );

    return record;
}

}
