#pragma once
#include "virtualcoin_vpop_registry.h"
#include <sstream>
#include <string>
#include <utility>

namespace VPoPStateCodec {

namespace R = VirtualCoinRegistry;
namespace V = VirtualCoinVPoP;

using R::Require;

constexpr size_t MAX_CREDITS =
    R::MAX_IDENTITIES * V::EPOCH_BLOCKS;

constexpr size_t MAX_RECORD_BYTES =
    16 * 1024 * 1024;

struct Snapshot {
    R::State registry;
    V::State accounting;
    V::Credits payout;
    std::string parent;
};

template <typename T>
static void Read(std::istream& in, T& value)
{
    Require(
        bool(in >> value),
        "Truncated state record"
    );
}

static size_t ReadCount(
    std::istream& in,
    size_t limit
)
{
    size_t count{0};

    Read(in, count);

    Require(count <= limit, "Count limit exceeded");

    return count;
}

static void WriteCredits(
    std::ostream& out,
    const V::Credits& credits
)
{
    out << ' ' << credits.size();

    for (const auto& [id, amount] : credits) {
        out << ' ' << id << ' ' << amount;
    }
}

static V::Credits ReadCredits(std::istream& in)
{
    V::Credits result;

    const auto count = ReadCount(in, MAX_CREDITS);

    for (size_t i = 0; i < count; ++i) {

        std::string id;
        CAmount amount{0};

        Read(in, id);
        Read(in, amount);

        Require(
            result.emplace(id, amount).second,
            "Duplicate credit identity"
        );
    }

    V::Sum(result);

    return result;
}

static void Validate(const Snapshot& s)
{
    R::ValidateState(s.registry);
    V::ValidateState(s.accounting);

    Require(
        s.registry.height == s.accounting.height,
        "Registry/accounting height mismatch"
    );

    Require(
        R::ValidHash(s.parent),
        "Invalid parent hash"
    );

    Require(
        s.accounting.pending.size() <= MAX_CREDITS &&
        s.payout.size() <= MAX_CREDITS,
        "Credit capacity exceeded"
    );

    Require(
        V::Sum(s.payout) <= s.accounting.settled,
        "Invalid settlement amount"
    );

    if (s.registry.height % V::EPOCH_BLOCKS != 0) {

        Require(
            s.payout.empty(),
            "Settlement outside epoch boundary"
        );
    }

    if (s.registry.height == 0) {

        Require(
            s.parent == std::string(64, '0') &&
            s.registry.records.empty() &&
            s.accounting.accrued == 0 &&
            s.payout.empty(),
            "Invalid genesis state"
        );
    }
}

static std::string Encode(const Snapshot& s)
{
    Validate(s);

    std::ostringstream out;

    out << "S1"
        << ' ' << s.registry.height
        << ' ' << s.registry.tip
        << ' ' << s.parent
        << ' ' << s.registry.anchor
        << ' ' << s.registry.records.size();

    for (const auto& [id, record] :
         s.registry.records) {

        out << ' ' << id
            << ' ' << record.bond
            << ' ' << record.registered_slot
            << ' ' << record.heartbeats.size();

        for (int slot : record.heartbeats) {
            out << ' ' << slot;
        }
    }

    out << ' ' << s.accounting.accrued
        << ' ' << s.accounting.carry
        << ' ' << s.accounting.settled;

    WriteCredits(out, s.accounting.pending);
    WriteCredits(out, s.payout);

    return out.str();
}

static Snapshot Decode(const std::string& encoded)
{
    Require(
        encoded.size() <= MAX_RECORD_BYTES,
        "State record too large"
    );

    std::istringstream in(encoded);

    Snapshot s;
    std::string version;

    Read(in, version);

    Require(version == "S1", "Unknown state version");

    Read(in, s.registry.height);
    Read(in, s.registry.tip);
    Read(in, s.parent);
    Read(in, s.registry.anchor);

    s.accounting.height = s.registry.height;

    const auto count =
        ReadCount(in, R::MAX_IDENTITIES);

    for (size_t i = 0; i < count; ++i) {

        std::string id;
        R::Participant record;

        Read(in, id);
        Read(in, record.bond);
        Read(in, record.registered_slot);

        const auto slots =
            ReadCount(in, R::WINDOW + 1);

        for (size_t j = 0; j < slots; ++j) {

            int slot{0};

            Read(in, slot);

            Require(
                record.heartbeats.insert(slot).second,
                "Duplicate heartbeat"
            );
        }

        Require(
            s.registry.records.emplace(
                id, std::move(record)
            ).second,
            "Duplicate registry identity"
        );
    }

    Read(in, s.accounting.accrued);
    Read(in, s.accounting.carry);
    Read(in, s.accounting.settled);

    s.accounting.pending = ReadCredits(in);
    s.payout = ReadCredits(in);

    std::string extra;

    Require(
        !(in >> extra),
        "Unexpected trailing state data"
    );

    Validate(s);

    Require(
        Encode(s) == encoded,
        "Noncanonical state encoding"
    );

    return s;
}


} // namespace VPoPStateCodec
