#include <vpop/virtualcoin_vpop_compact_undo.h>

#include <boost/test/unit_test.hpp>

#include <exception>
#include <iomanip>
#include <sstream>

namespace C = VirtualCoinCompactVPoPUndo;
namespace U = VirtualCoinVPoPUndo;
namespace S = VPoPStateCodec;
namespace R = VirtualCoinRegistry;

namespace {

std::string HashId(unsigned int value)
{
    std::ostringstream out;

    out << std::hex
        << std::setfill('0')
        << std::setw(64)
        << value;

    return out.str();
}

S::Snapshot Base(size_t count = 0)
{
    S::Snapshot state;

    state.registry.height = 1500;
    state.registry.tip = HashId(1);
    state.registry.anchor = HashId(2);
    state.parent = HashId(3);

    state.accounting.height = 1500;
    state.accounting.accrued = 1000;
    state.accounting.carry = 1000;

    for (size_t i = 0; i < count; ++i) {

        state.registry.records.emplace(
            HashId(1000 + i),
            R::Participant{
                HashId(2000 + i) + ":1",
                1,
                {11, 299}
            }
        );
    }

    S::Validate(state);

    return state;
}

S::Snapshot Next(const S::Snapshot& before)
{
    auto next = before;

    next.registry.height++;
    next.accounting.height++;

    next.parent = before.registry.tip;

    next.registry.tip = HashId(4);
    next.registry.anchor = before.registry.tip;

    next.accounting.accrued += 100;
    next.accounting.carry += 100;

    S::Validate(next);

    return next;
}

void RoundTrip(
    const S::Snapshot& before,
    const S::Snapshot& after)
{
    const auto original = U::MakeUndo(before, after);

    const auto compact = C::MakeUndo(before, after);

    const auto encoded = C::Encode(compact);

    const auto decoded = C::Decode(encoded);

    BOOST_CHECK_EQUAL(
        C::Encode(decoded),
        encoded
    );

    BOOST_CHECK_EQUAL(
        S::Encode(C::ApplyUndo(after, decoded)),
        S::Encode(before)
    );

    BOOST_CHECK_EQUAL(
        S::Encode(C::ApplyUndo(after, original)),
        S::Encode(before)
    );

    BOOST_CHECK_EQUAL(
        C::Encode(C::MakeUndo(before, after)),
        encoded
    );

    DataStream stream{};

    stream << original;

    BOOST_CHECK_LE(
        encoded.size(),
        stream.str().size()
    );
}

} // namespace

BOOST_AUTO_TEST_SUITE(vpop_compact_undo_tests)

BOOST_AUTO_TEST_CASE(empty_registry)
{
    const auto before = Base();
    const auto after = Next(before);

    RoundTrip(before, after);
}

BOOST_AUTO_TEST_CASE(unchanged_participants)
{
    const auto before = Base(256);
    const auto after = Next(before);

    const auto record = C::MakeUndo(before, after);

    BOOST_CHECK_EQUAL(
        static_cast<int>(record.version),
        2
    );

    BOOST_CHECK(
        C::CollectChanges(before, after).empty()
    );

    RoundTrip(before, after);
}

BOOST_AUTO_TEST_CASE(heartbeat_and_expiration)
{
    const auto before = Base(20);

    auto after = Next(before);

    auto& participant =
        after.registry.records.at(HashId(1000));

    participant.heartbeats.erase(11);

    participant.heartbeats.insert(300);

    BOOST_CHECK_EQUAL(
        C::CollectChanges(before, after).size(),
        1
    );

    RoundTrip(before, after);
}

BOOST_AUTO_TEST_CASE(registration_removal_and_update)
{
    const auto before = Base(20);

    auto after = Next(before);

    after.registry.records.erase(HashId(1000));

    after.registry.records.at(
        HashId(1001)
    ).heartbeats.insert(300);

    after.registry.records.emplace(
        HashId(5000),
        R::Participant{
            HashId(6000) + ":0",
            300,
            {}
        }
    );

    BOOST_CHECK_EQUAL(
        C::CollectChanges(before, after).size(),
        3
    );

    RoundTrip(before, after);
}

BOOST_AUTO_TEST_CASE(snapshot_fallback)
{
    const auto before = Base();

    auto after = Next(before);

    after.registry.records = Base(256).registry.records;

    const auto undo = C::MakeUndo(before, after);

    BOOST_CHECK_EQUAL(
        static_cast<int>(undo.version),
        1
    );

    BOOST_CHECK_EQUAL(
        C::Encode(undo),
        C::Encode(U::MakeUndo(before, after))
    );

    RoundTrip(before, after);
}

BOOST_AUTO_TEST_CASE(maximum_registry_replacement)
{
    const auto before = Base(256);

    auto after = Next(before);

    after.registry.records.clear();

    for (unsigned int i = 0; i < 256; ++i) {

        after.registry.records.emplace(
            HashId(7000 + i),
            R::Participant{
                HashId(8000 + i) + ":0",
                300,
                {}
            }
        );
    }

    BOOST_CHECK_EQUAL(
        C::CollectChanges(before, after).size(),
        C::MAX_CHANGES
    );

    RoundTrip(before, after);
}

BOOST_AUTO_TEST_CASE(accounting_and_payout_restoration)
{
    auto before = Base(20);

    // Synthetic codec-only state at an epoch boundary.
    // This does not activate actual participation rewards.

    before.accounting.carry = 700;
    before.accounting.settled = 200;

    before.accounting.pending.emplace(
        HashId(1000),
        100
    );

    before.payout.emplace(
        HashId(1001),
        200
    );

    S::Validate(before);

    auto after = before;

    after.registry.height++;
    after.accounting.height++;

    after.parent = before.registry.tip;

    after.registry.tip = HashId(4);

    after.payout.clear();

    after.accounting.accrued += 100;
    after.accounting.carry += 100;

    RoundTrip(before, after);
}

BOOST_AUTO_TEST_CASE(wrong_child_and_parent_rejected)
{
    const auto before = Base(20);
    const auto after = Next(before);

    const auto good = C::MakeUndo(before, after);

    auto bad = good;

    bad.child = U::ParseHash(HashId(9999));

    BOOST_CHECK_THROW(
        C::ApplyUndo(after, bad),
        std::exception
    );

    bad = good;

    bad.parent = U::ParseHash(HashId(9998));

    BOOST_CHECK_THROW(
        C::ApplyUndo(after, bad),
        std::exception
    );
}

BOOST_AUTO_TEST_CASE(checksum_corruption_rejected)
{
    const auto before = Base(20);
    const auto after = Next(before);

    const auto good = C::MakeUndo(before, after);

    auto bad = good;

    bad.child_state_hash =
        U::ParseHash(HashId(9997));

    BOOST_CHECK_THROW(
        C::ApplyUndo(after, bad),
        std::exception
    );

    bad = good;

    bad.parent_state_hash =
        U::ParseHash(HashId(9996));

    BOOST_CHECK_THROW(
        C::ApplyUndo(after, bad),
        std::exception
    );
}

BOOST_AUTO_TEST_CASE(malformed_encoding_rejected)
{
    const auto before = Base(20);
    const auto after = Next(before);

    const auto good = C::MakeUndo(before, after);

    const auto encoded = C::Encode(good);

    BOOST_CHECK_THROW(
        C::Decode(encoded.substr(0, encoded.size() - 1)),
        std::exception
    );

    BOOST_CHECK_THROW(
        C::Decode(encoded + std::string(1, '\0')),
        std::exception
    );

    BOOST_CHECK_THROW(
        C::Decode(std::string(C::MAX_UNDO_BYTES + 1, '\0')),
        std::exception
    );

    auto bad = good;

    bad.version = 99;

    BOOST_CHECK_THROW(
        C::Encode(bad),
        std::exception
    );

    bad = good;

    bad.parent_state.push_back('\0');

    BOOST_CHECK_THROW(
        C::ApplyUndo(after, bad),
        std::exception
    );
}

BOOST_AUTO_TEST_CASE(storage_benchmark)
{
    for (const size_t participants :
         {0, 1, 16, 64, 128, 256}) {

        const auto before = Base(participants);

        const auto after = Next(before);

        const auto legacy =
            C::Encode(U::MakeUndo(before, after));

        const auto record = C::MakeUndo(before, after);

        const auto compact = C::Encode(record);

        BOOST_TEST_MESSAGE(
            "COMPACT_BENCHMARK"
            << " participants=" << participants
            << " snapshot_bytes=" << legacy.size()
            << " selected_bytes=" << compact.size()
            << " version=" << static_cast<int>(record.version)
        );

        BOOST_CHECK_LE(
            compact.size(),
            legacy.size()
        );

        RoundTrip(before, after);
    }
}

BOOST_AUTO_TEST_SUITE_END()
