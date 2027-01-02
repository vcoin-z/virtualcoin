#pragma once

#include "virtualcoin_vpop_undo.h"

#include <cstdint>
#include <map>
#include <optional>
#include <string>

namespace VirtualCoinCompactVPoPUndo {

namespace U = VirtualCoinVPoPUndo;
namespace S = VPoPStateCodec;
namespace R = VirtualCoinRegistry;
namespace V = VirtualCoinVPoP;

using S::Snapshot;
using S::Require;
using U::UndoRecord;

inline constexpr uint8_t SNAPSHOT_VERSION{1};
inline constexpr uint8_t DELTA_VERSION{2};

inline constexpr size_t MAX_STATE_BYTES{
    1024 * 1024
};

inline constexpr size_t MAX_UNDO_BYTES{
    MAX_STATE_BYTES + 512
};

// Both old and new participant registries may contain
// MAX_IDENTITIES different identities.

inline constexpr size_t MAX_CHANGES{
    2 * R::MAX_IDENTITIES
};

using Changes = std::map<
    std::string,
    std::optional<R::Participant>
>;

inline void WriteCredits(
    DataStream& stream,
    const V::Credits& credits)
{
    Require(
        credits.size() <= S::MAX_CREDITS,
        "Compact credit limit exceeded"
    );

    V::Sum(credits);

    WriteCompactSize(stream, credits.size());

    for (const auto& [id, amount] : credits) {
        stream << U::ParseHash(id);
        stream << amount;
    }
}

inline V::Credits ReadCredits(DataStream& stream)
{
    const auto count = ReadCompactSize(stream);

    Require(
        count <= S::MAX_CREDITS,
        "Compact credit limit exceeded"
    );

    V::Credits credits;

    std::string last;

    for (uint64_t i = 0; i < count; ++i) {

        uint256 identity;
        CAmount amount{0};

        stream >> identity >> amount;

        const auto id = identity.ToString();

        Require(
            last.empty() || last < id,
            "Noncanonical compact credit order"
        );

        Require(
            credits.emplace(id, amount).second,
            "Duplicate compact credit"
        );

        last = id;
    }

    V::Sum(credits);

    return credits;
}

inline Changes CollectChanges(
    const Snapshot& previous,
    const Snapshot& current)
{
    Changes changes;

    for (const auto& [id, old_record] :
         previous.registry.records) {

        const auto found =
            current.registry.records.find(id);

        if (found == current.registry.records.end() ||
            found->second != old_record) {

            changes.emplace(id, old_record);
        }
    }

    for (const auto& [id, record] :
         current.registry.records) {

        (void)record;

        if (!previous.registry.records.contains(id)) {

            changes.emplace(id, std::nullopt);
        }
    }

    Require(
        changes.size() <= MAX_CHANGES,
        "Compact change limit exceeded"
    );

    return changes;
}

inline std::string MakePayload(
    const Snapshot& previous,
    const Snapshot& current)
{
    S::Validate(previous);
    S::Validate(current);

    DataStream stream{};

    // Parent tip and height are already recoverable
    // from the undo envelope and the current state.

    stream << U::ParseHash(previous.parent);
    stream << U::ParseHash(previous.registry.anchor);

    stream << previous.accounting.accrued;
    stream << previous.accounting.carry;
    stream << previous.accounting.settled;

    WriteCredits(stream, previous.accounting.pending);
    WriteCredits(stream, previous.payout);

    const auto changes =
        CollectChanges(previous, current);

    WriteCompactSize(stream, changes.size());

    for (const auto& [id, record] : changes) {

        stream << U::ParseHash(id);

        const uint8_t operation{
            static_cast<uint8_t>(record ? 1 : 0)
        };

        stream << operation;

        // 0: erase a newly registered participant.
        // 1: restore a previous participant record.

        if (!record) {
            continue;
        }

        Require(
            R::ValidBond(record->bond),
            "Invalid compact collateral"
        );

        stream << record->bond;

        stream << static_cast<int32_t>(
            record->registered_slot
        );

        Require(
            record->heartbeats.size() <= R::WINDOW + 1,
            "Compact heartbeat limit exceeded"
        );

        WriteCompactSize(
            stream,
            record->heartbeats.size()
        );

        for (const auto slot : record->heartbeats) {
            stream << static_cast<int32_t>(slot);
        }
    }

    return stream.str();
}

inline Snapshot RestorePayload(
    const Snapshot& current,
    const UndoRecord& undo)
{
    Require(
        current.registry.height > 0,
        "Cannot restore before genesis"
    );

    Require(
        !undo.parent_state.empty() &&
        undo.parent_state.size() <= MAX_STATE_BYTES,
        "Invalid compact undo payload size"
    );

    DataStream stream{
        MakeByteSpan(undo.parent_state)
    };

    Snapshot previous = current;

    previous.registry.height--;
    previous.accounting.height--;

    previous.registry.tip = undo.parent.ToString();

    uint256 grandparent;
    uint256 anchor;

    stream >> grandparent >> anchor;

    previous.parent = grandparent.ToString();

    previous.registry.anchor = anchor.ToString();

    stream >> previous.accounting.accrued;
    stream >> previous.accounting.carry;
    stream >> previous.accounting.settled;

    previous.accounting.pending = ReadCredits(stream);
    previous.payout = ReadCredits(stream);

    const auto count = ReadCompactSize(stream);

    Require(
        count <= MAX_CHANGES,
        "Compact change limit exceeded"
    );

    std::string last;

    for (uint64_t i = 0; i < count; ++i) {

        uint256 identity;
        uint8_t operation{0};

        stream >> identity >> operation;

        const auto id = identity.ToString();

        Require(
            last.empty() || last < id,
            "Noncanonical compact participant order"
        );

        last = id;

        Require(
            operation == 0 || operation == 1,
            "Unknown compact undo operation"
        );

        if (operation == 0) {

            Require(
                previous.registry.records.erase(id) == 1,
                "Missing participant to erase"
            );

            continue;
        }

        R::Participant record;

        int32_t registered_slot{0};

        stream >> Using<
            LimitedStringFormatter<75>
        >(record.bond);

        Require(
            R::ValidBond(record.bond),
            "Invalid compact collateral"
        );

        stream >> registered_slot;

        record.registered_slot = registered_slot;

        const auto slots = ReadCompactSize(stream);

        Require(
            slots <= R::WINDOW + 1,
            "Compact heartbeat limit exceeded"
        );

        std::optional<int32_t> last_slot;

        for (uint64_t j = 0; j < slots; ++j) {

            int32_t slot{0};

            stream >> slot;

            Require(
                !last_slot || *last_slot < slot,
                "Noncanonical compact heartbeat order"
            );

            Require(
                record.heartbeats.insert(slot).second,
                "Duplicate compact heartbeat"
            );

            last_slot = slot;
        }

        previous.registry.records.insert_or_assign(
            id,
            std::move(record)
        );
    }

    Require(
        stream.empty(),
        "Trailing compact undo bytes"
    );

    S::Validate(previous);

    Require(
        MakePayload(previous, current) ==
            undo.parent_state,
        "Noncanonical compact undo payload"
    );

    return previous;
}

inline void CheckRecord(const UndoRecord& undo)
{
    Require(
        undo.version == SNAPSHOT_VERSION ||
        undo.version == DELTA_VERSION,
        "Unknown compact undo version"
    );

    Require(
        !undo.parent_state.empty() &&
        undo.parent_state.size() <= MAX_STATE_BYTES,
        "Invalid compact undo record size"
    );
}

inline std::string Encode(const UndoRecord& undo)
{
    CheckRecord(undo);

    DataStream stream{};

    // Reuse the exact existing envelope serialization.

    stream << undo;

    auto result = stream.str();

    Require(
        result.size() <= MAX_UNDO_BYTES,
        "Compact undo record too large"
    );

    return result;
}

inline UndoRecord Decode(const std::string& encoded)
{
    Require(
        !encoded.empty() &&
        encoded.size() <= MAX_UNDO_BYTES,
        "Invalid compact undo record size"
    );

    DataStream stream{MakeByteSpan(encoded)};

    UndoRecord undo;

    // Same wire layout as the existing UndoRecord,
    // but enforce the tighter incremental state bound
    // while reading the payload.

    stream >> undo.version;
    stream >> undo.child;
    stream >> undo.parent;
    stream >> undo.child_state_hash;
    stream >> undo.parent_state_hash;

    stream >> Using<
        LimitedStringFormatter<MAX_STATE_BYTES>
    >(undo.parent_state);

    CheckRecord(undo);

    Require(
        stream.empty() && Encode(undo) == encoded,
        "Noncanonical compact undo record"
    );

    return undo;
}

inline UndoRecord MakeUndo(
    const Snapshot& previous,
    const Snapshot& current)
{
    auto undo = U::MakeUndo(previous, current);

    Require(
        undo.parent_state.size() <= MAX_STATE_BYTES &&
        S::Encode(current).size() <= MAX_STATE_BYTES,
        "Compact undo state exceeds incremental limit"
    );

    auto payload = MakePayload(previous, current);

    // Both records use identical envelope overhead.
    // Ties deliberately retain the legacy format.

    if (payload.size() < undo.parent_state.size() &&
        payload.size() <= MAX_STATE_BYTES) {

        undo.version = DELTA_VERSION;

        undo.parent_state = std::move(payload);
    }

    return undo;
}

inline Snapshot ApplyUndo(
    const Snapshot& current,
    const UndoRecord& undo)
{
    CheckRecord(undo);

    const auto encoded_current = S::Encode(current);

    Require(
        encoded_current.size() <= MAX_STATE_BYTES,
        "Compact current state too large"
    );

    if (undo.version == SNAPSHOT_VERSION) {

        return U::ApplyUndo(current, undo);
    }

    Require(
        U::ParseHash(current.registry.tip) == undo.child,
        "Undo child mismatch"
    );

    Require(
        U::ParseHash(current.parent) == undo.parent,
        "Undo parent mismatch"
    );

    Require(
        U::StateHash(encoded_current) ==
            undo.child_state_hash,
        "Current state checksum mismatch"
    );

    auto previous = RestorePayload(current, undo);

    const auto restored = S::Encode(previous);

    Require(
        restored.size() <= MAX_STATE_BYTES,
        "Compact restored state too large"
    );

    Require(
        U::StateHash(restored) ==
            undo.parent_state_hash,
        "Previous state checksum mismatch"
    );

    Require(
        U::ParseHash(previous.registry.tip) ==
            undo.parent,
        "Restored parent mismatch"
    );

    Require(
        previous.registry.height ==
            current.registry.height - 1,
        "Invalid restored height"
    );

    Require(
        undo.parent_state.size() < restored.size(),
        "Noncanonical compact representation"
    );

    return previous;
}

} // namespace VirtualCoinCompactVPoPUndo
