#pragma once

#include "virtualcoin_vpop_state_codec.h"

#include <hash.h>
#include <serialize.h>
#include <streams.h>
#include <undo.h>

namespace VirtualCoinVPoPUndo {

namespace S = VPoPStateCodec;

using S::Snapshot;
using S::Require;

inline uint256 ParseHash(const std::string& text)
{
    Require(
        VirtualCoinRegistry::ValidHash(text),
        "Invalid block hash"
    );

    const auto parsed = uint256::FromHex(text);

    Require(parsed.has_value(), "Invalid block hash");

    return *parsed;
}

inline uint256 StateHash(const std::string& encoded)
{
    HashWriter writer;
    writer << encoded;
    return writer.GetHash();
}

struct UndoRecord {
    uint8_t version{1};

    uint256 child;
    uint256 parent;

    uint256 child_state_hash;
    uint256 parent_state_hash;

    // Full previous state is a reference undo format.
    // A compact delta format is needed for production.
    std::string parent_state;

    SERIALIZE_METHODS(UndoRecord, obj)
    {
        READWRITE(
            obj.version,
            obj.child,
            obj.parent,
            obj.child_state_hash,
            obj.parent_state_hash,
            Using<LimitedStringFormatter<
                S::MAX_RECORD_BYTES>>(obj.parent_state)
        );
    }
};

// Experimental wrapper only.
// The original CBlockUndo serialization is unchanged.
struct PairedUndo {
    CBlockUndo coins;
    UndoRecord participation;

    SERIALIZE_METHODS(PairedUndo, obj)
    {
        READWRITE(obj.coins, obj.participation);
    }
};

inline UndoRecord MakeUndo(
    const Snapshot& previous,
    const Snapshot& next)
{
    const auto before = S::Encode(previous);
    const auto after = S::Encode(next);

    Require(
        previous.registry.height <
            std::numeric_limits<int>::max(),
        "Height overflow"
    );

    Require(
        next.registry.height ==
            previous.registry.height + 1,
        "Nonconsecutive undo state"
    );

    Require(
        next.parent == previous.registry.tip,
        "Incorrect undo parent"
    );

    Require(
        next.registry.tip != previous.registry.tip,
        "Identical parent and child"
    );

    Require(
        before.size() <= S::MAX_RECORD_BYTES,
        "Undo state too large"
    );

    UndoRecord result;

    result.child = ParseHash(next.registry.tip);
    result.parent = ParseHash(previous.registry.tip);

    result.child_state_hash = StateHash(after);
    result.parent_state_hash = StateHash(before);

    result.parent_state = before;

    return result;
}

inline Snapshot ApplyUndo(
    const Snapshot& current,
    const UndoRecord& undo)
{
    Require(undo.version == 1, "Unknown undo version");

    Require(
        ParseHash(current.registry.tip) == undo.child,
        "Undo child mismatch"
    );

    Require(
        ParseHash(current.parent) == undo.parent,
        "Undo parent mismatch"
    );

    Require(
        StateHash(S::Encode(current)) ==
            undo.child_state_hash,
        "Current state checksum mismatch"
    );

    Require(
        undo.parent_state.size() <= S::MAX_RECORD_BYTES,
        "Undo state too large"
    );

    Require(
        StateHash(undo.parent_state) ==
            undo.parent_state_hash,
        "Previous state checksum mismatch"
    );

    auto previous = S::Decode(undo.parent_state);

    Require(
        ParseHash(previous.registry.tip) ==
            undo.parent,
        "Restored parent mismatch"
    );

    Require(
        current.registry.height > 0 &&
        previous.registry.height ==
            current.registry.height - 1,
        "Invalid restored height"
    );

    return previous;
}

} // namespace VirtualCoinVPoPUndo
