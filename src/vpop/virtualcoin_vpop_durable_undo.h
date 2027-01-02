#pragma once

#include "virtualcoin_vpop_incremental.h"
#include "virtualcoin_vpop_undo.h"
#include "virtualcoin_vpop_compact_undo.h"
#include <logging.h>

#include <txdb.h>
#include <streams.h>

namespace VirtualCoinDurableVPoP {

namespace I = VirtualCoinIncrementalVPoP;
namespace S = VPoPStateCodec;
namespace R = VirtualCoinRegistry;
namespace U = VirtualCoinVPoPUndo;
namespace C = VirtualCoinCompactVPoPUndo;

constexpr size_t MAX_UNDO_BYTES{
    I::MAX_CACHE_RECORD_BYTES + 512
};


static_assert(MAX_UNDO_BYTES == C::MAX_UNDO_BYTES);

inline std::string Encode(const U::UndoRecord& undo)
{
    return C::Encode(undo);
}

inline U::UndoRecord Decode(const std::string& encoded)
{
    return C::Decode(encoded);
}

inline std::string Restore(
    const CCoinsViewDB& db,
    const CBlockIndex& child,
    const std::string& current)
{
    R::Require(
        child.pprev != nullptr &&
        child.nHeight > 0,
        "Cannot disconnect genesis participation state"
    );

    const auto state = S::Decode(current);

    I::VerifyIndex(state, child);

    const auto stored =
        db.GetVPoPUndo(child.GetBlockHash());

    R::Require(
        stored.has_value(),
        "Missing durable VPoP undo record"
    );

    const auto undo = Decode(*stored);

    R::Require(
        undo.child == child.GetBlockHash() &&
        undo.parent == child.pprev->GetBlockHash(),
        "Durable VPoP undo block binding mismatch"
    );

    const auto previous =
        C::ApplyUndo(state, undo);

    I::VerifyIndex(previous, *child.pprev);

    return I::EncodeBounded(previous);
}

inline bool Store(
    CCoinsViewDB& db,
    const CBlockIndex& child,
    const std::string& previous,
    const std::string& current)
{
    R::Require(
        child.pprev != nullptr,
        "Invalid durable undo child"
    );

    const auto before = S::Decode(previous);
    const auto after = S::Decode(current);

    I::VerifyIndex(before, *child.pprev);
    I::VerifyIndex(after, child);

    const auto undo = C::MakeUndo(before, after);

    const auto encoded = Encode(undo);

    const bool already_exists =
        db.GetVPoPUndo(child.GetBlockHash()).has_value();

    R::Require(
        db.WriteVPoPUndo(
            child.GetBlockHash(), encoded),
        "Durable VPoP undo write failed or conflicted"
    );

    const auto readback =
        db.GetVPoPUndo(child.GetBlockHash());

    R::Require(
        readback &&
        *readback == encoded,
        "Durable VPoP undo readback mismatch"
    );

    R::Require(
        Restore(db, child, current) == previous,
        "Durable VPoP undo roundtrip mismatch"
    );

    LogInfo(
        "VPoP durable undo encoding: version=%d bytes=%d child=%s",
        static_cast<int>(undo.version),
        static_cast<int>(encoded.size()),
        child.GetBlockHash().ToString()
    );

    return already_exists;
}

} // namespace VirtualCoinDurableVPoP
