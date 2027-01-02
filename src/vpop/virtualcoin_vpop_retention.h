#pragma once

#include <cstdint>

namespace VirtualCoinVPoPRetention {

inline constexpr std::int64_t NATIVE_WINDOW{288};

enum class Decision {
    RETAIN_ARCHIVAL,
    RETAIN_RECOVERY_UNAVAILABLE,
    RETAIN_UNCOMMITTED,
    RETAIN_INTERRUPTED,
    RETAIN_INVALID_METADATA,
    RETAIN_PROTECTED_STATE,
    RETAIN_RECENT,
    RETAIN_NATIVE_DATA,
    RETAIN_UNCONFIRMED_PRUNE,
    REPORT_CANDIDATE
};

struct Context {
    bool archival{true};

    // Future capability only. Current format 6
    // must leave this false.
    bool recovery_verified{false};

    bool committed_state_verified{false};
    bool interrupted_transition{true};

    std::int64_t committed_height{-1};
};

struct Record {
    bool block_index_known{false};

    std::int64_t height{-1};

    bool native_block_present{true};
    bool native_undo_present{true};

    // Requires positive evidence of completed,
    // durable native pruning. Missing files alone
    // are insufficient.
    bool native_pruning_confirmed{false};

    bool required_by_recovery{true};
    bool required_by_checkpoint{true};
    bool required_by_prune_lock{true};
};

constexpr std::int64_t Cutoff(
    std::int64_t committed_height)
{
    return committed_height > NATIVE_WINDOW
        ? committed_height - NATIVE_WINDOW
        : 0;
}

// Classification only. This function cannot
// authorize or perform database deletion.
constexpr Decision Classify(
    const Context& context,
    const Record& record)
{
    if (context.archival)
        return Decision::RETAIN_ARCHIVAL;

    if (!context.recovery_verified)
        return Decision::RETAIN_RECOVERY_UNAVAILABLE;

    if (context.interrupted_transition)
        return Decision::RETAIN_INTERRUPTED;

    if (!context.committed_state_verified)
        return Decision::RETAIN_UNCOMMITTED;

    if (!record.block_index_known ||
        context.committed_height < 0 ||
        record.height <= 0 ||
        record.height > context.committed_height)
        return Decision::RETAIN_INVALID_METADATA;

    if (record.required_by_recovery ||
        record.required_by_checkpoint ||
        record.required_by_prune_lock)
        return Decision::RETAIN_PROTECTED_STATE;

    // Protect the cutoff block itself because
    // startup may still need its own undo after
    // rollback to the retention boundary.
    if (record.height >=
        Cutoff(context.committed_height))
        return Decision::RETAIN_RECENT;

    if (record.native_block_present ||
        record.native_undo_present)
        return Decision::RETAIN_NATIVE_DATA;

    if (!record.native_pruning_confirmed)
        return Decision::RETAIN_UNCONFIRMED_PRUNE;

    return Decision::REPORT_CANDIDATE;
}

} // namespace VirtualCoinVPoPRetention
