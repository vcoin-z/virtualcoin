// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_TXDB_H
#define BITCOIN_TXDB_H

#include <coins.h>
#include <dbwrapper.h>
#include <kernel/cs_main.h>
#include <sync.h>
#include <util/fs.h>

#include <cstddef>
#include <cstdint>
#include <future>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>
#include <utility>

class COutPoint;
class uint256;

//! -dbbatchsize default (bytes)
static const int64_t nDefaultDbBatchSize = 16 << 20;

//! User-controlled performance and debug options.
struct CoinsViewOptions {
    //! Maximum database write batch size in bytes.
    size_t batch_write_bytes = nDefaultDbBatchSize;
    //! If non-zero, randomly exit when the database is flushed with (1/ratio)
    //! probability.
    int simulate_crash_ratio = 0;
    //! Deterministic regtest crash: before any batch (0), or after batch N.
    std::optional<size_t> simulate_crash_after_batch;
    //! Deterministic regtest crash immediately before the completion batch.
    bool simulate_crash_before_final{false};

    //! Experimental native VPoP storage tests only.
    //! Not exposed as a daemon configuration option.
    bool vpop_shadow_state{false};
};

enum class CoinsDBFormatState {
    OK,
    NEEDS_UPGRADE,
    LEGACY_SCRIPT_COMPRESSION,
    UNSUPPORTED,
};

/** CCoinsView backed by the coin database (chainstate/) */
class CCoinsViewDB final : public CCoinsView
{
protected:
    DBParams m_db_params;
    CoinsViewOptions m_options;
    //! Prevents compaction from using m_db while ResizeCache() replaces it.
    Mutex m_db_mutex;
    //! Pins a database while an export copies its snapshot without cs_main.
    mutable std::mutex m_cursor_mutex;
    std::unique_ptr<CDBWrapper> m_db;
    std::shared_future<void> m_compaction;

    // Caller-provided, opaque experimental state.
    std::optional<std::pair<uint256, std::string>>
        m_vpop_shadow_pending;

    std::string m_vpop_checkpoint_pending;
public:
    explicit CCoinsViewDB(DBParams db_params, CoinsViewOptions options);
    ~CCoinsViewDB() override;

    //! Experimental daemon mode only.
    //! Must be enabled before checking the DB format.
    void EnableVPoPShadowState()
    {
        m_options.vpop_shadow_state = true;
    }

    bool VPoPShadowStateEnabled() const
    {
        return m_options.vpop_shadow_state;
    }

    //! Stage experimental state for the next database commit.
    bool StageVPoPShadowState(
        const uint256& tip,
        std::string state,
        std::string checkpoint = {});

    //! Experimental immutable write-ahead undo.
    //! Caller supplies a canonical native undo record.
    bool WriteVPoPUndo(
        const uint256& child,
        const std::string& record);

    //! Read an exact bounded record by child block hash.
    //! Missing and corrupt records are distinguished.
    std::optional<std::string> GetVPoPUndo(
        const uint256& child) const;


    //! Read-only experimental inventory.
    //! Never authorizes deletion.
    void ForEachVPoPUndoHash(
        const std::function<void(const uint256&)>& visitor) const
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    //! Publish an already verified recovery checkpoint.
    //! Returns true for reuse, false for a new publication.
    //! Throws on inconsistent or conflicting storage.
    //! Read an optional published checkpoint.
    //! Expected state must come from independent verification.
    //! Never authorizes historical data deletion.
    std::optional<std::string> ReadVPoPCheckpoint(
        const uint256& block,
        const std::string& expected_state) const
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    bool PublishVPoPCheckpoint(
        const uint256& tip,
        const std::string& state,
        const std::string& encoded)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    //! Return committed state only when the UTXO DB is consistent.
    std::optional<std::pair<uint256, std::string>>
        GetVPoPShadowState() const;

    std::optional<Coin> GetCoin(const COutPoint& outpoint) const override;
    bool HaveCoin(const COutPoint &outpoint) const override;
    uint256 GetBestBlock() const override;
    std::vector<uint256> GetHeadBlocks() const override;
    bool BatchWrite(CoinsViewCacheCursor& cursor, const uint256 &hashBlock) override;
    std::unique_ptr<CCoinsViewCursor> Cursor() const override;
    /** Pin the DB against cache reopening. The caller must hold cs_main when
     * creating the cursor, and destroy it before acquiring cs_main again. */
    std::unique_ptr<CCoinsViewCursor> CursorWithCacheLock() const EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    //! Whether an unsupported database format is used.
    bool NeedsUpgrade();
    CoinsDBFormatState GetFormatState();
    size_t EstimateSize() const override;

    //! Dynamically alter the underlying leveldb cache size.
    void ResizeCache(size_t new_cache_size) EXCLUSIVE_LOCKS_REQUIRED(cs_main, !m_db_mutex);

    //! Compact on a one-shot background thread, reusing an unfinished job.
    std::shared_future<void> CompactFullAsync() EXCLUSIVE_LOCKS_REQUIRED(cs_main, !m_db_mutex);
    //! Return an underlying LevelDB property value, if available.
    std::optional<std::string> GetDBProperty(const std::string& property) const;

    //! @returns filesystem path to on-disk storage or std::nullopt if in memory.
    std::optional<fs::path> StoragePath() { return m_db->StoragePath(); }
};

#endif // BITCOIN_TXDB_H
