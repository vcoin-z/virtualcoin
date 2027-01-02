#include "ay-reward-db.h"
// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <txdb.h>

#include <coins.h>
#include <hash.h>
#include <dbwrapper.h>
#include <logging.h>
#include <primitives/transaction.h>
#include <random.h>
#include <serialize.h>
#include <uint256.h>
#include <util/threadnames.h>
#include <util/vector.h>

#include <cassert>
#include <chrono>
#include <cstdlib>
#include <exception>
#include <future>
#include <iterator>
#include <utility>

static constexpr uint8_t DB_COIN{'C'};

static uint256 BARewardHistoryDigest(
    const uint256& tip,
    const std::string& reward,
    const AYRewardDB::History& history)
{
    HashWriter writer;

    writer << std::string{
        "VirtualCoin/ExperimentalRewardHistory/v1"
    };

    writer << tip << reward << history;

    return writer.GetHash();
}

static bool BAValidHistory(
    const AYRewardDB::History& history)
{
    if (history.empty() ||
        history.size() >
            AYRewardDB::HISTORY_CAPACITY) {
        return false;
    }

    size_t bytes{0};

    for (const auto& item : history) {

        if (item.empty() ||
            item.size() > AYRewardDB::LIMIT ||
            item.size() >
                AYRewardDB::HISTORY_BYTES - bytes) {
            return false;
        }

        bytes += item.size();
    }

    return true;
}

static constexpr uint8_t DB_BEST_BLOCK{'B'};
static constexpr uint8_t DB_HEAD_BLOCKS{'H'};

// Experimental shadow-state key.
// Never used unless the native test option is enabled.
static constexpr uint8_t DB_VPOP_SHADOW{'V'};

// Separate experimental key namespace.
// Undo entries are not UTXOs.
static constexpr uint8_t DB_VPOP_UNDO{'U'};

// Optional experimental checkpoint cache.
// These records are not authoritative chainstate.
static constexpr uint8_t DB_VPOP_CHECKPOINT{'K'};
static constexpr uint8_t DB_VPOP_PUBLICATION{'P'};

static constexpr size_t MAX_VPOP_CHECKPOINT_BYTES{
    16 * 1024 * 1024 + 64
};

static constexpr size_t MAX_VPOP_UNDO_BYTES{
    1024 * 1024 + 512
};


static constexpr size_t MAX_VPOP_SHADOW_BYTES{
    16 * 1024 * 1024
};
static constexpr uint8_t DB_CHAINSTATE_FORMAT{'F'};
// Keys used in previous version that might still be found in the DB:
static constexpr uint8_t DB_COINS{'c'};
static constexpr uint8_t CHAINSTATE_FORMAT_CURRENT{1};

static constexpr uint8_t CHAINSTATE_FORMAT_VPOP_SHADOW{6};

namespace {

struct CoinEntry {
    COutPoint* outpoint;
    uint8_t key{DB_COIN};
    explicit CoinEntry(const COutPoint* ptr) : outpoint(const_cast<COutPoint*>(ptr)) {}

    SERIALIZE_METHODS(CoinEntry, obj) { READWRITE(obj.key, obj.outpoint->hash, VARINT(obj.outpoint->n)); }
};

bool IsCurrentCoinSerialization(const std::string& value)
{
    try {
        DataStream stream{MakeByteSpan(value)};
        Coin coin;
        stream >> coin;
        return stream.empty();
    } catch (const std::exception&) {
        return false;
    }
}

} // namespace

bool CCoinsViewDB::NeedsUpgrade()
{
    return GetFormatState() == CoinsDBFormatState::NEEDS_UPGRADE;
}

CoinsDBFormatState CCoinsViewDB::GetFormatState()
{
    // An experimental state database must not be
    // opened silently as an ordinary chainstate.
    if (!m_options.vpop_shadow_state &&
        m_db->Exists(DB_VPOP_SHADOW)) {
        return CoinsDBFormatState::UNSUPPORTED;
    }

    std::unique_ptr<CDBIterator> cursor{m_db->NewIterator()};

    // DB_COINS was deprecated in v0.15.0, commit
    // 1088b02f0ccd7358d2b7076bb9e122d59d502d02
    cursor->Seek(std::make_pair(DB_COINS, uint256{}));
    if (cursor->Valid()) return CoinsDBFormatState::NEEDS_UPGRADE;

    const uint8_t expected_format =
        m_options.vpop_shadow_state
            ? CHAINSTATE_FORMAT_VPOP_SHADOW
            : CHAINSTATE_FORMAT_CURRENT;

    std::string format_version;
    if (m_db->ReadRaw(DB_CHAINSTATE_FORMAT, format_version)) {
        return format_version == std::string(1, expected_format)
            ? CoinsDBFormatState::OK
            : CoinsDBFormatState::UNSUPPORTED;
    }

    if (m_options.vpop_shadow_state) {

        // Do not adopt an existing ordinary chainstate
        // that lacks the experimental format marker.
        if (!GetBestBlock().IsNull() ||
            !GetHeadBlocks().empty() ||
            m_db->Exists(DB_VPOP_SHADOW)) {
            return CoinsDBFormatState::UNSUPPORTED;
        }

        cursor->Seek(DB_COIN);

        if (cursor->Valid()) {
            return CoinsDBFormatState::UNSUPPORTED;
        }
    }

    cursor->Seek(DB_COIN);
    while (cursor->Valid()) {
        COutPoint outpoint;
        CoinEntry entry{&outpoint};
        if (!cursor->GetKey(entry) || entry.key != DB_COIN) break;

        std::string raw_value;
        if (!cursor->GetValueRaw(raw_value) || !IsCurrentCoinSerialization(raw_value)) {
            return CoinsDBFormatState::LEGACY_SCRIPT_COMPRESSION;
        }
        cursor->Next();
    }

    if (!m_db->Write(DB_CHAINSTATE_FORMAT, expected_format, /*fSync=*/m_options.vpop_shadow_state)) {
        throw dbwrapper_error{"Failed to persist chainstate format marker"};
    }
    return CoinsDBFormatState::OK;
}

CCoinsViewDB::CCoinsViewDB(DBParams db_params, CoinsViewOptions options) :
    m_db_params{std::move(db_params)},
    m_options{std::move(options)},
    m_db{std::make_unique<CDBWrapper>(m_db_params)} { }

CCoinsViewDB::~CCoinsViewDB()
{
    if (m_compaction.valid()) {
        if (m_compaction.wait_for(std::chrono::seconds{0}) != std::future_status::ready) {
            LogInfo("Waiting for background chainstate compaction of %s", fs::PathToString(m_db_params.path));
        }
        m_compaction.wait();
    }
}

void CCoinsViewDB::ResizeCache(size_t new_cache_size)
{
    // We can't do this operation with an in-memory DB since we'll lose all the coins upon
    // reset.
    if (!m_db_params.memory_only) {
        LOCK(m_db_mutex);
        const std::lock_guard cursor_lock{m_cursor_mutex};
        // Have to do a reset first to get the original `m_db` state to release its
        // filesystem lock.
        m_db.reset();
        m_db_params.cache_bytes = new_cache_size;
        m_db_params.wipe_data = false;
        m_db = std::make_unique<CDBWrapper>(m_db_params);
    }
}

std::shared_future<void> CCoinsViewDB::CompactFullAsync()
{
    AssertLockHeld(::cs_main);
    if (m_compaction.valid() && m_compaction.wait_for(std::chrono::seconds{0}) != std::future_status::ready) return m_compaction;
    m_compaction = std::async(std::launch::async, [this] {
        try {
            util::ThreadRename("utxocompact");
            LOCK(m_db_mutex);
            LogDebug(BCLog::COINDB, "Starting chainstate compaction of %s", fs::PathToString(m_db_params.path));
            m_db->CompactFull();
            LogDebug(BCLog::COINDB, "Finished chainstate compaction of %s", fs::PathToString(m_db_params.path));
        } catch (const std::exception& e) {
            LogWarning("Failed chainstate compaction (%s)", e.what());
        }
    }).share();
    return m_compaction;
}

std::optional<std::string> CCoinsViewDB::GetDBProperty(const std::string& property) const
{
    return m_db->GetProperty(property);
}

std::optional<Coin> CCoinsViewDB::GetCoin(const COutPoint& outpoint) const
{
    if (Coin coin; m_db->Read(CoinEntry(&outpoint), coin)) return coin;
    return std::nullopt;
}

bool CCoinsViewDB::HaveCoin(const COutPoint &outpoint) const {
    return m_db->Exists(CoinEntry(&outpoint));
}

uint256 CCoinsViewDB::GetBestBlock() const {
    uint256 hashBestChain;
    if (!m_db->Read(DB_BEST_BLOCK, hashBestChain))
        return uint256();
    return hashBestChain;
}

std::vector<uint256> CCoinsViewDB::GetHeadBlocks() const {
    std::vector<uint256> vhashHeadBlocks;
    if (!m_db->Read(DB_HEAD_BLOCKS, vhashHeadBlocks)) {
        return std::vector<uint256>();
    }
    return vhashHeadBlocks;
}


std::optional<std::string>
CCoinsViewDB::GetVPoPUndo(
    const uint256& child) const
{
    if (!m_options.vpop_shadow_state ||
        child.IsNull()) {
        return std::nullopt;
    }

    const auto key =
        std::make_pair(DB_VPOP_UNDO, child);

    if (!m_db->Exists(key)) {
        return std::nullopt;
    }

    std::string raw;

    if (!m_db->ReadRaw(key, raw) ||
        raw.empty() ||
        raw.size() > MAX_VPOP_UNDO_BYTES + 9) {

        throw dbwrapper_error{
            "Invalid durable VPoP undo storage"};
    }

    try {

        DataStream stream{MakeByteSpan(raw)};

        std::string record;

        stream >> Using<LimitedStringFormatter<
            MAX_VPOP_UNDO_BYTES>>(record);

        if (!stream.empty() || record.empty()) {

            throw dbwrapper_error{
                "Invalid durable VPoP undo encoding"};
        }

        DataStream canonical{};
        canonical << record;

        if (canonical.str() != raw) {

            throw dbwrapper_error{
                "Noncanonical durable VPoP undo"};
        }

        return record;

    } catch (const std::exception& error) {

        throw dbwrapper_error{
            std::string("Unable to decode durable VPoP undo: ") +
            error.what()};
    }
}

void CCoinsViewDB::ForEachVPoPUndoHash(
    const std::function<void(const uint256&)>& visitor) const
{
    AssertLockHeld(cs_main);

    if (!m_options.vpop_shadow_state) {
        return;
    }

    std::unique_ptr<CDBIterator> cursor{
        m_db->NewIterator()
    };

    cursor->Seek(DB_VPOP_UNDO);

    while (cursor->Valid()) {

        const auto raw = cursor->GetKeyRaw();

        if (raw.empty()) {
            throw dbwrapper_error{
                "Invalid empty database key"};
        }

        if (static_cast<uint8_t>(raw.front()) !=
                DB_VPOP_UNDO) {
            break;
        }

        // A serialized U key must contain exactly
        // one namespace byte and one block hash.
        if (raw.size() != 33) {
            throw dbwrapper_error{
                "Invalid VPoP undo inventory key"};
        }

        DataStream stream{MakeByteSpan(raw)};

        uint8_t prefix{0};
        uint256 child;

        stream >> prefix >> child;

        if (!stream.empty() ||
            prefix != DB_VPOP_UNDO ||
            child.IsNull()) {

            throw dbwrapper_error{
                "Invalid VPoP undo inventory binding"};
        }

        // Read-only streaming enumeration.
        // The visitor must not modify the database.
        visitor(child);

        cursor->Next();
    }

}

bool CCoinsViewDB::WriteVPoPUndo(
    const uint256& child,
    const std::string& record)
{
    if (!m_options.vpop_shadow_state ||
        child.IsNull() ||
        record.empty() ||
        record.size() > MAX_VPOP_UNDO_BYTES) {

        return false;
    }

    const auto key =
        std::make_pair(DB_VPOP_UNDO, child);

    const auto existing = GetVPoPUndo(child);

    if (existing) {

        // Reconnection must reproduce identical bytes.
        // Never overwrite a conflicting undo record.
        return *existing == record;
    }

    // Write ahead of the UTXO state transition.
    // A crash may leave an unused immutable record.
    // It must not leave a committed transition
    // without its previously synchronized undo.

    return m_db->Write(
        key, record, /*fSync=*/true);
}

static uint256 VPoPCheckpointPublicationDigest(
    const uint256& tip,
    const std::string& state,
    const std::string& encoded)
{
    HashWriter writer;

    writer << std::string{
        "VirtualCoin/VPoP/CheckpointPublication/v1"
    };

    writer << tip << state << encoded;

    return writer.GetHash();
}

std::optional<std::string>
CCoinsViewDB::ReadVPoPCheckpoint(
    const uint256& block,
    const std::string& expected_state) const
{
    AssertLockHeld(cs_main);

    if (!m_options.vpop_shadow_state ||
        block.IsNull() ||
        expected_state.empty() ||
        !GetVPoPShadowState()) {

        throw dbwrapper_error{
            "Invalid checkpoint read context"};
    }

    std::string format;

    if (!m_db->ReadRaw(
            DB_CHAINSTATE_FORMAT, format) ||
        format != std::string(
            1, CHAINSTATE_FORMAT_VPOP_SHADOW)) {

        throw dbwrapper_error{
            "VPoP checkpoint read format mismatch"};
    }

    const auto checkpoint_key =
        std::make_pair(DB_VPOP_CHECKPOINT, block);

    const auto publication_key =
        std::make_pair(DB_VPOP_PUBLICATION, block);

    const bool have_checkpoint =
        m_db->Exists(checkpoint_key);

    const bool have_publication =
        m_db->Exists(publication_key);

    if (!have_checkpoint && !have_publication) {

        return std::nullopt;
    }

    if (have_checkpoint != have_publication) {

        throw dbwrapper_error{
            "Incomplete VPoP checkpoint publication"};
    }

    std::string raw_checkpoint;
    std::string raw_publication;

    if (!m_db->ReadRaw(
            checkpoint_key, raw_checkpoint) ||
        !m_db->ReadRaw(
            publication_key, raw_publication)) {

        throw dbwrapper_error{
            "Unable to read VPoP checkpoint pair"};
    }

    if (raw_checkpoint.empty() ||
        raw_checkpoint.size() >
            MAX_VPOP_CHECKPOINT_BYTES + 9 ||
        raw_publication.size() != 32) {

        throw dbwrapper_error{
            "Invalid VPoP checkpoint storage size"};
    }

    DataStream stream{
        MakeByteSpan(raw_checkpoint)
    };

    std::string encoded;

    stream >>
        Using<LimitedStringFormatter<
            MAX_VPOP_CHECKPOINT_BYTES>>(encoded);

    if (!stream.empty() || encoded.empty()) {

        throw dbwrapper_error{
            "Invalid VPoP checkpoint storage encoding"};
    }

    DataStream canonical{};
    canonical << encoded;

    if (canonical.str() != raw_checkpoint) {

        throw dbwrapper_error{
            "Noncanonical VPoP checkpoint storage"};
    }

    const auto digest =
        VPoPCheckpointPublicationDigest(
            block, expected_state, encoded);

    DataStream publication{};
    publication << digest;

    if (publication.str() != raw_publication) {

        throw dbwrapper_error{
            "VPoP checkpoint publication digest mismatch"};
    }

    return encoded;
}

bool CCoinsViewDB::PublishVPoPCheckpoint(
    const uint256& tip,
    const std::string& state,
    const std::string& encoded)
{
    AssertLockHeld(cs_main);

    if (!m_options.vpop_shadow_state ||
        tip.IsNull() ||
        state.empty() ||
        encoded.empty() ||
        encoded.size() > MAX_VPOP_CHECKPOINT_BYTES) {

        throw dbwrapper_error{
            "Invalid VPoP checkpoint publication"};
    }

    // The existing committed-state accessor refuses
    // an interrupted chainstate transition.
    const auto committed = GetVPoPShadowState();

    if (!committed ||
        committed->first != tip ||
        committed->second != state) {

        throw dbwrapper_error{
            "VPoP checkpoint committed state mismatch"};
    }

    std::string format;

    if (!m_db->ReadRaw(DB_CHAINSTATE_FORMAT, format) ||
        format != std::string(
            1, CHAINSTATE_FORMAT_VPOP_SHADOW)) {

        throw dbwrapper_error{
            "VPoP checkpoint format mismatch"};
    }

    const auto checkpoint_key =
        std::make_pair(DB_VPOP_CHECKPOINT, tip);

    const auto publication_key =
        std::make_pair(DB_VPOP_PUBLICATION, tip);

    // Bind publication to the exact block, committed
    // snapshot and complete encoded checkpoint.
    const auto digest =
        VPoPCheckpointPublicationDigest(
            tip, state, encoded);

    DataStream expected_checkpoint{};
    expected_checkpoint << encoded;

    DataStream expected_publication{};
    expected_publication << digest;

    const auto check_existing = [&] {

        std::string actual_checkpoint;
        std::string actual_publication;

        if (!m_db->ReadRaw(
                checkpoint_key, actual_checkpoint) ||
            !m_db->ReadRaw(
                publication_key, actual_publication) ||
            actual_checkpoint !=
                expected_checkpoint.str() ||
            actual_publication !=
                expected_publication.str()) {

            throw dbwrapper_error{
                "Conflicting VPoP checkpoint publication"};
        }
    };

    const bool have_checkpoint =
        m_db->Exists(checkpoint_key);

    const bool have_publication =
        m_db->Exists(publication_key);

    // Never silently repair an incomplete pair.
    if (have_checkpoint != have_publication) {

        throw dbwrapper_error{
            "Incomplete VPoP checkpoint publication"};
    }

    if (have_checkpoint) {

        check_existing();

        return true;
    }

    // Publish both records in one synchronous batch.
    // This does not modify B, F, H, V or U.
    CDBBatch batch(*m_db);

    batch.Write(checkpoint_key, encoded);
    batch.Write(publication_key, digest);

    if (!m_db->WriteBatch(batch, /*fSync=*/true)) {

        throw dbwrapper_error{
            "Unable to persist VPoP checkpoint"};
    }

    check_existing();

    return false;
}

bool CCoinsViewDB::StageVPoPShadowState(
    const uint256& tip,
    std::string state,
    std::string checkpoint)
{
    if (!m_options.vpop_shadow_state ||
        tip.IsNull() ||
        state.empty() ||
        state.size() > MAX_VPOP_SHADOW_BYTES) {
        return false;
    }

    if (checkpoint.size() >
            MAX_VPOP_CHECKPOINT_BYTES) {
        return false;
    }

    m_vpop_shadow_pending.emplace(
        tip, std::move(state));

    m_vpop_checkpoint_pending =
        std::move(checkpoint);

    return true;
}

std::optional<std::pair<uint256, std::string>>
CCoinsViewDB::GetVPoPShadowState() const
{
    if (!m_options.vpop_shadow_state) {
        return std::nullopt;
    }

    // An interrupted database transition is not
    // a committed state, even if an old record exists.
    if (m_db->Exists(DB_HEAD_BLOCKS)) {
        return std::nullopt;
    }

    const auto best = GetBestBlock();

    if (best.IsNull()) {
        if (m_db->Exists(DB_VPOP_SHADOW)) {
            throw dbwrapper_error{
                "VPoP shadow state has no committed tip"};
        }
        return std::nullopt;
    }

    std::pair<uint256, std::string> record;

    if (!m_db->Read(DB_VPOP_SHADOW, record) ||
        record.first != best ||
        record.second.empty() ||
        record.second.size() > MAX_VPOP_SHADOW_BYTES) {
        throw dbwrapper_error{
            "Missing or inconsistent VPoP shadow state"};
    }

    if (auto* ay = AYRewardDB::Get(this)) {

        ay->loaded.reset();
        ay->read = true;

        if (m_db->Exists(AYRewardDB::KEY)) {

            AYRewardDB::Record reward;

            if (!m_db->Read(AYRewardDB::KEY, reward) ||
                !AYRewardDB::Valid(reward) ||
                reward.first != best) {

                throw dbwrapper_error{
                    "Invalid persistent reward record"};
            }

            ay->loaded = std::move(reward);

            ay->loaded_history.clear();
            ay->history_verified = false;

            if (m_db->Exists(
                    AYRewardDB::HISTORY_KEY)) {

                AYRewardDB::StoredHistory history;

                if (!m_db->Read(
                        AYRewardDB::HISTORY_KEY,
                        history) ||
                    !BAValidHistory(history.second) ||
                    history.second.front() !=
                        ay->loaded->second ||
                    history.first !=
                        BARewardHistoryDigest(
                            best,
                            ay->loaded->second,
                            history.second)) {

                    throw dbwrapper_error{
                        "Invalid persistent reward history"
                    };
                }

                ay->loaded_history =
                    std::move(history.second);

                ay->history_verified = true;
            }

        }
    }

    return record;
}

bool CCoinsViewDB::BatchWrite(CoinsViewCacheCursor& cursor, const uint256 &hashBlock) {
    CDBBatch batch(*m_db);
    size_t count = 0;
    size_t changed = 0;
    assert(!hashBlock.IsNull());

    auto* ay_context = AYRewardDB::Get(this);

    if (ay_context && m_options.vpop_shadow_state) {

        if (!ay_context->staged ||
            !AYRewardDB::Valid(*ay_context->staged) ||
            ay_context->staged->first != hashBlock) {

            LogError("VPOP_AY_INVALID_STAGE");
            return false;
        }
    }

    
    if (ay_context &&
        m_options.vpop_shadow_state) {

        if (!BAValidHistory(ay_context->history) ||
            ay_context->history.front() !=
                ay_context->staged->second) {

            LogError("VPOP_BA_INVALID_HISTORY");
            return false;
        }
    }

    const bool has_changes{cursor.Begin() != cursor.End()};
    size_t batches_written{0};
    const auto crash = [] {
        LogPrintf("Simulating deterministic chainstate crash.\n");
        _Exit(1);
    };
    if (has_changes && m_options.simulate_crash_after_batch == 0) crash();

    // Validate staged metadata before consuming any
    // dirty cache entries or writing a database batch.
    if (m_options.vpop_shadow_state) {

        if (!m_vpop_shadow_pending ||
            m_vpop_shadow_pending->first != hashBlock) {
            return false;
        }

        if (m_db->Exists(DB_HEAD_BLOCKS)) {

            const auto heads = GetHeadBlocks();

            if (heads.size() != 2 ||
                heads[0] != hashBlock ||
                !GetBestBlock().IsNull()) {
                return false;
            }
        }

    } else if (m_db->Exists(DB_VPOP_SHADOW)) {

        return false;
    }

    std::optional<uint256> checkpoint_digest;
    bool publish_checkpoint{false};
    const char* checkpoint_action{nullptr};

    const auto checkpoint_key =
        std::make_pair(DB_VPOP_CHECKPOINT, hashBlock);

    const auto publication_key =
        std::make_pair(DB_VPOP_PUBLICATION, hashBlock);

    if (m_options.vpop_shadow_state &&
        !m_vpop_checkpoint_pending.empty()) {

        checkpoint_digest =
            VPoPCheckpointPublicationDigest(
                hashBlock,
                m_vpop_shadow_pending->second,
                m_vpop_checkpoint_pending);

        const bool have_checkpoint =
            m_db->Exists(checkpoint_key);

        const bool have_publication =
            m_db->Exists(publication_key);

        if (!have_checkpoint && !have_publication) {

            publish_checkpoint = true;
            checkpoint_action = "written";

        } else {

            DataStream expected_checkpoint{};
            expected_checkpoint <<
                m_vpop_checkpoint_pending;

            DataStream expected_publication{};
            expected_publication <<
                *checkpoint_digest;

            std::string actual_checkpoint;
            std::string actual_publication;

            if (have_checkpoint &&
                have_publication &&
                m_db->ReadRaw(
                    checkpoint_key, actual_checkpoint) &&
                m_db->ReadRaw(
                    publication_key, actual_publication) &&
                actual_checkpoint ==
                    expected_checkpoint.str() &&
                actual_publication ==
                    expected_publication.str()) {

                checkpoint_action = "reused";

            } else {

                // Checkpoints remain optional.
                // Do not alter damaged cache records.
                checkpoint_action = "skipped";

                LogWarning(
                    "VPoP checkpoint commit skipped: conflicting or incomplete publication for %s",
                    hashBlock.ToString());
            }
        }
    }

    uint256 old_tip = GetBestBlock();
    if (old_tip.IsNull()) {
        // We may be in the middle of replaying.
        std::vector<uint256> old_heads = GetHeadBlocks();
        if (old_heads.size() == 2) {
            if (old_heads[0] != hashBlock) {
                LogPrintLevel(BCLog::COINDB, BCLog::Level::Error, "The coins database detected an inconsistent state, likely due to a previous crash or shutdown. You will need to restart virtualcoind with the -reindex-chainstate or -reindex configuration option.\n");
            }
            assert(old_heads[0] == hashBlock);
            old_tip = old_heads[1];
        }
    }

    if (m_options.vpop_shadow_state) {

        if (!old_tip.IsNull()) {

            std::pair<uint256, std::string> previous;

            if (!m_db->Read(DB_VPOP_SHADOW, previous) ||
                previous.first != old_tip ||
                previous.second.empty() ||
                previous.second.size() >
                    MAX_VPOP_SHADOW_BYTES) {
                return false;
            }

        } else if (m_db->Exists(DB_VPOP_SHADOW)) {

            return false;
        }
    }

    // In the first batch, mark the database as being in the middle of a
    // transition from old_tip to hashBlock.
    // A vector is used for future extensibility, as we may want to support
    // interrupting after partial writes from multiple independent reorgs.
    batch.Erase(DB_BEST_BLOCK);
    batch.Write(DB_HEAD_BLOCKS, Vector(hashBlock, old_tip));

    if (m_options.vpop_shadow_state) {
        batch.Write(
            DB_CHAINSTATE_FORMAT,
            CHAINSTATE_FORMAT_VPOP_SHADOW);
    }

    for (auto it{cursor.Begin()}; it != cursor.End();) {
        if (it->second.IsDirty()) {
            CoinEntry entry(&it->first);
            if (it->second.coin.IsSpent()) {
                batch.Erase(entry);
            } else {
                batch.Write(entry, it->second.coin);
            }

            changed++;
        }
        count++;
        it = cursor.NextAndMaybeErase(*it);
        if (batch.ApproximateSize() > m_options.batch_write_bytes) {
            LogDebug(BCLog::COINDB, "Writing partial batch of %.2f MiB\n", batch.ApproximateSize() * (1.0 / 1048576.0));

            m_db->WriteBatch(batch);
            batch.Clear();
            ++batches_written;
            if (has_changes && m_options.simulate_crash_after_batch == batches_written) crash();
            if (m_options.simulate_crash_ratio) {
                static FastRandomContext rng;
                if (rng.randrange(m_options.simulate_crash_ratio) == 0) {
                    LogPrintf("Simulating a crash. Goodbye.\n");
                    _Exit(0);
                }
            }
        }
    }

    // In the last batch, mark the database as consistent with hashBlock again.
    if (has_changes && m_options.simulate_crash_before_final) crash();
    batch.Erase(DB_HEAD_BLOCKS);
    batch.Write(DB_BEST_BLOCK, hashBlock);

    if (m_options.vpop_shadow_state) {

        if (ay_context && ay_context->staged) {

            batch.Write(
                AYRewardDB::KEY,
                *ay_context->staged
            );

            const auto ba_digest =
                BARewardHistoryDigest(
                    hashBlock,
                    ay_context->staged->second,
                    ay_context->history
                );

            batch.Write(
                AYRewardDB::HISTORY_KEY,
                std::make_pair(
                    ba_digest,
                    ay_context->history
                )
            );


        } else {

            // A recovery path without a staged reward
            // must never retain a different tip's record.
            batch.Erase(AYRewardDB::KEY);
            batch.Erase(AYRewardDB::HISTORY_KEY);
        }
    }
    batch.Write(
        DB_CHAINSTATE_FORMAT,
        m_options.vpop_shadow_state
            ? CHAINSTATE_FORMAT_VPOP_SHADOW
            : CHAINSTATE_FORMAT_CURRENT);

    // The new shadow state and best-block marker become
    // committed in the same final LevelDB write batch.
    if (m_options.vpop_shadow_state) {
        batch.Write(
            DB_VPOP_SHADOW,
            *m_vpop_shadow_pending);

        if (publish_checkpoint) {

            batch.Write(
                checkpoint_key,
                m_vpop_checkpoint_pending);

            batch.Write(
                publication_key,
                *checkpoint_digest);
        }
    }

    LogDebug(BCLog::COINDB, "Writing final batch of %.2f MiB\n", batch.ApproximateSize() * (1.0 / 1048576.0));
    bool ret = m_db->WriteBatch(
        batch,
        /*fSync=*/m_options.vpop_shadow_state);

    if (ret && m_options.vpop_shadow_state) {

        if (ay_context && ay_context->staged) {

            AYRewardDB::Record actual;

            if (!m_db->Read(AYRewardDB::KEY, actual) ||
                actual != *ay_context->staged) {

                LogError("VPOP_AY_READBACK_FAILED");
                return false;
            }

            
            AYRewardDB::StoredHistory saved_history;

            if (!m_db->Read(
                    AYRewardDB::HISTORY_KEY,
                    saved_history) ||
                saved_history.second !=
                    ay_context->history ||
                saved_history.first !=
                    BARewardHistoryDigest(
                        hashBlock,
                        actual.second,
                        saved_history.second)) {

                LogError("VPOP_BA_READBACK_FAILED");
                return false;
            }

            LogInfo(
                "VPOP_BA_COMMIT snapshots=%d\n",
                static_cast<int>(
                    saved_history.second.size()
                )
            );

            ay_context->committed = true;


            LogInfo(
                "VPOP_AY_COMMIT tip=%s bytes=%d\n",
                hashBlock.ToString(),
                static_cast<int>(actual.second.size())
            );
        }

        if (checkpoint_action) {

            LogInfo(
                "VPoP checkpoint commit: action=%s child=%s bytes=%d",
                checkpoint_action,
                hashBlock.ToString(),
                static_cast<int>(
                    m_vpop_checkpoint_pending.size())
            );
        }

        m_vpop_shadow_pending.reset();
        m_vpop_checkpoint_pending.clear();
    }
    LogDebug(BCLog::COINDB, "Committed %u changed transaction outputs (out of %u) to coin database...\n", (unsigned int)changed, (unsigned int)count);
    return ret;
}

size_t CCoinsViewDB::EstimateSize() const
{
    return m_db->EstimateSize(DB_COIN, uint8_t(DB_COIN + 1));
}

/** Specialization of CCoinsViewCursor to iterate over a CCoinsViewDB */
class CCoinsViewDBCursor: public CCoinsViewCursor
{
public:
    // Prefer using CCoinsViewDB::Cursor() since we want to perform some
    // cache warmup on instantiation.
    CCoinsViewDBCursor(CDBIterator* pcursorIn, const uint256&hashBlockIn):
        CCoinsViewCursor(hashBlockIn), pcursor(pcursorIn) {}
    ~CCoinsViewDBCursor() = default;

    bool GetKey(COutPoint &key) const override;
    bool GetValue(Coin &coin) const override;

    bool Valid() const override;
    void Next() override;

private:
    std::unique_ptr<CDBIterator> pcursor;
    std::pair<char, COutPoint> keyTmp;

    friend class CCoinsViewDB;
};

std::unique_ptr<CCoinsViewCursor> CCoinsViewDB::Cursor() const
{
    auto i = std::make_unique<CCoinsViewDBCursor>(
        const_cast<CDBWrapper&>(*m_db).NewIterator(), GetBestBlock());
    /* It seems that there are no "const iterators" for LevelDB.  Since we
       only need read operations on it, use a const-cast to get around
       that restriction.  */
    i->pcursor->Seek(DB_COIN);
    // Cache key of first record
    if (i->pcursor->Valid()) {
        CoinEntry entry(&i->keyTmp.second);
        i->pcursor->GetKey(entry);
        i->keyTmp.first = entry.key;
    } else {
        i->keyTmp.first = 0; // Make sure Valid() and GetKey() return false
    }
    return i;
}

namespace {
class CacheLockedCoinsCursor final : public CCoinsViewCursor
{
    // Destroy the iterator before releasing the cache-reopen lock.
    std::unique_lock<std::mutex> m_lock;
    std::unique_ptr<CCoinsViewCursor> m_cursor;
public:
    CacheLockedCoinsCursor(std::unique_lock<std::mutex> lock, std::unique_ptr<CCoinsViewCursor> cursor)
        : CCoinsViewCursor(cursor->GetBestBlock()), m_lock(std::move(lock)), m_cursor(std::move(cursor)) {}
    bool GetKey(COutPoint& key) const override { return m_cursor->GetKey(key); }
    bool GetValue(Coin& coin) const override { return m_cursor->GetValue(coin); }
    bool Valid() const override { return m_cursor->Valid(); }
    void Next() override { m_cursor->Next(); }
};
}

std::unique_ptr<CCoinsViewCursor> CCoinsViewDB::CursorWithCacheLock() const
{
    AssertLockHeld(cs_main);
    std::unique_lock lock{m_cursor_mutex};
    auto cursor{Cursor()};
    return std::make_unique<CacheLockedCoinsCursor>(std::move(lock), std::move(cursor));
}

bool CCoinsViewDBCursor::GetKey(COutPoint &key) const
{
    // Return cached key
    if (keyTmp.first == DB_COIN) {
        key = keyTmp.second;
        return true;
    }
    return false;
}

bool CCoinsViewDBCursor::GetValue(Coin &coin) const
{
    return pcursor->GetValue(coin);
}

bool CCoinsViewDBCursor::Valid() const
{
    return keyTmp.first == DB_COIN;
}

void CCoinsViewDBCursor::Next()
{
    pcursor->Next();
    CoinEntry entry(&keyTmp.second);
    if (!pcursor->Valid() || !pcursor->GetKey(entry)) {
        keyTmp.first = 0; // Invalidate cached key after last record so that Valid() and GetKey() return false
    } else {
        keyTmp.first = entry.key;
    }
}
