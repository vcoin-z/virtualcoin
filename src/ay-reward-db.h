#include <vector>
#pragma once

#include <uint256.h>

#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>

namespace AYRewardDB {

inline constexpr uint8_t KEY{'R'};

inline constexpr size_t LIMIT{
    16U * 1024U * 1024U
};

using Record = std::pair<uint256, std::string>;


inline constexpr uint8_t HISTORY_KEY{'D'};

inline constexpr size_t HISTORY_CAPACITY{64};

inline constexpr size_t HISTORY_BYTES{
    32U * 1024U * 1024U
};

using History = std::vector<std::string>;

using StoredHistory =
    std::pair<uint256, History>;

struct Context {

    History history;
    History loaded_history;

    bool history_verified{false};

    const void* database{nullptr};
    std::optional<Record> staged;
    std::optional<Record> loaded;
    bool committed{false};
    bool read{false};
};

inline thread_local Context* current{nullptr};

class Scope {
private:
    Context* previous;

public:
    explicit Scope(Context& context)
        : previous(current)
    {
        current = &context;
    }

    ~Scope()
    {
        current = previous;
    }

    Scope(const Scope&) = delete;
    Scope& operator=(const Scope&) = delete;
};

inline Context* Get(const void* db)
{
    return current && current->database == db
        ? current
        : nullptr;
}

inline bool Valid(const Record& record)
{
    return !record.first.IsNull()
        && !record.second.empty()
        && record.second.size() <= LIMIT;
}

} // namespace AYRewardDB
