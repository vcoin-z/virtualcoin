#pragma once

#include <chrono>
#include <logging.h>

namespace VirtualCoinVPoPProfile {

class ScopeTimer
{
public:
    ScopeTimer(
        const char* operation,
        int height,
        int base = -1) noexcept
        : m_operation{operation},
          m_height{height},
          m_base{base},
          m_started{Clock::now()}
    {
    }

    ScopeTimer(const ScopeTimer&) = delete;
    ScopeTimer& operator=(const ScopeTimer&) = delete;

    ~ScopeTimer() noexcept
    {
        try {
            const auto elapsed =
                std::chrono::duration_cast<
                    std::chrono::microseconds>(
                        Clock::now() - m_started
                    ).count();

            LogInfo(
                "VPoP profile: operation=%s height=%d base=%d elapsed_us=%lld",
                m_operation,
                m_height,
                m_base,
                static_cast<long long>(elapsed)
            );
        } catch (...) {
            // Timing diagnostics must not mask verification failures.
        }
    }

private:
    using Clock = std::chrono::steady_clock;

    const char* m_operation;
    int m_height;
    int m_base;
    Clock::time_point m_started;
};

} // namespace VirtualCoinVPoPProfile
