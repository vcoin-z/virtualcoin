#pragma once

#include <algorithm>
#include <cstdint>
#include <stdexcept>
#include <vector>

namespace VirtualCoinCarrier {

using Bytes = std::vector<unsigned char>;

constexpr size_t PUBLIC_KEY_SIZE{1313};
constexpr size_t PREFIX_SIZE{110 + PUBLIC_KEY_SIZE};
constexpr size_t HEADER_SIZE{PREFIX_SIZE + 2};

constexpr size_t MAX_SIGNATURE_SIZE{5000};
constexpr size_t MAX_PAYLOAD_SIZE{
    HEADER_SIZE + MAX_SIGNATURE_SIZE
};

inline void Require(bool condition, const char* error)
{
    if (!condition) {
        throw std::invalid_argument(error);
    }
}

inline unsigned int ReadLE16(
    const Bytes& input, size_t offset)
{
    Require(
        offset <= input.size() &&
        input.size() - offset >= 2,
        "Truncated length"
    );

    return unsigned(input[offset]) |
        (unsigned(input[offset + 1]) << 8);
}

inline bool Nonzero(
    const Bytes& data,
    size_t offset,
    size_t length)
{
    Require(
        offset <= data.size() &&
        length <= data.size() - offset,
        "Truncated field"
    );

    return std::any_of(
        data.begin() + offset,
        data.begin() + offset + length,
        [](unsigned char c) {
            return c != 0;
        }
    );
}

struct Event {
    Bytes prefix;
    Bytes signature;
};

inline Event DecodePayload(const Bytes& payload)
{
    Require(
        payload.size() >= HEADER_SIZE + 1 &&
        payload.size() <= MAX_PAYLOAD_SIZE,
        "Invalid payload size"
    );

    Require(
        payload[0] == 'V' &&
        payload[1] == 'C' &&
        payload[2] == 'V' &&
        payload[3] == 'P',
        "Wrong protocol identifier"
    );

    Require(
        payload[4] == 1,
        "Unsupported protocol version"
    );

    Require(
        payload[5] == 'R' ||
        payload[5] == 'H',
        "Unknown event type"
    );

    Require(
        Nonzero(payload, 6, 32),
        "Null chain identifier"
    );

    Require(
        Nonzero(payload, 38, 32),
        "Null branch anchor"
    );

    Require(
        Nonzero(payload, 74, 32),
        "Null collateral transaction"
    );

    // ML-DSA-44 scheme prefix.
    Require(
        payload[110] == 9,
        "Unsupported public-key scheme"
    );

    const auto signature_size =
        ReadLE16(payload, PREFIX_SIZE);

    Require(
        signature_size > 0 &&
        signature_size <= MAX_SIGNATURE_SIZE,
        "Invalid signature length"
    );

    Require(
        payload.size() ==
            HEADER_SIZE + signature_size,
        "Truncated or trailing payload bytes"
    );

    Event event;

    event.prefix.assign(
        payload.begin(),
        payload.begin() + PREFIX_SIZE
    );

    event.signature.assign(
        payload.begin() + HEADER_SIZE,
        payload.end()
    );

    return event;
}

inline Bytes EncodePayload(const Event& event)
{
    Require(
        event.prefix.size() == PREFIX_SIZE,
        "Invalid prefix size"
    );

    Require(
        !event.signature.empty() &&
        event.signature.size() <= MAX_SIGNATURE_SIZE,
        "Invalid signature size"
    );

    Bytes result = event.prefix;

    const auto length = event.signature.size();

    result.push_back(length & 0xff);
    result.push_back((length >> 8) & 0xff);

    result.insert(
        result.end(),
        event.signature.begin(),
        event.signature.end()
    );

    DecodePayload(result);

    return result;
}

inline Bytes EncodeScript(const Event& event)
{
    const auto payload = EncodePayload(event);

    Bytes script{
        0x6a, // OP_RETURN
        0x4d  // OP_PUSHDATA2
    };

    script.push_back(payload.size() & 0xff);

    script.push_back(
        (payload.size() >> 8) & 0xff
    );

    script.insert(
        script.end(),
        payload.begin(),
        payload.end()
    );

    return script;
}

inline Event DecodeScript(
    const Bytes& script,
    int64_t value)
{
    Require(
        value == 0,
        "Nonzero VPoP carrier output"
    );

    Require(
        script.size() >= HEADER_SIZE + 5 &&
        script.size() <= MAX_PAYLOAD_SIZE + 4,
        "Invalid carrier script size"
    );

    Require(
        script[0] == 0x6a &&
        script[1] == 0x4d,
        "Noncanonical carrier script"
    );

    Require(
        ReadLE16(script, 2) ==
            script.size() - 4,
        "Carrier push length mismatch"
    );

    const Bytes payload(
        script.begin() + 4,
        script.end()
    );

    auto event = DecodePayload(payload);

    Require(
        EncodeScript(event) == script,
        "Noncanonical event encoding"
    );

    return event;
}

} // namespace VirtualCoinCarrier
