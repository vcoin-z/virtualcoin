// Copyright (c) 2024-present The Tidecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/yespower/virtualcoin_pow.h>

#include <crypto/yespower/yespower.h>

bool VirtualCoinYespowerHash(std::span<const unsigned char> input, uint256& out)
{
    static const yespower_params_t yespower_virtualcoin = {
        YESPOWER_1_0,
        2048,
        8,
        nullptr,
        0,
    };

    static_assert(sizeof(yespower_binary_t) == uint256::size());
    static_assert(alignof(yespower_binary_t) == 1);

    auto* out_ptr = reinterpret_cast<yespower_binary_t*>(out.begin());
    // Explicit per-thread ownership releases dynamically
    // allocated Yespower memory when a worker exits.
    struct Scratch {
        yespower_local_t local{};
        bool ready{yespower_init_local(&local) == 0};

        ~Scratch()
        {
            if (ready) {
                (void)yespower_free_local(&local);
            }
        }

        Scratch() = default;
        Scratch(const Scratch&) = delete;
        Scratch& operator=(const Scratch&) = delete;
    };

    static thread_local Scratch scratch;

    if (!scratch.ready ||
        yespower(&scratch.local,
                 input.data(),
                 input.size(),
                 &yespower_virtualcoin,
                 out_ptr) != 0) {
        return false;
    }
    return true;
}
