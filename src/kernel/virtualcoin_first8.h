// VirtualCoin 4.71 candidate. One verified history, pending independent release approval.
// Manifest SHA-256 fbec149d9b1098bc0d3649e687c2d10bf215dd5c3b172581fe4557025e1710b2
// Consensus record SHA-256 bd81ad9ec8fab16dd87deb64b6f2296cfa67ff3bff1f4e390517044b4005d9d8
#ifndef VIRTUALCOIN_FIRST8_H
#define VIRTUALCOIN_FIRST8_H
#include <consensus/params.h>
#include <kernel/messagestartchars.h>
#include <kernel/virtualcoin_payee.h>
#include <stdexcept>

namespace virtualcoin_launch {
static_assert(kDecision == "bd81ad9ec8fab16dd87deb64b6f2296cfa67ff3bff1f4e390517044b4005d9d8", "Prefix and payee headers use different decisions");
inline void Bind(Consensus::Params& consensus, const uint256& genesis, const MessageStartChars& magic)
{
    const MessageStartChars expected{0xcf, 0x07, 0x7c, 0x45};
    static_assert(Consensus::Params::LAST_LAUNCH_HEIGHT == 8);
    static constexpr Consensus::Params::LaunchIDs ids{
        uint256{"842f63d32a5d81b244b70decac4e16f02c916d04d18be9ffe73e26b8b6b166f0"},
        uint256{"bc929e1e2479cedd77020bd4402fa9bf1e2a25f29c5c97bc9d9fc751e2310b16"},
        uint256{"42acf3b13ed4d90da7f6edce7c6b144d0bf1780652007a080fe184228bd44da9"},
        uint256{"7f3385727dd5e85d0cfa0132b1f0ca4b85ef891c5805979f4cd4726fd3a726a3"},
        uint256{"2d7c0df2f67befb50ad5f2d1e0ce806c7905126a064751f73c8a63a3a3994eb1"},
        uint256{"958534422ee0e8e7ae7c252dc3cb5fbacac78595c01ed7b0ecde6b59e1981043"},
        uint256{"24e6fef35cda52e50e7c040519130f212f8c8d0aae214ead7c7976b622b8dde8"},
        uint256{"b5b59d025f477115fb6a376c6259122d345107eebc61438663dcdfa6e06f2aa7"},
        uint256{"efa9beea83f7797e684178f71cd79fc65708f880b067f013189f5eda96294f46"}
    };
    if (magic != expected || genesis != ids[0] || consensus.hashGenesisBlock != ids[0]) {
        throw std::runtime_error("VirtualCoin genesis or network mismatch");
    }
    for (unsigned i = 0; i < ids.size(); ++i) {
        if (ids[i].IsNull()) throw std::runtime_error("Missing launch block ID");
        for (unsigned j = 0; j < i; ++j) {
            if (ids[i] == ids[j]) throw std::runtime_error("Duplicate launch block ID");
        }
    }
    consensus.launch_ids = ids;
}
} // namespace virtualcoin_launch
#endif
