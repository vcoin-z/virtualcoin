// Compile against the generated C++ headers. No node, wallet, RPC or signing.
#include <kernel/virtualcoin_first8.h>
#include <kernel/virtualcoin_payee.h>
#include <cassert>
#include <iostream>
#include <stdexcept>
#ifdef NDEBUG
#error The native predicate audit must have assertions enabled
#endif

int main() {
    using namespace virtualcoin_launch;
    Consensus::Params p{};
    constexpr uint256 root{"842f63d32a5d81b244b70decac4e16f02c916d04d18be9ffe73e26b8b6b166f0"};
    const MessageStartChars wire{0xcf, 7, 0x7c, 0x45};
    p.hashGenesisBlock=root;
    p.nPQStartHeight=1;
    Bind(p,root,wire);
    SetPayee(p,wire);
    assert(p.launch_ids && p.virtualcoinTreasuryCommitment == kCommitment);
    assert(!p.fVirtualCoinTreasuryTest && !p.fVirtualCoinMonetaryPolicy);
    auto rejects=[&](Consensus::Params x) {
        try { SetPayee(x,wire); } catch (const std::runtime_error&) { return true; }
        return false;
    };
    auto bad=p;
    bad.virtualcoinTreasuryCommitment->at(12)^=1;
    assert(rejects(bad));
    bad=p;
    bad.nPQStartHeight=2;
    assert(rejects(bad));
    bad=p;
    bad.fVirtualCoinMonetaryPolicy=true;
    assert(rejects(bad)); // A policy cannot be preselected before identity checks.
    p.fVirtualCoinMonetaryPolicy=true;
    assert(p.launch_ids && !p.fVirtualCoinTreasuryTest && p.virtualcoinTreasuryCommitment==kCommitment);
    struct Output { CAmount nValue; std::vector<unsigned char> scriptPubKey; };
    std::vector<Output> out{{19*COIN,p.launch_payee},{0,{0x6a,0}}};
    const auto& ids=*p.launch_ids;
    uint256 prev{};
    static_assert(Consensus::Params::LAST_LAUNCH_HEIGHT == 8);
    assert(ids.size()==9 && ids[0]==root && !p.IsLaunchPayment(0) && !p.IsLaunchPayment(9));
    assert(!p.IsLaunchPayment(-1) && !p.IsLaunchPayment(10));
    assert(!p.MatchesLaunchBlock(-1,root,uint256{}));
    for(int h=0;h<=8;++h) {
        assert(p.MatchesLaunchBlock(h,ids[h],prev));
        auto alt=ids[h];
        *alt.begin()^=1;
        assert(!p.MatchesLaunchBlock(h,alt,prev));
        assert(!p.MatchesLaunchBlock(h,uint256{},prev));
        auto wrong=prev;
        *wrong.begin()^=1;
        assert(!p.MatchesLaunchBlock(h,ids[h],wrong));
        prev=ids[h];
        if (!h) continue;
        assert(p.IsLaunchPayment(h) && p.LaunchPaymentMatches(h,1,0,out));
        assert(!p.LaunchPaymentMatches(h,2,0,out) && !p.LaunchPaymentMatches(h,1,1,out));
        out[0].nValue=20*COIN;
        assert(!p.LaunchPaymentMatches(h,1,0,out));
        out[0].nValue=19*COIN;
        out[0].scriptPubKey.back()^=1;
        assert(!p.LaunchPaymentMatches(h,1,0,out));
        out[0].scriptPubKey.back()^=1;
    }
    out.push_back(out[0]);
    assert(!p.LaunchPaymentMatches(1,1,0,out));
    assert(p.MatchesLaunchBlock(9,uint256{81},ids[8]));
    assert(p.MatchesLaunchBlock(9,uint256{82},ids[8]));
    assert(!p.MatchesLaunchBlock(9,uint256{81},ids[7]));
    assert(!p.MatchesLaunchBlock(9,uint256{81},uint256{}));
    assert(p.MatchesLaunchBlock(10,uint256{83},uint256{81}));
    assert(p.LaunchPaymentMatches(9,2,1,out)); // The special rule ends at 8.
    auto other=wire;
    other[1]^=1;
    bool rejected=false;
    try { Bind(p,root,other); } catch (const std::runtime_error&) { rejected=true; }
    assert(rejected);
    rejected=false;
    try { Bind(p,uint256{1},wire); } catch (const std::runtime_error&) { rejected=true; }
    assert(rejected);
    std::cout << "PASS six keys, scripts, payment rules, IDs 0-8 and link to height 9\n";
}
