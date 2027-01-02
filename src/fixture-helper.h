#include "reward-policy.h"
#include <cassert>
#include <iostream>
#include <stdexcept>

namespace P = RewardPrototype;
namespace R = VirtualCoinRegistry;

std::string tag(unsigned n)
{
    const auto s=std::to_string(n);

    return std::string(64-s.size(),'0')+s;
}

std::string script(unsigned n)
{
    // Synthetic fixture only. No actual wallet or private key.

    return "5140"+tag(n)+tag(n+1000);
}

struct Fixture {
    R::State registry;
    P::Bindings bindings;
};

Fixture fixture(unsigned count)
{
    Fixture f;

    f.registry = R::Genesis(tag(800000));

    f.registry.height = 3296;

    for (unsigned i=1;i<=count;++i) {

        R::Participant p;

        p.bond=tag(1000+i)+":0";

        p.registered_slot=100;

        for(int slot=400;slot<=659;++slot)
            p.heartbeats.insert(slot);

        auto id=tag(i);

        f.registry.records.emplace(id,p);

        f.bindings.emplace(
            id,P::Binding{p.bond,script(i)}
        );
    }

    R::ValidateState(f.registry);

    return f;
}

struct Replay {

    R::State registry;

    P::State account;

    P::Credits expected_pending;

    CAmount expected_settled{0};
    CAmount expected_unissued{0};
    CAmount original_spent_credit{0};

    bool operator==(const Replay&) const = default;
};

void step(
    Replay& x,
    const P::Bindings& all,
    unsigned mode,
    unsigned count
)
{
    const int h=x.registry.height+1;

    std::vector<std::string> spends;

    if (h==3310 && count && mode!=0) {

        for (const auto& [id,p]:x.registry.records) {

            spends.push_back(p.bond);

            if(mode==1)
                break;
        }
    }

    const std::set<std::string> spent(
        spends.begin(),spends.end()
    );

    std::vector<P::Key> expected;

    if (h>=3301 && h<=3445) {

        for(const auto& [id,p]:x.registry.records) {

            if(!spent.contains(p.bond)) {

                expected.emplace_back(
                    id,all.at(id).script
                );
            }
        }
    }

    P::Bindings active_bindings;

    for(const auto& [id,p]:x.registry.records) {

        if(!spent.contains(p.bond))
            active_bindings.emplace(id,all.at(id));
    }

    auto result=P::Connect(
        x.account,
        x.registry,
        spent,
        active_bindings
    );

    CAmount allocation=
        VirtualCoinRewards::Split(h).participation;

    if(expected.empty()) {

        x.expected_unissued+=allocation;

    } else {

        const auto n=expected.size();

        std::rotate(
            expected.begin(),
            expected.begin()+h%n,
            expected.end()
        );

        for(std::size_t i=0;i<n;++i) {

            auto amount=
                allocation/static_cast<CAmount>(n) +
                (
                    static_cast<CAmount>(i) <
                    allocation%static_cast<CAmount>(n)
                );

            if(amount)
                x.expected_pending[expected[i]]+=amount;
        }
    }

    P::Credits expected_payout;

    if(h%60==0) {

        expected_payout.swap(x.expected_pending);

        for(const auto& [key,value]:expected_payout)
            x.expected_settled+=value;
    }

    if (h==3310 && count && mode!=0) {

        P::Key first{tag(1),script(1)};

        x.original_spent_credit=
            x.account.pending.at(first);

        assert(
            result.state.pending.at(first) ==
            x.original_spent_credit
        );
    }

    if(h==3360 && count && mode!=0) {

        assert(
            result.payout.at({tag(1),script(1)}) ==
            x.original_spent_credit
        );
    }

    assert(result.payout==expected_payout);

    assert(result.state.pending==x.expected_pending);

    assert(result.state.settled==x.expected_settled);

    assert(result.state.unissued==x.expected_unissued);

    x.account=std::move(result.state);

    x.registry=R::Connect(
        x.registry,
        tag(800000+h),
        spends,
        {}
    );
}

