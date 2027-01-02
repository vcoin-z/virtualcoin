#pragma once

// Standalone experimental codec.
// Not linked into the production daemon or database.

#include "reward-policy.h"
#include <cstdint>
#include <string_view>

namespace PrototypeCodec {

namespace P=RewardPrototype;
namespace R=VirtualCoinRegistry;

constexpr std::size_t LIMIT=1024*1024;
constexpr std::size_t HEADER=100;
constexpr std::size_t ITEM=106;

struct Record {

    std::string tip,parent;

    P::State state;

    bool operator==(const Record&) const = default;
};

inline void Count(std::size_t n)
{
    R::Require(
        n<=R::MAX_IDENTITIES*VirtualCoinVPoP::EPOCH_BLOCKS &&
        n<=(LIMIT-HEADER)/ITEM,
        "Prototype record capacity"
    );
}

inline void Put(
    std::string& out,
    std::uint64_t v,
    unsigned n
)
{
    for(unsigned i=0;i<n;++i)
        out.push_back(
            static_cast<char>((v>>(8*i))&255)
        );
}

inline unsigned Nibble(char c)
{
    R::Require(
        (c>='0'&&c<='9')||(c>='a'&&c<='f'),
        "Invalid prototype hex"
    );

    return c<='9'?c-'0':c-'a'+10;
}

inline void Hex(
    std::string& out,
    const std::string& hex,
    std::size_t n
)
{
    R::Require(
        hex.size()==2*n,
        "Invalid prototype hex length"
    );

    for(std::size_t i=0;i<n;++i)
        out.push_back(
            static_cast<char>(
                16*Nibble(hex[2*i])+Nibble(hex[2*i+1])
            )
        );
}

struct Reader {

    std::string_view raw;

    std::size_t pos{0};

    std::string_view Take(std::size_t n)
    {
        R::Require(
            n<=raw.size()-pos,
            "Truncated prototype record"
        );

        auto part=raw.substr(pos,n);

        pos+=n;

        return part;
    }

    std::uint64_t U(unsigned n)
    {
        auto bytes=Take(n);

        std::uint64_t v=0;

        for(unsigned i=0;i<n;++i)
            v|=std::uint64_t(
                static_cast<unsigned char>(bytes[i])
            )<<(8*i);

        return v;
    }

    std::string Hex(std::size_t n)
    {
        static constexpr char digit[]="0123456789abcdef";

        std::string result;

        for(unsigned char c:Take(n)) {

            result+=digit[c>>4];

            result+=digit[c&15];
        }

        return result;
    }

    CAmount Amount()
    {
        const auto v=U(8);

        R::Require(
            v<=static_cast<std::uint64_t>(
                VirtualCoinRewards::SUPPLY_LIMIT
            ),
            "Invalid prototype amount"
        );

        return static_cast<CAmount>(v);
    }
};

inline std::string Encode(const Record& r)
{
    Count(r.state.pending.size());

    P::Validate(r.state);

    std::string out="VRP1";

    out.reserve(
        HEADER+ITEM*r.state.pending.size()
    );

    Hex(out,r.tip,32);
    Hex(out,r.parent,32);

    Put(out,r.state.height,4);

    Put(out,r.state.budget,8);
    Put(out,r.state.unissued,8);
    Put(out,r.state.settled,8);

    Put(out,r.state.pending.size(),4);

    for(const auto& [key,value]:r.state.pending) {

        Hex(out,key.first,32);

        Hex(out,key.second,66);

        Put(out,value,8);
    }

    R::Require(
        out.size()==HEADER+ITEM*r.state.pending.size(),
        "Incorrect prototype record size"
    );

    return out;
}

inline Record Decode(std::string_view raw)
{
    R::Require(
        raw.size()>=HEADER && raw.size()<=LIMIT,
        "Prototype record size"
    );

    Reader rd{raw};

    R::Require(
        rd.Take(4)=="VRP1",
        "Prototype format identifier"
    );

    Record r;

    r.tip=rd.Hex(32);
    r.parent=rd.Hex(32);

    auto h=rd.U(4);

    R::Require(
        h<=static_cast<std::uint64_t>(
            std::numeric_limits<int>::max()
        ),
        "Prototype height range"
    );

    r.state.height=static_cast<int>(h);

    r.state.budget=rd.Amount();
    r.state.unissued=rd.Amount();
    r.state.settled=rd.Amount();

    const auto n=static_cast<std::size_t>(rd.U(4));

    Count(n);

    R::Require(
        raw.size()==HEADER+ITEM*n,
        "Prototype record length"
    );

    for(std::size_t i=0;i<n;++i) {

        P::Key key{
            rd.Hex(32),
            rd.Hex(66)
        };

        auto amount=rd.Amount();

        R::Require(
            r.state.pending.empty() ||
            r.state.pending.rbegin()->first<key,
            "Noncanonical prototype key order"
        );

        r.state.pending.emplace(
            std::move(key),amount
        );
    }

    R::Require(
        rd.pos==raw.size(),
        "Trailing prototype bytes"
    );

    P::Validate(r.state);

    return r;
}

inline Record Expected(
    std::string_view raw,
    const std::string& tip,
    const std::string& parent,
    int height
)
{
    auto r=Decode(raw);

    R::Require(
        r.tip==tip &&
        r.parent==parent &&
        r.state.height==height,
        "Prototype context mismatch"
    );

    return r;
}

}
