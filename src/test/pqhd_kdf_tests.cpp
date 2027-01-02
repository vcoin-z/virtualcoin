#include <pq/pqhd_kdf.h>
#include <pq/pqhd_params.h>

#include <crypto/hex_base.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <set>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <type_traits>
#include <string_view>
#include <vector>

namespace {

template <size_t N>
std::array<uint8_t, N> ParseHexArray(std::string_view hex)
{
    const auto v = ParseHex<uint8_t>(hex);
    BOOST_REQUIRE_EQUAL(v.size(), N);
    std::array<uint8_t, N> out{};
    std::copy(v.begin(), v.end(), out.begin());
    return out;
}

} // namespace

BOOST_AUTO_TEST_SUITE(pqhd_kdf_tests)

BOOST_AUTO_TEST_CASE(secret_lifetime_and_moves)
{
    static_assert(!std::is_copy_constructible_v<pqhd::KeygenStreamBlock64>);
    static_assert(std::is_nothrow_move_constructible_v<pqhd::Node>);
    std::array<unsigned char, 32> bytes;
    bytes.fill(0x42);
    try {
        const ScopedMemoryCleanse guard{bytes.data(), bytes.size()};
        throw std::runtime_error("exception exit");
    } catch (const std::runtime_error&) {}
    BOOST_CHECK(std::ranges::all_of(bytes, [](auto b) { return b == 0; }));
    pqhd::Node original;
    original.node_secret.fill(0x42);
    original.chain_code.fill(0x24);
    pqhd::Node copy = original;
    pqhd::Node moved = std::move(original);
    // Node's move operation guarantees that the source is cleared.
    // NOLINTNEXTLINE(bugprone-use-after-move)
    BOOST_CHECK(std::ranges::all_of(original.node_secret, [](auto b) { return b == 0; }));
    BOOST_CHECK(std::ranges::all_of(original.chain_code, [](auto b) { return b == 0; }));
    BOOST_CHECK(copy.node_secret == moved.node_secret);
    BOOST_CHECK(copy.chain_code == moved.chain_code);
    original = std::move(moved);
    BOOST_CHECK(original.node_secret == copy.node_secret);
    // Check the same clearing guarantee after move assignment.
    // NOLINTNEXTLINE(bugprone-use-after-move)
    BOOST_CHECK(std::ranges::all_of(moved.node_secret, [](auto b) { return b == 0; }));
    original.Clear();
    BOOST_CHECK(std::ranges::all_of(original.chain_code, [](auto b) { return b == 0; }));
    BOOST_CHECK_EQUAL(copy.node_secret[0], 0x42);
    pqhd::KeygenStreamKey64 key;
    std::ranges::fill(key.MutableSpan(), 0x99);
    auto block = pqhd::DeriveKeygenStreamBlock(key.Span(), 0);
    const auto expected = HexStr(block.Span());
    auto moved_block = std::move(block);
    BOOST_CHECK_EQUAL(HexStr(moved_block.Span()), expected);
    // KeygenStreamBlock64 also guarantees that a moved-from source is cleared.
    // NOLINTNEXTLINE(bugprone-use-after-move)
    BOOST_CHECK(std::ranges::all_of(block.Span(), [](auto b) { return b == 0; }));
}

BOOST_AUTO_TEST_CASE(vectors_master_seed_0)
{
    const auto master_seed = ParseHexArray<32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");

    const auto seedid = pqhd::ComputeSeedID32(std::span<const uint8_t, 32>(master_seed));
    BOOST_CHECK_EQUAL(HexStr(std::span<const uint8_t, 32>(seedid)),
                      "bdf3c4824211336aa2f640f24d0dd5784d1ce1a692362f089ea5e6f2dd628db1");

    const auto master = pqhd::MakeMasterNode(std::span<const uint8_t, 32>(master_seed));
    BOOST_CHECK_EQUAL(HexStr(std::span<const uint8_t, 32>(master.node_secret)),
                      "a9a50ebf24544e3068771f7538a26b121519366cadf17db99bea9ad21bad37fb");
    BOOST_CHECK_EQUAL(HexStr(std::span<const uint8_t, 32>(master.chain_code)),
                      "5b0b797f65320063c3e98a6487e3210d4c138fbcfbfe4e6ffd1fb9e0f38351dc");
}

BOOST_AUTO_TEST_CASE(seedid_uint256_conversion_is_canonical_and_roundtrips)
{
    const auto master_seed = ParseHexArray<32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const auto seedid_be = pqhd::ComputeSeedID32(std::span<const uint8_t, 32>(master_seed));
    const auto seed_id_u256 = pqhd::SeedID32ToUint256(seedid_be);

    // Canonical SeedID32 hex and uint256 text representation must match exactly.
    BOOST_CHECK_EQUAL(seed_id_u256.ToString(), HexStr(std::span<const uint8_t, 32>(seedid_be)));

    const auto roundtrip_seedid_be = pqhd::SeedID32FromUint256(seed_id_u256);
    BOOST_CHECK(seedid_be == roundtrip_seedid_be);

    const auto computed_u256 = pqhd::ComputeSeedID32AsUint256(std::span<const uint8_t, 32>(master_seed));
    BOOST_CHECK(seed_id_u256 == computed_u256);
}

BOOST_AUTO_TEST_CASE(vectors_leaf_falcon512_receive_0)
{
    const auto master_seed = ParseHexArray<32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const auto master = pqhd::MakeMasterNode(std::span<const uint8_t, 32>(master_seed));

    constexpr uint32_t HARDENED = 0x80000000U;
    const std::array<uint32_t, 6> path{
        HARDENED | pqhd::PURPOSE_GENERIC, // purpose'
        HARDENED | pqhd::COIN_TYPE_MAIN,  // coin_type'
        HARDENED | 7U,     // scheme' (Falcon-512)
        HARDENED | 0U,     // account'
        HARDENED | 0U,     // change' (receive)
        HARDENED | 0U,     // index'
    };

    const auto leaf = pqhd::DerivePath(master, path);
    BOOST_REQUIRE(leaf);
    BOOST_CHECK_EQUAL(HexStr(std::span<const uint8_t, 32>(leaf->node_secret)),
                      "c127d0f752f08c7ea6d0397a89f679f32935cb7d6f6eda37b008babf1180135e");
    BOOST_CHECK_EQUAL(HexStr(std::span<const uint8_t, 32>(leaf->chain_code)),
                      "9213afe05da8158b1f8353e12b11198096ce4086e818a14e099f909fda03ed0c");

    const auto stream_key =
        pqhd::DeriveKeygenStreamKey(std::span<const uint8_t, 32>(leaf->node_secret),
                                    std::span<const uint32_t>(path));
    BOOST_REQUIRE(stream_key);
    BOOST_CHECK_EQUAL(
        HexStr(stream_key->Span()),
        "1984c0bfbe74248cd8914aab224bad6b97de953c808e333afbd57f12e8cc34ae"
        "ad62ba2485cfeb62d9d3e330b9ac59539a48a88a27b2720408a6a38e376af116");

    const auto block0 = pqhd::DeriveKeygenStreamBlock(stream_key->Span(), /*ctr=*/0);
    BOOST_CHECK_EQUAL(
        HexStr(std::span<const uint8_t, 64>(block0)),
        "06aff92588d20c7f46dc7404b84541f2496bbecc2540df9eb41af508865d9468"
        "b97c4595e27af8905fe2ff063cd7659f0ec61fef7d1a31ba5d84d73e9e2d935e");

    const auto block1 = pqhd::DeriveKeygenStreamBlock(stream_key->Span(), /*ctr=*/1);
    BOOST_CHECK_EQUAL(
        HexStr(std::span<const uint8_t, 64>(block1)),
        "55966f7e4f48c835eca051a710c081797289a7942141dff41e70e77d9646a6ae"
        "786488c598e7362024e3641e40469ebe7712b9ff1ecb2dec00f7e3fff046ba17");
}

BOOST_AUTO_TEST_CASE(vectors_leaf_mldsa65_change_5)
{
    const auto master_seed = ParseHexArray<32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const auto master = pqhd::MakeMasterNode(std::span<const uint8_t, 32>(master_seed));

    constexpr uint32_t HARDENED = 0x80000000U;
    const std::array<uint32_t, 6> path{
        HARDENED | pqhd::PURPOSE_GENERIC, // purpose'
        HARDENED | pqhd::COIN_TYPE_MAIN,  // coin_type'
        HARDENED | 10U,    // scheme' (ML-DSA-65)
        HARDENED | 2U,     // account'
        HARDENED | 1U,     // change' (change)
        HARDENED | 5U,     // index'
    };

    const auto leaf = pqhd::DerivePath(master, path);
    BOOST_REQUIRE(leaf);
    BOOST_CHECK_EQUAL(HexStr(std::span<const uint8_t, 32>(leaf->node_secret)),
                      "bf9eb6e242e8dc7ba9a4a9948d1db20d19d0372999b3d09a423f3910fa8e4c1c");
    BOOST_CHECK_EQUAL(HexStr(std::span<const uint8_t, 32>(leaf->chain_code)),
                      "6c38df03528288713605f95368fcb21f31a1a843ae4595283cc2e4a5e6756164");

    const auto stream_key =
        pqhd::DeriveKeygenStreamKey(std::span<const uint8_t, 32>(leaf->node_secret),
                                    std::span<const uint32_t>(path));
    BOOST_REQUIRE(stream_key);
    BOOST_CHECK_EQUAL(
        HexStr(stream_key->Span()),
        "0ca3d2860969a2986e0dd34aab05944667089626638964fce2b38fdc1495de17"
        "d2d0af0ea9b4977b344e25a2f258b075c934367cc90af7cedc69ab83f9646f5b");

    const auto block0 = pqhd::DeriveKeygenStreamBlock(stream_key->Span(), /*ctr=*/0);
    BOOST_CHECK_EQUAL(
        HexStr(std::span<const uint8_t, 64>(block0)),
        "67dd90029a9ce56e77eb38fe4c51846afa6f62aa9e70946797d73c3ff2617547"
        "f6164454bb29dc720e37c6f256cd361fcf31404e6678594abef06dcf389da5b3");
}

BOOST_AUTO_TEST_CASE(rejects_non_hardened_inputs)
{
    const auto master_seed = ParseHexArray<32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const auto master = pqhd::MakeMasterNode(std::span<const uint8_t, 32>(master_seed));

    // A non-hardened element must fail derivation (no silent all-zero nodes).
    const std::array<uint32_t, 1> path_not_hardened{pqhd::PURPOSE_GENERIC};
    BOOST_CHECK(!pqhd::DerivePath(master, path_not_hardened));

    // Keygen stream key derivation must also reject non-hardened paths.
    constexpr uint32_t HARDENED = 0x80000000U;
    const std::array<uint32_t, 6> path_good_stream{
        HARDENED | pqhd::PURPOSE_GENERIC,
        HARDENED | pqhd::COIN_TYPE_MAIN,
        HARDENED | 7U,
        HARDENED | 0U,
        HARDENED | 0U,
        HARDENED | 0U,
    };
    const auto leaf = pqhd::DerivePath(master, path_good_stream);
    BOOST_REQUIRE(leaf);
    auto path_bad_stream = path_good_stream;
    path_bad_stream[4] = 0U; // not hardened
    BOOST_CHECK(!pqhd::DeriveKeygenStreamKey(std::span<const uint8_t, 32>(leaf->node_secret),
                                             std::span<const uint32_t>(path_bad_stream)));
}

BOOST_AUTO_TEST_CASE(validate_v1_leaf_path_rejects_wrong_shape)
{
    constexpr uint32_t HARDENED = 0x80000000U;
    const std::array<uint32_t, 6> good{
        HARDENED | pqhd::PURPOSE_GENERIC,
        HARDENED | pqhd::COIN_TYPE_MAIN,
        HARDENED | 7U,
        HARDENED | 0U,
        HARDENED | 0U,
        HARDENED | 0U,
    };
    BOOST_CHECK(pqhd::ValidateV1LeafPath(good));

    const std::array<uint32_t, 5> bad_len{
        HARDENED | pqhd::PURPOSE_GENERIC,
        HARDENED | pqhd::COIN_TYPE_MAIN,
        HARDENED | 7U,
        HARDENED | 0U,
        HARDENED | 0U,
    };
    BOOST_CHECK(!pqhd::ValidateV1LeafPath(bad_len));

    auto bad_purpose = good;
    bad_purpose[0] = HARDENED | (pqhd::PURPOSE_GENERIC + 1U);
    BOOST_CHECK(!pqhd::ValidateV1LeafPath(bad_purpose));

    auto bad_coin = good;
    bad_coin[1] = HARDENED | (pqhd::COIN_TYPE_MAIN + 1U);
    BOOST_CHECK(!pqhd::ValidateV1LeafPath(bad_coin));

    auto inherited_coin = good;
    inherited_coin[1] = HARDENED | 6868U;
    BOOST_CHECK(!pqhd::ValidateV1LeafPath(inherited_coin));

    // Bitcoin's purpose numbers are not PQHD purposes.
    auto bip44_purpose = good;
    bip44_purpose[0] = HARDENED | 44U;
    BOOST_CHECK(!pqhd::ValidateV1LeafPath(bip44_purpose));

    auto bad_change = good;
    bad_change[4] = HARDENED | 2U;
    BOOST_CHECK(!pqhd::ValidateV1LeafPath(bad_change));
}

BOOST_AUTO_TEST_CASE(rejects_scheme_element_out_of_range)
{
    const auto master_seed = ParseHexArray<32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const auto master = pqhd::MakeMasterNode(std::span<const uint8_t, 32>(master_seed));

    constexpr uint32_t HARDENED = 0x80000000U;
    // Scheme id must fit into one byte (SchemeId/prefix space). Reject anything larger.
    const std::array<uint32_t, 6> path{
        HARDENED | pqhd::PURPOSE_GENERIC, // purpose'
        HARDENED | pqhd::COIN_TYPE_MAIN,  // coin_type'
        HARDENED | 0x1FFU, // scheme' (out of range)
        HARDENED | 0U,
        HARDENED | 0U,
        HARDENED | 0U,
    };
    const auto leaf = pqhd::DerivePath(master, path);
    BOOST_REQUIRE(leaf);
    BOOST_CHECK(!pqhd::DeriveKeygenStreamKey(std::span<const uint8_t, 32>(leaf->node_secret),
                                             std::span<const uint32_t>(path)));
}

BOOST_AUTO_TEST_CASE(rejects_unknown_scheme)
{
    const auto master_seed = ParseHexArray<32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const auto master = pqhd::MakeMasterNode(std::span<const uint8_t, 32>(master_seed));

    constexpr uint32_t HARDENED = 0x80000000U;
    // Any scheme id that is not recognized by the build must be rejected at the KDF layer.
    const std::array<uint32_t, 6> path{
        HARDENED | pqhd::PURPOSE_GENERIC, // purpose'
        HARDENED | pqhd::COIN_TYPE_MAIN,  // coin_type'
        HARDENED | 0x01U, // scheme' (unknown but within 1-byte range)
        HARDENED | 0U,
        HARDENED | 0U,
        HARDENED | 0U,
    };
    const auto leaf = pqhd::DerivePath(master, path);
    BOOST_REQUIRE(leaf);
    BOOST_CHECK(!pqhd::DeriveKeygenStreamKey(std::span<const uint8_t, 32>(leaf->node_secret),
                                             std::span<const uint32_t>(path)));
}

BOOST_AUTO_TEST_CASE(rejects_change_domain_outside_receive_or_change)
{
    const auto master_seed = ParseHexArray<32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const auto master = pqhd::MakeMasterNode(std::span<const uint8_t, 32>(master_seed));

    constexpr uint32_t HARDENED = 0x80000000U;
    const std::array<uint32_t, 6> path{
        HARDENED | pqhd::PURPOSE_GENERIC, // purpose'
        HARDENED | pqhd::COIN_TYPE_MAIN,  // coin_type'
        HARDENED | 7U,     // scheme' (Falcon-512)
        HARDENED | 0U,     // account'
        HARDENED | 2U,     // invalid change'
        HARDENED | 0U,     // index'
    };
    const auto leaf = pqhd::DerivePath(master, path);
    BOOST_REQUIRE(leaf);
    BOOST_CHECK(!pqhd::DeriveKeygenStreamKey(std::span<const uint8_t, 32>(leaf->node_secret),
                                             std::span<const uint32_t>(path)));
}

BOOST_AUTO_TEST_CASE(families_and_networks_derive_distinct_keys)
{
    const auto master_seed = ParseHexArray<32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const auto master = pqhd::MakeMasterNode(std::span<const uint8_t, 32>(master_seed));

    constexpr uint32_t HARDENED = 0x80000000U;
    std::set<std::vector<uint8_t>> leaves;
    size_t paths{0};
    for (const uint32_t purpose : {pqhd::PURPOSE_GENERIC, pqhd::PURPOSE_PKH, pqhd::PURPOSE_SH_WPKH,
                                   pqhd::PURPOSE_WPKH, pqhd::PURPOSE_WSH512}) {
        for (const uint32_t coin_type : {pqhd::COIN_TYPE_MAIN, pqhd::COIN_TYPE_TEST}) {
            const std::array<uint32_t, 6> path{
                HARDENED | purpose, HARDENED | coin_type, HARDENED | 7U, HARDENED | 0U, HARDENED | 0U, HARDENED | 0U,
            };
            BOOST_CHECK(pqhd::ValidateV1LeafPath(path));
            const auto leaf = pqhd::DerivePath(master, path);
            BOOST_REQUIRE(leaf);
            leaves.emplace(leaf->node_secret.begin(), leaf->node_secret.end());
            ++paths;
        }
    }
    // Same seed, scheme and index: each family and network gets its own key.
    BOOST_CHECK_EQUAL(leaves.size(), paths);
}

BOOST_AUTO_TEST_SUITE_END()
