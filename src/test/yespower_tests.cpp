// Copyright (c) 2024-present The Tidecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/yespower/virtualcoin_pow.h>
#include <test/util/setup_common.h>

#include <util/strencodings.h>

#include <algorithm>
#include <array>

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(yespower_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(yespower_tls_link_smoke_test)
{
    std::array<unsigned char, 80> input_zero{};
    std::array<unsigned char, 80> input_one{};
    input_one.back() = 1;

    uint256 out_zero;
    uint256 out_one;

    bool ret_zero = VirtualCoinYespowerHash(input_zero, out_zero);
    bool ret_one = VirtualCoinYespowerHash(input_one, out_one);

    BOOST_CHECK(ret_zero);
    BOOST_CHECK(ret_one);
    BOOST_CHECK(out_zero != out_one);
}


// Fixed references checked with the standalone bundled
// Yespower 1.0 implementation (N=2048, r=8).
// This is a known-answer regression, not an external audit.
BOOST_AUTO_TEST_CASE(virtualcoin_yespower_known_answers)
{
    struct Vector {
        const char* name;
        const char* header;
        const char* expected;
    };

    const Vector vectors[] = {
        {
            "mainnet_genesis",
            "010000000000000000000000000000000000000000000000000000000000000000000000217b3b69"
            "082dccba19d4c25e5ef78c96a75224c9087be18441de1b9381445e04b9181a6bffff0120a9000000",
            "001c74792988f30f2efffc849cb53fac184f70f0f1f70c655213a7832f7e838f",
        },
        {
            "testnet_genesis",
            "0100000000000000000000000000000000000000000000000000000000000000000000006def0fa7"
            "dd3fdeb235a3731460860a004666253f1465ea8d6f0eb8a8c5deb212b9181a6bffff01201f000000",
            "01de449f82d2732b36b78edad17143ab16f61444f541421ec5a83c9a7bde5e1b",
        },
        {
            "mainnet_block_1",
            "000000207e33ca76cd445c584afeb15def8a609d2b6c1a90163583ed23643ab3a4e867c15e34c114"
            "e661715395663dfa8ff0c27153548661e6ee209d6f5397e44320a1e1f5181a6bffff01208a000000",
            "00edb3195ef712319fdb34518b8acf8d09baa127406253f2888a28e2993f64d2",
        },
        {
            "scrypt_only_negative",
            "000000207e33ca76cd445c584afeb15def8a609d2b6c1a90163583ed23643ab3a4e867c15e34c114"
            "e661715395663dfa8ff0c27153548661e6ee209d6f5397e44320a1e1f5181a6bffff012001000000",
            "d48573039ce35dd740c2b89ea8422ca22c0e50a8683eb7b925207e76350fea9d",
        },
    };

    for (const auto& v : vectors) {
        BOOST_TEST_CONTEXT(v.name) {
            const auto bytes = ParseHex(v.header);

            BOOST_REQUIRE_EQUAL(bytes.size(), 80U);

            std::array<unsigned char, 80> input{};

            std::copy(
                bytes.begin(),
                bytes.end(),
                input.begin());

            uint256 actual;

            BOOST_REQUIRE(
                VirtualCoinYespowerHash(input, actual));

            BOOST_CHECK_EQUAL(
                actual.GetHex(), v.expected);
        }
    }
}


BOOST_AUTO_TEST_CASE(release_genesis_known_answer)
{
    const std::array<unsigned char, 80> header{
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x6c, 0x15, 0x56, 0x73,
        0x8a, 0x4f, 0xa7, 0x79, 0xf6, 0xb6, 0xce, 0x12,
        0xbd, 0xdd, 0x83, 0x6c, 0xb2, 0xa2, 0x9b, 0xc8,
        0x96, 0xde, 0xf6, 0xbe, 0x56, 0x64, 0x68, 0xb5,
        0x03, 0xd7, 0x6a, 0x41, 0x43, 0xfc, 0x36, 0x6b,
        0xff, 0xff, 0x01, 0x20, 0xdf, 0x01, 0x00, 0x00,
    };

    uint256 hash;
    BOOST_REQUIRE(VirtualCoinYespowerHash(header, hash));
    BOOST_CHECK_EQUAL(
        hash.GetHex(),
        "01dbd98eafb0c8bcacbe7f775e3fae8eb5329b71d5f18d7cdc404f800d372602");
}

BOOST_AUTO_TEST_SUITE_END()
