#!/usr/bin/env python3
# Copyright (c) 2026 The VirtualCoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/MIT.

"""Verify native Yespower consensus on an isolated testnet node."""

import hashlib
import json
import struct
from pathlib import Path

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class MiningTestnetTest(BitcoinTestFramework):

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        # Framework uses the network directory name.
        # The daemon's RPC chain identifier remains "test".
        self.chain = "testnet"

        self.extra_args = [[
            "-connect=0",
            "-listen=1",
            "-dnsseed=0",
            "-networkactive=0",
            "-mocktime=1796872444",
            "-par=8",
        ]]

    def run_test(self):
        node = self.nodes[0]

        # Verify the framework generated the correct testnet
        # configuration and selected the correct data directory.
        config = (
            node.datadir_path / "virtualcoin.conf"
        ).read_text().splitlines()

        assert "testnet=1" in config
        assert "[test]" in config
        assert "test=1" not in config

        assert_equal(node.chain_path.name, "testnet")
        assert (node.chain_path / "blocks").is_dir()

        self.log.info(
            "PASS: Correct testnet framework configuration"
        )

        path = (
            Path(__file__).resolve().parent
            / "data/testnet_virtual_pow.json"
        )

        raw = path.read_bytes()

        assert_equal(
            hashlib.sha256(raw).hexdigest(),
            "7bf2d5a52fdedd627c83f40dfe4ba93000f9bedd77930751aca57a10a5a43ce1",
        )

        vectors = json.loads(raw)

        positive = vectors["positive"]
        negative = vectors["negative"]
        genesis = vectors["genesis"]
        target = int(vectors["target"], 16)

        info = node.getblockchaininfo()

        assert_equal(info["chain"], "test")
        assert_equal(info["blocks"], 0)
        assert_equal(info["headers"], 0)
        assert_equal(node.getblockhash(0), genesis)
        assert_equal(node.getbestblockhash(), genesis)

        network = node.getnetworkinfo()

        assert_equal(network["networkactive"], False)
        assert_equal(network["connections"], 0)

        self.log.info("PASS: Isolated testnet genesis")

        for v in (positive, negative):
            header = bytes.fromhex(v["header"])

            assert_equal(len(header), 80)

            assert_equal(
                hashlib.sha256(
                    hashlib.sha256(header).digest()
                ).digest()[::-1].hex(),
                v["block_id"],
            )

            assert_equal(
                header[4:36][::-1].hex(),
                genesis,
            )

            bits = struct.unpack_from("<I", header, 72)[0]

            assert_equal(bits, 0x2001ffff)

            calculated_target = (
                (bits & 0x007fffff)
                << (8 * ((bits >> 24) - 3))
            )

            assert_equal(calculated_target, target)

            scrypt = hashlib.scrypt(
                header,
                salt=header,
                n=1024,
                r=1,
                p=1,
                dklen=32,
            )[::-1].hex()

            assert_equal(scrypt, v["scrypt"])

        positive_raw = bytes.fromhex(positive["block"])
        negative_raw = bytes.fromhex(negative["block"])

        assert_equal(positive_raw[:76], negative_raw[:76])
        assert_equal(positive_raw[80:], negative_raw[80:])

        assert positive_raw[76:80] != negative_raw[76:80]

        assert int(negative["scrypt"], 16) <= target
        assert int(negative["yespower"]["reference"], 16) > target

        assert int(positive["scrypt"], 16) > target
        assert int(positive["yespower"]["reference"], 16) <= target

        self.log.info("Reject fixed Scrypt-only testnet block")

        assert_equal(
            node.submitblock(negative["block"]),
            "high-hash",
        )

        assert_equal(node.getblockcount(), 0)
        assert_equal(node.getbestblockhash(), genesis)
        assert_equal(node.getblockchaininfo()["headers"], 0)

        self.log.info("PASS: Scrypt-only testnet block rejected")

        self.log.info("Accept fixed native Yespower testnet block")

        assert_equal(
            node.submitblock(positive["block"]),
            None,
        )

        assert_equal(node.getblockcount(), 1)
        assert_equal(node.getbestblockhash(), positive["block_id"])
        assert_equal(node.getblockchaininfo()["headers"], 1)

        header = node.getblockheader(positive["block_id"])

        assert_equal(header["nonce"], positive["nonce"])
        assert_equal(header["previousblockhash"], genesis)
        assert_equal(header["bits"], "2001ffff")

        assert_equal(node.getconnectioncount(), 0)

        self.log.info("PASS: Native Yespower testnet block accepted")


if __name__ == "__main__":
    MiningTestnetTest(__file__).main()
