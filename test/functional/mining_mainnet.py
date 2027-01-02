#!/usr/bin/env python3
# Copyright (c) 2025 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test VirtualCoin native Yespower mining and rolling difficulty."""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)
from test_framework.blocktools import nbits_str, target_str

from test_framework.messages import uint256_from_compact
from test_framework.util import assert_greater_than

import json
import os

class MiningMainnetTest(BitcoinTestFramework):

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.chain = ""
        self.extra_args = [[
            "-connect=0",
            "-listen=1",
            "-dnsseed=0",
            "-networkactive=0",
            "-par=8",
            "-mocktime=1797316558",
            "-prune=550",
        ]]


    def setup_network(self):
        # Select the historical clock before daemon startup.
        # The mainnet setmocktime RPC is intentionally restricted.
        mocktime = (
            1796872444
            if self.options.development_fixtures
            else 1797316558
        )

        args = self.extra_args[0]

        indexes = [
            i for i, arg in enumerate(args)
            if arg.startswith("-mocktime=")
        ]

        assert len(indexes) == 1

        args[indexes[0]] = f"-mocktime={mocktime}"

        self.log.info(
            f"PASS: Selected startup mocktime {mocktime}"
        )

        super().setup_network()

    def add_options(self, parser):
        parser.add_argument(
            "--development-fixtures",
            action="store_true",
            help="Replay the historical development chain",
        )
        parser.add_argument(
            '--datafile',
            default='data/mainnet_candidate_a.json',
            help='Block data file (default: %(default)s)',
        )

    def submit_precomputed(self, block_height, block_data, node):
        self.log.debug(f"height={block_height}")
        assert_equal(node.submitblock(block_data["hex"]), None)
        assert_equal(node.getbestblockhash(), block_data["hash"])



    def check_scrypt_only_candidate(self, node):
        self.log.info("Reject scrypt-only proof of work")

        assert_equal(node.getblockcount(), 0)

        genesis = node.getbestblockhash()

        # This block satisfies scrypt but fails native Yespower.
        raw = (
            "000000207e33ca76cd445c584afeb15def8a609d2b6c1a90163583ed23643ab3a4e867c15e34c114e661715395663dfa"
            "8ff0c27153548661e6ee209d6f5397e44320a1e1f5181a6bffff01200100000001020000000001010000000000000000"
            "000000000000000000000000000000000000000000000000ffffffff025100feffffff02009435770000000001510000"
            "000000000000266a24aa21a9ede2f61c3f71d1defd3fa999dfa36953755c690689799962b48bebd836974e8cf9012000"
            "0000000000000000000000000000000000000000000000000000000000000000000000"
        )

        result = node.submitblock(raw)

        assert_equal(result, "high-hash")
        assert_equal(node.getblockcount(), 0)
        assert_equal(node.getbestblockhash(), genesis)
        assert_equal(node.getblockchaininfo()["headers"], 0)

        self.log.info("PASS: Scrypt-only block rejected by mainnet consensus")


    def check_release_genesis(self, node):

        data_dir = os.path.join(
            os.path.dirname(os.path.realpath(__file__)),
            "data"
        )

        with open(
            os.path.join(data_dir, "release_genesis.json"),
            encoding="utf-8"
        ) as f:
            release = json.load(f)

        expected = release["genesis_hash"]

        assert_equal(expected, "bd1642d9e8c44039748389d1e03016c9216384344015183e750925a3ea1a3557")
        assert_equal(node.getblockhash(0), expected)

        def check_height_zero():

            info = node.getblockchaininfo()

            assert_equal(info["blocks"], 0)
            assert_equal(info["headers"], 0)
            assert_equal(info["bestblockhash"], expected)

        check_height_zero()

        assert_equal(
            node.getblock(expected, 0),
            release["genesis_block_hex"]
        )

        header = node.getblockheader(expected)

        assert_equal(
            header["merkleroot"],
            release["genesis_merkle_root"]
        )

        assert_equal(header["time"], release["genesis_time"])
        assert_equal(header["nonce"], release["genesis_nonce"])
        assert_equal(header["bits"], release["genesis_bits"])

        mining = node.getmininginfo()

        assert_equal(mining["next"]["height"], 1)
        assert_equal(mining["next"]["bits"], "1e036ab8")

        assert_equal(
            mining["next"]["target"],
            target_str(uint256_from_compact(0x1e036ab8))
        )

        network = node.getnetworkinfo()

        assert_equal(network["networkactive"], False)
        assert_equal(network["connections"], 0)

        for name in (
            "mainnet_candidate_a.json",
            "mainnet_virtual_alt.json"
        ):

            with open(
                os.path.join(data_dir, name),
                encoding="utf-8"
            ) as f:
                development = json.load(f)

            assert_equal(
                development["genesis_hash"],
                "c167e8a4b33a6423ed833516901a6c2b9d608aef5db1fe4a585c44cd76ca337e"
            )

            raw = development["blocks"][0]["hex"]

            assert_raises_rpc_error(
                -25,
                "Must submit previous header",
                node.submitheader,
                raw[:160]
            )

            assert_equal(
                node.submitblock(raw),
                "prev-blk-not-found"
            )

            check_height_zero()

        utxo = node.gettxoutsetinfo()

        assert_equal(utxo["height"], 0)
        assert_equal(utxo["txouts"], 0)
        assert_equal(utxo["total_amount"], 0)

        assert_equal(node.verifychain(4, 0), True)

        self.log.info("PASS: Release genesis serialization")
        self.log.info("PASS: Active Candidate A startup target")
        self.log.info("PASS: Both development fixtures rejected")
        self.log.info("PASS: Release genesis UTXO set empty")
        self.log.info("PASS: No release blocks mined")

    def run_test(self):
        node = self.nodes[0]

        if not self.options.development_fixtures:
            self.check_release_genesis(node)
            return

        assert_equal(
            node.getblockhash(0),
            "c167e8a4b33a6423ed833516901a6c2b9d608aef5db1fe4a585c44cd76ca337e"
        )

        self.check_scrypt_only_candidate(node)

        network = node.getnetworkinfo()
        assert_equal(network["networkactive"], False)
        assert_equal(network["connections"], 0)

        path = os.path.join(
            os.path.dirname(os.path.realpath(__file__)),
            self.options.datafile
        )

        with open(path, encoding="utf-8") as f:
            vectors = json.load(f)

        blocks = vectors["blocks"]
        count = vectors["block_count"]

        assert_equal(count, 36)
        assert_equal(len(blocks), count)
        assert_equal(vectors["averaging_window"], 17)
        assert_equal(node.getblockcount(), 0)
        assert_equal(node.getblockhash(0), vectors["genesis_hash"])

        # Verify actual active startup difficulty.
        assert_equal(initial := int(vectors["initial_nbits"], 16),
                     0x1e036ab8)

        assert_equal(node.getmininginfo()["next"]["height"], 1)
        assert_equal(node.getmininginfo()["next"]["bits"], "1e036ab8")

        self.log.info("PASS: Active Candidate A startup target")

        # A previously valid block using the obsolete difficulty
        # must be rejected by the active consensus rules.
        with open(os.path.join(os.path.dirname(os.path.realpath(__file__)), "data", "mainnet_virtual_alt.json"), encoding="utf-8") as f:
            obsolete = json.load(f)["blocks"][0]

        assert_equal(
            node.submitblock(obsolete["hex"]),
            "bad-diffbits"
        )

        assert_equal(node.getblockcount(), 0)
        assert_equal(node.getbestblockhash(), vectors["genesis_hash"])
        assert_equal(node.getblockchaininfo()["headers"], 0)

        self.log.info("PASS: Obsolete startup difficulty rejected")

        # Block 1's nonce zero was previously established to
        # fail the Candidate A Yespower target.
        invalid = bytearray.fromhex(blocks[0]["hex"])

        assert_equal(
            int.from_bytes(invalid[72:76], "little"),
            initial
        )

        invalid[76:80] = bytes(4)

        assert_equal(
            node.submitblock(invalid.hex()),
            "high-hash"
        )

        assert_equal(node.getblockcount(), 0)
        assert_equal(node.getbestblockhash(), vectors["genesis_hash"])
        assert_equal(node.getblockchaininfo()["headers"], 0)

        self.log.info("PASS: Invalid Candidate A proof-of-work rejected")



        initial_bits = int(vectors["initial_nbits"], 16)
        changes = []
        previous_bits = initial_bits

        for height, block in enumerate(blocks, 1):
            expected = int(block["bits"], 16)
            before = node.getmininginfo()

            assert_equal(before["next"]["height"], height)
            assert_equal(before["next"]["bits"], block["bits"])

            self.submit_precomputed(height, block, node)

            header = node.getblockheader(block["hash"])
            assert_equal(header["height"], height)
            assert_equal(header["bits"], block["bits"])
            assert_equal(header["time"], block["time"])
            assert_equal(header["nonce"], block["nonce"])
            assert_equal(header["version"], block["version"])

            info = node.getmininginfo()

            assert_equal(info["blocks"], height)
            assert_equal(info["bits"], nbits_str(expected))
            assert_equal(
                info["target"],
                target_str(uint256_from_compact(expected))
            )

            if expected != previous_bits:
                changes.append(height)

            previous_bits = expected

            self.log.info(
                f"PASS: Replayed block {height}/{count}"
                f" | bits={block['bits']}"
            )

        assert_equal(changes, list(range(18, 37)))
        assert_equal(node.getblockcount(), count)

        info = node.getmininginfo()

        assert_equal(info["next"]["height"], 37)
        assert_equal(
            info["next"]["bits"],
            vectors["expected_next_bits"]
        )

        assert_greater_than(
            info["next"]["difficulty"],
            info["difficulty"]
        )

        assert_greater_than(
            int(info["target"], 16),
            int(info["next"]["target"], 16)
        )

        first = node.getblock(node.getblockhash(1))

        assert_equal(first["bits"], nbits_str(initial_bits))
        assert_equal(
            first["target"],
            target_str(uint256_from_compact(initial_bits))
        )

        self.log.info("PASS: All 36 blocks replayed")
        self.log.info("PASS: All 19 difficulty adjustments")
        self.log.info("PASS: Historical block target")
        self.log.info("PASS: Next-block difficulty")


if __name__ == '__main__':
    MiningMainnetTest(__file__).main()
