#!/usr/bin/env python3
"""Generate independent VirtualCoin mainnet test vectors."""

import json
import pathlib
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "test" / "functional"))

from test_framework.test_framework import BitcoinTestFramework

GENESIS_HASH = (
    "c167e8a4b33a6423ed833516901a6c2b9"
    "d608aef5db1fe4a585c44cd76ca337e"
)

GENESIS_TIME = 1796872377
START_MOCKTIME = GENESIS_TIME + 60

AVERAGING_WINDOW = 17
BLOCK_COUNT = 36

# Test-only OP_TRUE payout script.
COINBASE_SCRIPT_PUBKEY = "51"


class GenerateMiningMainnetAltVirtual(BitcoinTestFramework):

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.chain = ""

        self.extra_args = [[
            f"-mocktime={START_MOCKTIME}",
            "-connect=0",
            "-listen=1",
            "-dnsseed=0",
            "-networkactive=0",
            "-par=8",
        ]]

    def add_options(self, parser):
        parser.add_argument(
            "--output",
            required=True,
            help="New fixture output path",
        )

    def run_test(self):
        node = self.nodes[0]

        network = node.getnetworkinfo()
        assert network["networkactive"] is False
        assert network["connections"] == 0

        self.log.info("PASS: P2P networking disabled")

        assert node.getblockhash(0) == GENESIS_HASH

        genesis = node.getblockheader(GENESIS_HASH)

        assert genesis["time"] == GENESIS_TIME
        assert genesis["bits"] == "2001ffff"

        descriptor = node.getdescriptorinfo(
            f"raw({COINBASE_SCRIPT_PUBKEY})"
        )["descriptor"]

        blocks = []

        for height in range(1, BLOCK_COUNT + 1):

            expected_bits = node.getmininginfo()["next"]["bits"]

            block_hash = node.generateblock(
                descriptor, [],
                called_by_framework=True
            )["hash"]

            header = node.getblockheader(block_hash)

            assert header["height"] == height
            assert header["bits"] == expected_bits

            blocks.append({
                "hash": block_hash,
                "hex": node.getblock(block_hash, 0),
                "time": header["time"],
                "nonce": header["nonce"],
                "bits": header["bits"],
                "version": header["version"],
            })

            self.log.info(
                f"Generated block {height}/{BLOCK_COUNT}"
                f" | bits={header['bits']}"
                f" | time={header['time']}"
            )

        vectors = {
            "chain": "virtualcoin-main",
            "genesis_hash": GENESIS_HASH,
            "genesis_time": GENESIS_TIME,
            "start_mocktime": START_MOCKTIME,
            "averaging_window": AVERAGING_WINDOW,
            "block_count": BLOCK_COUNT,
            "initial_nbits": "0x2001ffff",
            "expected_next_bits":
                node.getmininginfo()["next"]["bits"],
            "coinbase_script_pubkey":
                COINBASE_SCRIPT_PUBKEY,
            "blocks": blocks,
        }

        output = pathlib.Path(self.options.output)

        output.parent.mkdir(parents=True, exist_ok=True)

        with output.open("x", encoding="utf-8") as f:
            json.dump(vectors, f, indent=2)
            f.write("\n")

        self.log.info(f"Wrote VirtualCoin vectors to {output}")


if __name__ == "__main__":
    GenerateMiningMainnetAltVirtual(__file__).main()
