#!/usr/bin/env python3
# Copyright (c) 2024 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Helpful routines for mempool testing."""
import random

from .blocktools import (
    COINBASE_MATURITY,
)
from .messages import (
    COIN,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
)
from .script import (
    CScript,
    OP_RETURN,
)
from .util import (
    assert_equal,
    assert_greater_than,
    create_lots_of_big_transactions,
    gen_return_txouts,
)
from .wallet import (
    MiniWallet,
)

# Default for -minrelaytxfee in sat/kvB
DEFAULT_MIN_RELAY_TX_FEE = 100
# Default for -incrementalrelayfee in sat/kvB
DEFAULT_INCREMENTAL_RELAY_FEE = 100
DEFAULT_CLUSTER_LIMIT = 64
DEFAULT_CLUSTER_SIZE_LIMIT_KVB = 242

TRUC_MAX_VSIZE = 10000
TRUC_CHILD_MAX_VSIZE = 4000

def assert_mempool_contents(test_framework, node, expected=None, sync=True):
    """Assert that all transactions in expected are in the mempool,
    and no additional ones exist. 'expected' is an array of
    CTransaction objects
    """
    if sync:
        test_framework.sync_mempools()
    if not expected:
        expected = []
    assert_equal(len(expected), len(set(expected)))
    mempool = node.getrawmempool(verbose=False)
    assert_equal(len(mempool), len(expected))
    for tx in expected:
        assert tx.txid_hex in mempool


def fill_mempool(test_framework, node, *, tx_sync_fun=None, fund_from_existing=False):
    """Fill mempool until eviction.

    Allows for simpler testing of scenarios with floating mempoolminfee > minrelay
    Requires -maxmempool to be small enough that eviction can be triggered.
    To avoid unintentional tx dependencies, the mempool filling txs are created with a
    tagged ephemeral miniwallet instance.
    """
    test_framework.log.info("Fill the mempool until eviction is triggered and the mempoolminfee rises")
    txouts = gen_return_txouts()
    minrelayfee = node.getnetworkinfo()['relayfee']

    tx_batch_size = 1
    max_num_of_batches = 300
    # Generate UTXOs to flood the mempool
    # 1 to create a tx initially that will be evicted from the mempool later
    # many transactions each with a fee rate higher than the previous one
    ephemeral_miniwallet = MiniWallet(node, tag_name="fill_mempool_ephemeral_wallet")
    output_count = max_num_of_batches * tx_batch_size + 1

    if fund_from_existing:
        # Late regtest rewards may be too small for the original
        # escalating fee schedule. Use mature existing test funds.
        source_wallet = MiniWallet(node)
        source_wallet.rescan_utxos(include_mempool=True)

        max_fee_sats = int(
            max_num_of_batches * minrelayfee * 130 * COIN
        )

        output_sats = max_fee_sats + COIN // 100
        split_fee_sats = output_count * 1000

        required_sats = (
            output_count * output_sats
            + split_fee_sats
            + COIN // 100
        )

        available = sorted(
            source_wallet.get_utxos(
                confirmed_only=True,
                mark_as_spent=False,
            ),
            key=lambda u: u["value"],
            reverse=True,
        )

        selected = []
        selected_sats = 0

        for utxo in available:
            selected.append(utxo)
            selected_sats += int(utxo["value"] * COIN)

            if selected_sats >= required_sats:
                break

        assert selected_sats >= required_sats, (
            "Insufficient mature test funding",
            selected_sats,
            required_sats,
        )

        # Build a confirmed funding transaction with independent
        # outputs assigned to the tagged ephemeral wallet.
        funding_tx = CTransaction()

        funding_tx.vin = [
            CTxIn(
                COutPoint(int(u["txid"], 16), u["vout"])
            )
            for u in selected
        ]

        funding_tx.vout = [
            CTxOut(
                output_sats,
                ephemeral_miniwallet.get_output_script(),
            )
            for _ in range(output_count)
        ]

        change_sats = (
            selected_sats
            - output_count * output_sats
            - split_fee_sats
        )

        assert change_sats > 0

        funding_tx.vout.append(
            CTxOut(
                change_sats,
                source_wallet.get_output_script(),
            )
        )

        source_wallet.sign_tx(funding_tx)

        funding_txid = node.sendrawtransaction(
            funding_tx.serialize().hex()
        )

        funding_block = test_framework.generate(node, 1)[0]

        assert funding_txid in node.getblock(
            funding_block
        )["tx"]

        ephemeral_miniwallet.rescan_utxos()

        confirmed_utxos = [
            ephemeral_miniwallet.get_utxo(
                txid=funding_txid,
                vout=i,
                confirmed_only=True,
            )
            for i in range(output_count)
        ]

        for utxo in confirmed_utxos:
            live = node.gettxout(
                utxo["txid"], utxo["vout"]
            )

            assert live is not None
            assert live["confirmations"] > 0
            assert not live["coinbase"]

            assert_equal(
                int(live["value"] * COIN),
                output_sats,
            )

        test_framework.log.info(
            f"Prepared {output_count} confirmed funding outputs, "
            f"each worth {output_sats / COIN:.8f} VC"
        )

    else:
        test_framework.generate(
            ephemeral_miniwallet, output_count
        )

        test_framework.generate(
            node, COINBASE_MATURITY - 1
        )

        confirmed_utxos = [
            ephemeral_miniwallet.get_utxo(confirmed_only=True)
            for _ in range(output_count)
        ]

    # Independent inputs preserve the original eviction ordering.
    assert_equal(len({
        (u["txid"], u["vout"])
        for u in confirmed_utxos
    }), output_count)
    assert_equal(len(confirmed_utxos), max_num_of_batches * tx_batch_size + 1)

    test_framework.log.debug("Create a mempool tx that will be evicted")
    tx_to_be_evicted_id = ephemeral_miniwallet.send_self_transfer(
        from_node=node, utxo_to_spend=confirmed_utxos.pop(0), fee_rate=minrelayfee)["txid"]

    def send_batch(fee):
        utxos = confirmed_utxos[:tx_batch_size]
        create_lots_of_big_transactions(ephemeral_miniwallet, node, fee, tx_batch_size, txouts, utxos)
        del confirmed_utxos[:tx_batch_size]

    # Increase the tx fee rate to give the subsequent transactions a higher priority in the mempool
    # The tx has an approx. vsize of 65k, i.e. multiplying the previous fee rate (in sats/kvB)
    # by 130 should result in a fee that corresponds to 2x of that fee rate
    base_fee = minrelayfee * 130
    batch_fees = [(i + 1) * base_fee for i in range(max_num_of_batches)]

    test_framework.log.debug("Fill up the mempool with txs with higher fee rate")
    batches_sent = 0
    eviction_triggered = False
    for fee in batch_fees:
        send_batch(fee)
        batches_sent += 1
        if node.getmempoolinfo()["mempoolminfee"] > minrelayfee and tx_to_be_evicted_id not in node.getrawmempool():
            eviction_triggered = True
            break
    tx_sync_fun() if tx_sync_fun else test_framework.sync_mempools()
    assert eviction_triggered, "Mempool did not evict transactions while filling"

    test_framework.log.debug("The tx should be evicted by now")
    # The number of transactions created should be greater than the ones present in the mempool.
    # +1 accounts for tx_to_be_evicted_id created before the batches.
    assert_greater_than(tx_batch_size * batches_sent + 1, len(node.getrawmempool()))
    # Initial tx created should not be present in the mempool anymore as it had a lower fee rate
    assert tx_to_be_evicted_id not in node.getrawmempool()

    test_framework.log.debug("Check that mempoolminfee is larger than minrelaytxfee")
    assert_equal(node.getmempoolinfo()['minrelaytxfee'], minrelayfee)
    assert_greater_than(node.getmempoolinfo()['mempoolminfee'], minrelayfee)

def tx_in_orphanage(node, tx: CTransaction) -> bool:
    """Returns true if the transaction is in the orphanage."""
    found = [o for o in node.getorphantxs(verbosity=1) if o["txid"] == tx.txid_hex and o["wtxid"] == tx.wtxid_hex]
    return len(found) == 1

def create_large_orphan():
    """Create huge orphan transaction"""
    tx = CTransaction()
    # Nonexistent UTXO
    tx.vin = [CTxIn(COutPoint(random.randrange(1 << 256), random.randrange(1, 100)))]
    tx.wit.vtxinwit = [CTxInWitness()]
    tx.wit.vtxinwit[0].scriptWitness.stack = [CScript(b'X' * 390000)]
    tx.vout = [CTxOut(100, CScript([OP_RETURN, b'a' * 20]))]
    return tx
