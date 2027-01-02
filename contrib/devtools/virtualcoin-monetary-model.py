#!/usr/bin/env python3
"""VirtualCoin 221M issuance reference model.

Planning and testing only. Not active network consensus.
"""

import json
from decimal import Decimal

COIN = 100_000_000
CAP = 221_000_000 * COIN
INITIAL = 20 * COIN
INTERVAL = 525_000

TREASURY_HEIGHT = 49
TREASURY_REWARD = 200_000_000 * COIN
ADJUSTMENT_HEIGHT = 50

NODE_POOL = COIN

# Remove height zero and the ordinary subsidy at height 49.
ORDINARY_SUPPLY = (
    sum((INITIAL >> era) * INTERVAL for era in range(64))
    - 2 * INITIAL
)

ADJUSTMENT = CAP - TREASURY_REWARD - ORDINARY_SUPPLY


def subsidy(height):
    if height <= 0:
        return 0

    if height == TREASURY_HEIGHT:
        return TREASURY_REWARD

    if height == ADJUSTMENT_HEIGHT:
        return INITIAL + ADJUSTMENT

    era = height // INTERVAL

    return INITIAL >> era if era < 64 else 0


def reward_split(height):
    total = subsidy(height)

    if height == TREASURY_HEIGHT:
        return 0, 0, total

    participation = min(NODE_POOL, total // 2)

    return total - participation, participation, 0


def allocate_pool(amount, identities, height):
    """Distribute atomic units deterministically.

    Identities must come from a future consensus-validated
    eligibility snapshot, not a local peer list.
    """
    if amount < 0 or height < 0:
        raise ValueError("Invalid reward amount or height")

    identities = sorted(identities)

    if len(identities) != len(set(identities)):
        raise ValueError("Duplicate participant identity")

    if not identities:
        return {}, amount

    quotient, remainder = divmod(amount, len(identities))

    shares = {
        identity: quotient
        for identity in identities
    }

    # Rotate indivisible atomic-unit remainders.
    offset = height % len(identities)

    for i in range(remainder):
        identity = identities[(offset + i) % len(identities)]
        shares[identity] += 1

    return shares, 0


def vc(amount):
    return f"{Decimal(amount) / COIN:.8f}"


def verify():
    assert ADJUSTMENT == 4_006_825_000

    assert subsidy(0) == 0
    assert subsidy(1) == 20 * COIN
    assert subsidy(48) == 20 * COIN
    assert subsidy(49) == 200_000_000 * COIN
    assert subsidy(50) == 6_006_825_000
    assert subsidy(51) == 20 * COIN

    assert subsidy(INTERVAL - 1) == 20 * COIN
    assert subsidy(INTERVAL) == 10 * COIN
    assert subsidy(2 * INTERVAL) == 5 * COIN

    assert subsidy(31 * INTERVAL - 1) == 1
    assert subsidy(31 * INTERVAL) == 0

    assert reward_split(49) == (
        0, 0, 200_000_000 * COIN
    )

    assert reward_split(50) == (
        5_906_825_000, COIN, 0
    )

    total = 0
    miners = 0
    nodes = 0
    treasury = 0

    for era in range(64):
        regular = INITIAL >> era

        count = INTERVAL

        if era == 0:
            # Exclude genesis and special blocks 49 and 50.
            count -= 3

        pool = min(NODE_POOL, regular // 2)

        total += regular * count
        miners += (regular - pool) * count
        nodes += pool * count

    for height in (49, 50):
        miner, pool, reserve = reward_split(height)

        total += subsidy(height)
        miners += miner
        nodes += pool
        treasury += reserve

    assert total == CAP
    assert miners + nodes + treasury == CAP

    assert nodes == 275_624_793_175_000
    assert miners == 1_824_375_206_825_000
    assert treasury == TREASURY_REWARD

    for height in (
        0, 1, 48, 49, 50, 51,
        INTERVAL - 1, INTERVAL,
        4 * INTERVAL,
        31 * INTERVAL - 1,
        31 * INTERVAL
    ):
        assert sum(reward_split(height)) == subsidy(height)

    # Test equal sharing and deterministic rounding.
    for count in (1, 2, 3, 7, 100, 1000, 10001):
        ids = [str(i) for i in range(count)]

        shares, carry = allocate_pool(COIN, ids, 51)

        assert sum(shares.values()) + carry == COIN

        assert max(shares.values()) - min(shares.values()) <= 1

        assert allocate_pool(
            COIN, ids[::-1], 51
        ) == (shares, carry)

    # No eligible nodes: preserve the pending pool.
    assert allocate_pool(COIN, [], 51) == ({}, COIN)

    # Next eligible block distributes carried rewards too.
    shares, carry = allocate_pool(
        2 * COIN, ["A", "B", "C"], 52
    )

    assert sum(shares.values()) + carry == 2 * COIN

    try:
        allocate_pool(COIN, ["A", "A"], 51)
    except ValueError:
        pass
    else:
        raise AssertionError("Duplicate identity accepted")

    summary = {
        "status": "REFERENCE_MODEL_VALIDATED",
        "scheduled_supply_vc": vc(total),
        "treasury_height": TREASURY_HEIGHT,
        "treasury_reward_vc": vc(treasury),
        "adjustment_height": ADJUSTMENT_HEIGHT,
        "additional_adjustment_vc": vc(ADJUSTMENT),
        "block_50_subsidy_vc": vc(subsidy(50)),
        "initial_regular_subsidy_vc": vc(INITIAL),
        "initial_node_pool_vc": vc(NODE_POOL),
        "initial_miner_reward_vc": vc(INITIAL - NODE_POOL),
        "lifetime_miner_subsidies_vc": vc(miners),
        "lifetime_participation_pool_vc": vc(nodes),
        "halving_interval": INTERVAL,
        "target_spacing_seconds": 60,
        "decimal_places": 8,
        "proposed_max_money_vc": vc(CAP),
        "last_nonzero_subsidy_height": 31 * INTERVAL - 1,
        "first_zero_subsidy_height": 31 * INTERVAL,
        "production_consensus_modified": False,
        "participation_consensus_implemented": False,
        "public_launch_authorized": False
    }

    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    verify()
