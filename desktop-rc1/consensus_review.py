"""Private 4.71 policy comparison. Reads the verified, unconfigured Step 11 tree.
No source edits, chain operations, wallet access, activation or release packaging.
"""
from pathlib import Path
import json, os, re, sys
import common as c
import engine

COIN = 100_000_000
CAP = 221_000_000 * COIN
BASE = 20 * COIN
INTERVAL = 525_000
EPOCH = 60
SPECIAL = 50_000
PAY = 200_000_000 * COIN
EXTRA = CAP - (sum((BASE >> n) * INTERVAL for n in range(64)) - 2 * BASE + PAY)
MD = "consensus-review.md"
JSON = "consensus-vectors.json"

# Each anchor is checked against a file authenticated by the Step 11 map.
# Locations are emitted for human review. No scripts, addresses or key bytes are copied.
ANCHORS = {
    "consensus/amount.h": ["COIN = 100000000", "MAX_MONEY = CAmount{221000000} * COIN"],
    "consensus/consensus.h": ["COINBASE_MATURITY = 100", "MAX_BLOCK_WEIGHT = 6000000"],
    "consensus/params.h": ["LAST_LAUNCH_HEIGHT{8}", "fVirtualCoinMonetaryPolicy{false}",
        "fVirtualCoinTreasuryTest{false}", "height >= 1 && height <= LAST_LAUNCH_HEIGHT",
        "count != 1 || fees != 0", "out.nValue != 19 * COIN", "parent != pins[height - 1]"],
    "kernel/chainparams.cpp": ["consensus.nSubsidyHalvingInterval = 525000", "consensus.nPQStartHeight = 1",
        "virtualcoin_launch::SetPayee(consensus, pchMessageStart)",
        "consensus.fVirtualCoinMonetaryPolicy = opts.virtualcoin_treasury_test",
        "VirtualCoinRewards::RegtestTreasuryCommitment()"],
    "kernel/virtualcoin_payee.h": ["p.fVirtualCoinTreasuryTest || p.fVirtualCoinMonetaryPolicy",
        "GetScriptForMultisig(3, keys)", "actual != kCommitment", "checked == actual",
        "p.virtualcoinTreasuryCommitment = actual", "p.launch_payee ="],
    "init.cpp": ["CheckVC471Candidate(", "c.fVirtualCoinMonetaryPolicy || !c.virtualcoinTreasuryCommitment"],
    "consensus/virtualcoin_rewards.h": ["HALVING_INTERVAL{525000}", "INITIAL_SUBSIDY{20 * COIN}",
        "TREASURY_HEIGHT{50000}", "ADJUSTMENT_HEIGHT{50}", "CAmount{200000000} * COIN",
        "SUPPLY_ADJUSTMENT == 4006825000LL", "return INITIAL_SUBSIDY + SUPPLY_ADJUSTMENT",
        "std::min(COIN, total / 2)", "return {0, 0, total}"],
    "consensus/virtualcoin_treasury.h": ["if (!params.virtualcoinTreasuryCommitment)",
        "return CScript() << OP_1", "output.nValue != TREASURY_SUBSIDY", "output.nValue > fees - other_outputs",
        "return treasury_found"],
    "validation.cpp": ["if (consensusParams.IsLaunchPayment(nHeight)) return 19 * COIN",
        "return VirtualCoinRewards::Subsidy(nHeight)", "return (20 * COIN) >> halvings",
        "FreshRewardCoinbase::Preview(", "VirtualCoinRewards::CheckTreasuryPayment(",
        "LaunchPaymentMatches(", "FreshRewardCoinbase::Limit(", "FreshRewardCoinbase::Check(",
        "NativeLiveRewardState::PrepareConnect(", "NativeLiveRewardState::PrepareDisconnect(",
        "NativeLiveRewardState::Seed(", "NativeLiveRewardState::Publish(",
        "consensus_params.fVirtualCoinTreasuryTest && consensus_params.fVirtualCoinMonetaryPolicy && block_count >= 32",
        "VirtualCoinRewards::Split(1).miner"],
    "node/chainstate.cpp": ["chainman.GetConsensus().fVirtualCoinMonetaryPolicy", "options.prune",
        "chainman.GetAll().size() != 1", "EnableVPoPShadowState()"],
    "node/miner.cpp": ["coinbaseTx.vout[0].nValue = nFees;", "VirtualCoinRewards::TREASURY_SUBSIDY",
        "FreshRewardCoinbase::Preview(", "FreshRewardCoinbase::Build("],
    "rpc/mining.cpp": ["Treasury block requires integrated mining", "Participation settlement requires the vpop rule",
        '"vpop_required_outputs"', '"vpop_required_total"', '"coinbasevalue"'],
    "fresh-reward-coinbase.h": ["parent.nHeight < EXPERIMENT_MAX_HEIGHT", "NativeCumulativeRewardReplay::Replay(",
        "P::Connect(", "allocation.miner + fees", "P::Sum(result.payout)", "actual[n + 1].scriptPubKey",
        "actual.back().nValue != 0"],
    "live-reward-state.h": ["NativeCumulativeRewardReplay::Replay(", "PrepareConnect(", "PrepareDisconnect(",
        "Publish("],
    "native-cumulative-replay.h": ["R::Eligible(registry)", "if (!CandidateBond(output))",
        "bonds.size() <= MAX_BONDS", "input_spends.contains(participant.bond)",
        "if (++carriers > MAX_CARRIERS_PER_BLOCK)", "P::Connect("],
    "verification-reward-replay.h": ["bonds.size() <= MAX_BONDS", "P::Connect("],
    "vpop/virtualcoin_vpop_history_limits.h": ["std::numeric_limits<int32_t>::max() - 1", "ValidTransactionCount("],
    "vpop/virtualcoin_vpop_registry.h": ["MIN_BOND{100 * COIN}", "MIN_CONFIRMATIONS{6}",
        "SLOT_BLOCKS{5}", "WINDOW{288}", "MIN_HEARTBEATS{260}", "MAX_IDENTITIES{256}", "MAX_EVENTS{512}",
        "first <= record.registered_slot", "seen >= first && seen < slot", "count >= MIN_HEARTBEATS"],
    "vpop/virtualcoin_vpop_onchain.h": ["MAX_BONDS{65536}", "MAX_CARRIERS_PER_BLOCK{8}",
        "coin.amount >= R::MIN_BOND", "index.nHeight - coin.height >= 6",
        "index.nHeight - coin.height >= COINBASE_MATURITY", "coin.script == CollateralScript(pub)"],
    "vpop/virtualcoin_vpop_incremental.h": ["O::MAX_CARRIERS_PER_BLOCK", "LookupBond("],
    "vpop/virtualcoin_vpop.h": ["EPOCH_BLOCKS{60}", "next.carry = CheckedAdd(", "next.carry = 0"],
    "vpop/virtualcoin_vpop_empty_accounting.h": ["result.carry = total"],
    "reward-policy.h": ["VirtualCoinRewards::Split(h).participation", "R::Eligible(parent)",
        "spent.contains(record.bond)", "next.unissued = V::CheckedAdd(", "payout.swap(next.pending)",
        "R::MAX_IDENTITIES * V::EPOCH_BLOCKS", "if (h % V::EPOCH_BLOCKS == 0)"],
    "composite-state.h": ["r.reward.state.pending.size() <= R::MAX_IDENTITIES", "r.payout.size() <= R::MAX_IDENTITIES"],
    "test/validation_tests.cpp": ["virtualcoin_221m_reward_schedule", "virtualcoin_mandatory_treasury_payment",
        "virtualcoin_monetary_policy_configuration", "virtualcoin_independent_monetary_subsidy",
        "GetBlockSubsidy(9, launch), 20 * COIN", "Split(50).miner, 5906825000LL",
        "Subsidy(50000), TREASURY_SUBSIDY", "1824375206825000LL", "275624793175000LL",
        "2099999993175000LL", "GetBlockSubsidy(31 * 525000, consensus), 0"]
}


def check_text(path, text):
    locations=[]
    for token in ANCHORS[path]:
        pattern=r"\s+".join(map(re.escape,token.split()))
        hit=re.search(pattern,text)
        c.need(hit, "Consensus review expected a different source statement in "+path+".")
        locations.append(1+text.count("\n",0,hit.start()))
    if path=="kernel/chainparams.cpp":
        main=text.split("class CMainParams",1)[1].split("class CTestNetParams",1)[0]
        c.need("SetPayee(" in main and "fVirtualCoinMonetaryPolicy =" not in main,
               "Main-chain policy selection needs review.")
    if path=="validation.cpp":
        c.need(locations[0]<locations[1]<locations[2] and locations[3]<locations[4]<locations[5]<locations[6]<locations[7],
               "Validation path order changed.")
    return sorted(set(locations))


def source_checks(src):
    c.folder(src)
    data=c.read(src.parent/"wallet-source-map.json",8*c.MIB)
    tree=json.loads(data)
    c.need(data==c.canonical(tree) and len(tree)==c.COUNT and c.sha(c.pack(tree))==engine.STEP11,
           "Expected the exact Step 11-R2 source map for the separate review.")
    result={}
    for rel in sorted(ANCHORS):
        name="src/"+rel
        body=c.fixed(src/name,tree[name],8*c.MIB)
        result[name]=dict(sha256=tree[name],lines=check_text(rel,body.decode("utf8")),
                          assertions=len(ANCHORS[rel]))
    return result


def split(h):
    """Proposed schedule totals. Participation is a budget, not necessarily paid."""
    if h<=0:
        return 0,0,0
    if h==SPECIAL:
        return 0,0,PAY
    total=(BASE >> (h//INTERVAL))+(EXTRA if h==50 else 0)
    participation=min(COIN,total//2)
    return total-participation,participation,0


def current(h):
    if h<=0:
        return 0
    return 19*COIN if h<=8 else BASE >> (h//INTERVAL)


def schedule():
    c.need(EXTRA==4006825000 and split(50)==(5906825000,COIN,0)
           and split(SPECIAL)==(0,0,PAY) and split(INTERVAL)==(9*COIN,COIN,0)
           and split(4*INTERVAL)==(62500000,62500000,0) and split(31*INTERVAL-1)==(1,0,0)
           and split(31*INTERVAL)==(0,0,0), "Schedule boundaries differ.")
    # Partition every era at the exceptional heights. Compare with independent C++ totals.
    cuts=sorted({1,9,50,51,SPECIAL,SPECIAL+1} | {i*INTERVAL for i in range(1,65)})
    totals=[0]*4
    for start,end in zip(cuts,cuts[1:]):
        opening=(current(start),*split(start))
        c.need(opening==(current(end-1),*split(end-1)), "Nonuniform subsidy interval.")
        totals=[a+(end-start)*b for a,b in zip(totals,opening)]
    now,miner,budget,special=totals
    c.need(now==2099999993175000-BASE-8*COIN and miner==1824375206825000 and
           budget==275624793175000 and special==PAY and miner+budget+special==CAP,
           "Supply accounting does not match the native vectors.")
    bounds=dict(current_issuance_ceiling=now,nominal_schedule=CAP,miner=miner,
        participation_budget=budget,scheduled_destination=special,
        fixed_prefix_unissued=8*COIN,after_prefix_ceiling=CAP-8*COIN,
        no_eligible_at_any_height=miner+special,
        empty_registry_through_height_1445_ceiling=CAP-1445*COIN)
    heights={0,1,8,9,49,50,51,59,60,61,4999,5000,5001,49999,50000,50001,50040,
             1445,1446,1556,1560,2147483646}
    for era in range(1,32):
        heights.update({era*INTERVAL+i for i in (-1,0,1)})
    rows=[]
    for h in sorted(heights):
        m,p,t=split(h)
        rows.append(dict(height=h,current_max=current(h),candidate_budget=m+p+t,
                         candidate_miner=m,participation_budget=p,scheduled_destination=t,
                         issued_if_always_empty=m+t))
    return bounds, rows


def eligible(parent_height,registration_slot,seen):
    slot=parent_height//5
    return slot-288>registration_slot and sum(slot-288<=v<slot for v in set(seen))>=260


def transition(state,h,ids=(),spent=()):
    c.need(h==state["height"]+1 and len(set(ids))==len(ids), "Invalid transition vector.")
    available=sorted(set(ids)-set(spent))
    m,p,t=split(h)
    state["height"]=h
    state["budget"]+=p
    if available and p:
        n=len(available)
        q,r=divmod(p,n)
        for i,key in enumerate(available):
            atoms=q+int((i+n-h%n)%n < r)
            if atoms:
                state["pending"][key]=state["pending"].get(key,0)+atoms
    else:
        state["unissued"]+=p
    payout={}
    if h%EPOCH==0:
        payout,state["pending"]=state["pending"],{}
        state["settled"]+=sum(payout.values())
    c.need(state["budget"]==state["settled"]+state["unissued"]+sum(state["pending"].values())
           and (h!=SPECIAL or not payout), "VPoP accounting or settlement mismatch.")
    return dict(height=h,eligible_before_spends=list(ids),spent=list(spent),miner=m,scheduled_destination=t,
                payout=payout,issued_excluding_fees=m+t+sum(payout.values()),cumulative_budget=state["budget"],
                cumulative_unissued=state["unissued"],cumulative_settled=state["settled"],
                pending=state["pending"].copy())


def simulations():
    def empty():
        return dict(height=0,budget=0,settled=0,unissued=0,pending={})
    tests=[]
    for parent,registered,beats,want in [(1444,0,260,False),(1445,0,259,False),(1445,0,260,True),
            (1554,22,260,False),(1555,22,260,True)]:
        seen=range(parent//5-beats,parent//5)
        ok=eligible(parent,registered,seen)
        c.need(ok==want,"Eligibility boundary mismatch.")
        tests.append(dict(parent_height=parent,registration_slot=registered,prior_heartbeats=beats,eligible=ok))
    first=empty()
    sample=[]
    for h in range(1,1561):
        row=transition(first,h,("C","A","B") if h>=1556 else (),("B",) if h==1560 else ())
        if h in (1,8,9,49,50,51,59,60,1445,1555,1556,1557,1558,1559,1560):
            sample.append(row)
    c.need(first["settled"]==5*COIN and first["unissued"]==1555*COIN and first["pending"]=={}
           and sample[-1]["payout"]=={"A":183333333,"B":133333333,"C":183333334},
           "Epoch, spent bond or rotating atom allocation differs.")
    pivot=empty()
    epoch=[]
    for h in range(1,50041):
        row=transition(pivot,h,("A",) if h>=49981 else ())
        if h in (49980,49981,49999,50000,50001,50039,50040):
            epoch.append(row)
    c.need(epoch[-1]["payout"]=={"A":59*COIN} and epoch[3]["issued_excluding_fees"]==PAY,
           "Scheduled-height epoch mismatch.")
    return dict(eligibility=tests,first_epoch_example=sample,scheduled_epoch_example=epoch)


def payment_tests():
    """Symbolic output roles, with no production scripts or key material."""
    def generic(outputs,fees,configured=True):
        if not configured or not 0<=fees<=CAP:
            return False
        total=other=count=0
        for role,value in outputs:
            total+=value
            if not 0<=value<=CAP or total>CAP:
                return False
            if role=="scheduled":
                count+=1
                if count!=1 or value!=PAY:
                    return False
            else:
                other+=value
                if other>fees:
                    return False
        return count==1
    fee=321
    scenarios=[
        ("exact",0,[("miner",0),("scheduled",PAY)],True,True,True),
        ("with_fees",fee,[("miner",fee),("scheduled",PAY),("witness",0)],True,True,True),
        ("missing_miner_slot",0,[("scheduled",PAY)],True,True,False),
        ("partial_fees",fee,[("miner",fee-1),("scheduled",PAY)],True,True,False),
        ("overclaimed_fees",fee,[("miner",fee+1),("scheduled",PAY)],True,False,False),
        ("missing_destination",0,[("miner",0),("scheduled",PAY)],False,False,False),
        ("regtest_fixture",0,[("miner",0),("wrong",PAY)],True,False,False),
        ("wrong_amount",0,[("miner",0),("scheduled",PAY-1)],True,False,False),
        ("duplicate_script",0,[("miner",0),("scheduled",PAY),("scheduled",0)],True,False,False),
        ("wrong_order",fee,[("scheduled",PAY),("miner",fee)],True,True,False),
        ("out_of_range",CAP,[("miner",CAP),("scheduled",PAY)],True,False,False)]
    rows=[]
    for name,fees,outputs,configured,expected,strict_expected in scenarios:
        ok=generic(outputs,fees,configured)
        strict=ok and outputs[:2]==[("miner",fees),("scheduled",PAY)] and outputs[2:] in ([],[("witness",0)])
        c.need((ok,strict)==(expected,strict_expected),"Scheduled payment predicate differs.")
        rows.append(dict(case=name,fees=fees,outputs=outputs,configured=configured,
                         treasury_check_only=ok,combined_fresh_layout=strict))
    return rows


def model():
    bounds,rows=schedule()
    return dict(scope="VC471-PRIVATE-CONSENSUS-REVIEW",production_authorized=False,
        baseline_active=False,candidate_selects_schedule=True,public_network_launched=False,units="integer atoms (100000000 per VC), no fees except explicit vectors",
        model="Step 11 baseline compared with RC1 schedule from height one",
        supply=bounds,heights=rows,vpop=simulations(),payment_layouts=payment_tests(),
        limits=dict(slot_blocks=5,window_slots=288,min_heartbeats=260,epoch_blocks=60,
            max_carriers_per_block=8,max_identities=256,max_registry_events=512,
            simultaneous_eligibility_upper_bound=8*5*288//260,max_candidate_bonds=65536,
            serialized_composite_beneficiaries=256,prototype_pending_limit=256*60,
            maximum_history_height=2147483646))


def vc(atoms):
    return f"{atoms//COIN:,}.{atoms%COIN:08d}"


def report(data,digest):
    s=data["supply"]
    anchors=data["source_checks"]
    locations="\n".join("- `"+name+"` lines "+", ".join(map(str,entry["lines"])) for name,entry in anchors.items())
    return f"""# VirtualCoin 4.71 | Private consensus review

**Private operator report.** The overlay selects the scheduled rules in the new candidate. This document compares them with the original Step 11 source. Only the build receipts establish whether the resulting programs ran. Keep the report and the operator directory off the web server.

## Shared launch history and differences

The main-chain genesis creates no spendable subsidy. The nine recorded block IDs and height 9 parent remain fixed. Heights 1–8 each pay exactly 19 VC to the separate mining destination, with one transaction and zero fees. The sealed history therefore issued **152 VC**. Its eight omitted participation amounts are never a payable balance.

The Step 11 reference has both monetary and test flags off and an ordinary height 9 limit of 20 VC. RC1 first verifies the same six keys, launch payments and 3-of-5 commitment. It then enables monetary policy on main while keeping test mode off. The first eight blocks replay under these rules. The first open height is 9, with a required miner amount of 19 VC plus fees. Step 11 and RC1 can disagree on a candidate block at this height. The policy comparison assumes zero fees unless stated.

## RC1 scheduled amounts

All amounts in this table are VC. The scheduled path replays from height 1. The participation column is a budget. An epoch payment can include amounts earned at earlier heights.

| Height | Step 11 limit | Scheduled miner | VPoP budget | Scheduled destination |
|---|---:|---:|---:|---:|
| 1–8 each | 19 | 19 | 1 unissued | 0 |
| 9–49 | 20 | 19 | 1 | 0 |
| 50 | 20 | 59.06825000 | 1 | 0 |
| 51–49,999 | 20 | 19 | 1 | 0 |
| 50,000 | 20 | 0 | 0 | 200,000,000 |
| 50,001–524,999 | 20 | 19 | 1 | 0 |
| 525,000 | 10 | 9 | 1 | 0 |
| 2,100,000 | 1.25 | 0.625 | 0.625 | 0 |
| 16,274,999 | 0.00000001 | 0.00000001 | 0 | 0 |
| 16,275,000 onward | 0 | 0 | 0 | 0 |

**Height 50** adds 4,006,825,000 atoms to the 20 VC schedule, giving a budget of 60.06825000 VC. With no eligible participants that block issues 59.06825000 VC plus any fees collected as transfers. The adjustment compensates for the genesis exclusion, replacement of the ordinary subsidy at height 50,000 and integer halving truncation. It contains no compensation for missing participation.

**Height 50,000** replaces the ordinary reward entirely. The scheduled destination receives one exact 200,000,000 VC output. The first output pays the miner only the fees, including a zero-valued miner output when fees are zero. The mandatory output follows, with only the optional final zero-valued witness commitment after it. There is no participation accrual or settlement at this height. The integrated miner constructs this payment. At this height external template clients must opt into segwit, vpop and vc-treasury and include all mandatory outputs in order. Test the full path independently before launch.

## Supply reconciliation

- The Step 11 ordinary schedule has an issuance ceiling of **{vc(s['current_issuance_ceiling'])} VC**. This removes the theoretical height-zero amount and the eight 1 VC shortfalls from the era-boundary test total. `MAX_MONEY` bounds amounts and does not determine issuance.
- The RC1 schedule totals **{vc(s['nominal_schedule'])} VC** in allocations. The miner share is {vc(s['miner'])}, the VPoP budget is {vc(s['participation_budget'])}, and the scheduled destination receives {vc(s['scheduled_destination'])}.
- After the first eight unissued VC alone, the ceiling is **{vc(s['after_prefix_ceiling'])} VC**. Never subtract those eight twice. The same missing amounts are part of the unissued counter when replaying from height 1.
- Even an idealized slot-zero registration cannot earn before height 1,446. At least the first 1,445 participation amounts therefore go unissued under these rules, including the original eight. This tightens the ceiling to **{vc(s['empty_registry_through_height_1445_ceiling'])} VC** before collateral availability and later gaps. Slot-zero registration is a mathematical bound, not a claim about a real participant.
- If no participant ever qualifies, the scheduled miner plus destination outputs total **{vc(s['no_eligible_at_any_height'])} VC**. Fees move existing value. No circulating-supply prediction follows from these ceilings.

## Participation and replay

The live reward prototype uses the parent registry, excludes bonds spent in the candidate block and distributes integer atoms across sorted qualifying identities. The start of remainder allocation rotates by height modulo beneficiary count. Credits accrue by identity and verified destination and settle every 60 blocks. When nobody qualifies, the allocation increments permanent unissued value. The legacy reference and empty-state projection instead track carry. These accounting paths need explicit reconciliation tests. Their balances must never be added together.

A qualifying bond requires at least 100 VC, matching collateral ownership, six blocks of age and coinbase maturity of 100 blocks where applicable. With five blocks per slot, eligibility requires registration before the prior 288-slot window and at least 260 distinct heartbeat slots inside it. The current slot does not count. A synthetic example registered in slot 22 can first earn at height 1,556 with sufficient prior heartbeats. In the vector, three beneficiaries earn through 1,559. One spends its bond at 1,560 and keeps prior credits but earns nothing new. Five VC settle, with no recovery of earlier missed credits.

The registry holds 256 identities and has a generic 512-event limit. The on-chain adapter processes at most eight recognized carriers per block, counting recognized invalid attempts toward that limit. A full window has room for at most 11,520 carriers. With one heartbeat per carrier and 260 per qualifying identity, at most **44** can qualify in one window, even before registrations or ignored events. Load tests must use the effective limit. Historical candidate-bond tracking stops above 65,536 entries, including qualifying outputs before registration. Check incremental and historical reconstruction at that boundary. The prototype credit limit is 15,360 entries versus 256 each for composite pending and payout maps. History is bounded at 2,147,483,646. These constants do not establish safe operational capacity.

## Checks before public release

1. Confirm that the nodes start from the same history and that no incompatible branch above 8 has already been distributed. Use fresh profiles. Preserve the old data.
2. Review the amounts at 50 and 50,000. Verify recovery on independent media. Exercise the exact signing policy with independent custody and an approved offline proof procedure. One operator controls all five key records on PC1.
3. Compare validation, template construction, rollback, reindex and restart across platforms using isolated fixtures at 8/9, 49–51, 59–61, 49,999–50,001, 50,040 and halving boundaries. Unit tests and template checks do not prove full-chain reorganization behavior.
4. Verify the single unpruned chainstate, incremental and historical registry agreement, cold start times, disk recovery and supported load. Check registrations, heartbeat signatures, eligibility, bond spending at the epoch boundary and exact output order.
5. Check real public seed reachability and cross-platform propagation on independent hosts. Rehearse payment confirmation, change, fees, restore and stale transaction handling with disposable funds on an isolated test history. Sign and verify distribution archives only after review.

## Evidence

The local tool checked {sum(v['assertions'] for v in anchors.values())} source statements in {len(anchors)} files against the pinned source inventory. It evaluated {len(data['heights'])} boundary rows and {len(data['payment_layouts'])} symbolic payment cases in Python. Eligibility and settlement examples are synthetic. No private data, native chain replay or spend test is part of this report.

The companion `consensus-vectors.json` uses exact integer atoms. Its SHA-256 is `{digest}`. The Step 11 source map SHA-256 is `{engine.STEP11}`.

### Source locations

{locations}
"""


def review(src:Path,out:Path):
    c.folder(out)
    c.need(not any(out.iterdir()) and not out.is_relative_to(src),
           "Use a new private review directory outside the source.")
    checks=source_checks(src)
    data=dict(model(),source_map_sha256=engine.STEP11,source_checks=checks)
    raw=c.canonical(data)
    digest=c.sha(raw)
    doc=report(data,digest).encode("utf-8")
    c.put(out/JSON,raw)
    c.put(out/MD,doc)
    return dict(report_sha256=c.sha(doc),vectors_sha256=digest,
                source_map_sha256=engine.STEP11,production_authorized=False)


if __name__=="__main__":
    if sys.argv[1:]!=["--self-test"]:
        sys.exit("Use the verified private build controller or --self-test.")
    vectors=model()
    print("[PASS] Synthetic accounting model,",len(vectors["heights"]),"boundary rows and",
          len(vectors["payment_layouts"]),"symbolic payment layouts. No activation.")
