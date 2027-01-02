"""Checks executed against each newly packaged native daemon. No RPC signing or submission."""
import hashlib
import common as c, fixture as f, review
from review import need
HOSTS=["node1.virtualcoin.ca","node2.virtualcoin.ca"]
HELP=("getnewaddress","getaddressinfo","walletcreatefundedpsbt","decodepsbt","walletprocesspsbt",
      "finalizepsbt","decoderawtransaction","testmempoolaccept","sendrawtransaction",
      "getblocktemplate","submitblock","generatetoaddress")
GBT='{"rules":["segwit","vpop","vc-treasury"]}'

def expected(bind,profile):
    keys=bind["keys"]
    need(len(keys)==5 and sorted(keys)==keys,"Expected five sorted keys.")
    _,_,script=review.scripts(dict(enumerate(keys)),bytes.fromhex(bind["policy"]["payout_script"]))
    return dict(chain="main",monetary_policy=True,treasury_test=False,launch_tip=f.KNOWN[-1],
                genesis=f.KNOWN[0],pq_height=1,p2p_port=28755,seeds=HOSTS,
                treasury_commitment=script[2:].hex(),profile=profile)

def check_policy(rpc,bind,profile):
    got=rpc("getvc471policy")
    wanted=expected(bind,profile)
    need(isinstance(got,dict) and c.pack(got)==c.pack(wanted),"Runtime consensus, public keys, profile or seeds differ.")
    return c.sha(c.pack(wanted))

def offline(rpc,bind):
    check_policy(rpc,bind,"offline")
    info=rpc("getmininginfo")
    need(info["chain"]=="main" and info["blocks"]==8,"Native mining RPC and sealed history disagree.")
    for method in HELP:
        result=rpc("help",method)
        need(isinstance(result,str) and result.strip().split()[:1]==[method],
             "Missing native RPC definition for "+method)
    print("[PASS] Active monetary rules, 3-of-5 destination, both seeds and wallet/mining methods verified.")

def template(rpc,bind):
    check_policy(rpc,bind,"public")
    info=rpc("getblocktemplate",GBT)
    wanted={"height":9,"previousblockhash":f.KNOWN[8],"coinbasevalue":1900000000,
            "vpop_required_outputs":[],"vpop_required_total":0,"vpop_epoch_blocks":60,
            "vpop_template_version":1,"transactions":[]}
    need(all(k in info and c.pack(info[k])==c.pack(v) for k,v in wanted.items()),
         "Public block 9 template differs from the approved 19 VC miner and empty participation set.")
    need(rpc("getblockcount")==8,"Unexpected block during template inspection.")
    return c.sha(c.pack(wanted))
