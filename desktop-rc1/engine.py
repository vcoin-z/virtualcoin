"""Derive both builds from one authenticated and unchanged Step 11-R2 tree."""
import os
import common as c
from review import need, sha, pack
from public_node import MARKER
import public_node, public_policy
STEP11 = "948dae4d59976f01a86101a747a0fd940615a9a8959612d61f5a71cee50e5ce7"
HOSTS=("node1.virtualcoin.ca","node2.virtualcoin.ca")

def derive(src,tree):
    c.folder(src)
    need(len(tree)==c.COUNT and sha(pack(tree))==STEP11,
         "Expected the exact Step 11-R2 source inventory.")
    def get(name):
        key=c.safe(name)
        need(key in tree,"Unknown overlay input "+key)
        return c.fixed(src/key,tree[key],8*c.MIB)
    policy=public_policy.overlay(get)
    node=public_node.overlay(get)
    need(not set(policy).intersection(node),"Conflicting native source edits.")
    changes={**policy,**node}
    need({"src/init.cpp","src/kernel/chainparams.cpp","src/rpc/server.cpp"} <= set(changes)
         and not {c.PAY,c.PREFIX}.intersection(changes),"Unexpected activation scope.")
    for name,body in changes.items():
        need(name.startswith("src/") and isinstance(body,bytes) and body and body!=get(name)
             and b"\0" not in body and len(body)<=8*c.MIB,"Unexpected source replacement for "+name)
    params=changes["src/kernel/chainparams.cpp"].split(b"class CRegTestParams")[0]
    need(all(host.encode() in params for host in HOSTS) and MARKER in changes["src/init.cpp"]
         and b"getvc471policy" in b"".join(changes.values()),"Missing release policy or peer hooks.")
    return {**tree,**{n:sha(v) for n,v in changes.items()}},changes

def stage(src,dst,tree):
    c.folder(src)
    c.folder(dst.parent)
    need(dst != src and not dst.is_relative_to(src) and not src.is_relative_to(dst)
         and not os.path.lexists(dst),"A new build directory is required.")
    need(c.check_tree(src,tree)==STEP11,"Unexpected Step 11-R2 source.")
    want,changes=derive(src,tree)
    dst.mkdir(mode=0o700)
    for name,pin in sorted(want.items()):
        data=changes[name] if name in changes else c.read(src/c.safe(name))
        need(sha(data)==pin,"Source changed during staging.")
        target=dst/name
        target.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
        with target.open("xb") as stream: stream.write(data)
    c.check_tree(dst,want)
    print("[PASS] Fresh source tree. Original headers unchanged. Native files changed",len(changes))
    return want
