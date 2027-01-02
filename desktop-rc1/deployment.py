"""Local planning only. Never resolves a hostname or configures a running node."""
import json, re
import common as c, fixture

HOSTS = ("node1.virtualcoin.ca","node2.virtualcoin.ca")
def prepare(source,out,tree):
    name="src/kernel/chainparams.cpp"
    raw=c.fixed(source/name,tree[name],2*c.MIB)
    port=re.search(rb"\bnDefaultPort\s*=\s*([0-9]+)\s*;",raw)
    c.need(port and int(port[1])==28755,"Review the public peer port in chainparams.cpp.")
    peers=[{"host":h,"port":int(port[1]),"port_origin":"main-chain default, external readiness unverified",
            "p2p_handshake_checked":False,"external_sync_checked":False} for h in HOSTS]
    doc=dict(version="4.71",purpose="Operator review only",production_authorized=False,
             compiled_peers=peers,chain="main",wire_magic_hex=fixture.MAGIC,
             checkpoint_ids=fixture.KNOWN,automatic_dns_seed_enabled=True,
             active_public_peer_configuration=True,live_explorer=False,
             decision_pending="External sync, cross-platform payments, consensus, recovery and release sign-off",
             independent_recovery_verified=False,public_software_signing_verified=False)
    body=c.canonical(doc)
    c.put(out/"peer-plan.json",body)
    print("[INFO] Candidate peer settings saved. Default P2P port 28755. No public hosts contacted.")
    return c.sha(body)
