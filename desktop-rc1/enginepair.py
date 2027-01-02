"""Two local Linux daemons, one bootstrap. Require the caller's isolated network."""
from contextlib import contextmanager
import json, os, re, subprocess, sys, time
import common as c, fixture as f, probe as p, engine, features
from probe import CLI, DAEMON, identity, program, env, cookie_state, permitted
from review import need, sha, Stop

HOST = "127.0.0.1:29544"


def arguments(data, serve):
    daemon, client = p.arguments(data)
    # The original app's offline profile stays separate from this test.
    port = "-rpcport=" + ("29554" if serve else "29555")
    for opts in daemon, client:
        opts[opts.index("-rpcport="+p.RPC_PORT)] = port
    daemon[daemon.index("-networkactive=0")] = "-networkactive=1"
    # Only in an unshared network namespace, let an older pinned tip be used
    # to inspect a candidate template. Neither the desktop nor seeds use this option.
    daemon[daemon.index("-walletbroadcast=0")]="-walletbroadcast=1"
    daemon.append("-maxtipage=2147483647")
    daemon.extend(["-onlynet=ipv4", "-natpmp=0", "-i2pacceptincoming=0"])
    if serve:
        # The serving process checks the same walletless profile used by the Linux seed launcher.
        daemon.remove("-nowallet")
        daemon.remove("-walletbroadcast=1")
        daemon[daemon.index("-disablewallet=0")]="-disablewallet=1"
        daemon[daemon.index("-listen=0")] = "-listen=1"
        daemon.append("-bind=" + HOST)
    else:
        daemon[daemon.index("-connect=0")] = "-connect=" + HOST
    return daemon, client


ACTIONS = {"getnetworkinfo","getblockchaininfo","getblockhash","getblock","getchaintips",
           "getpeerinfo","verifychain","getrawmempool","listwallets","listwalletdir","stop"}


@contextmanager
def node(images,data,address,check,*,bootstrap=None):
    c.folder(data)
    need(data.name=="data" and data.parent.name=="probe","Unexpected probe folder.")
    check()
    files={}
    for name in (DAEMON,CLI):
        path,pin=images[name]
        before=identity(path)
        need(path.name==name and os.access(path,os.X_OK) and sha(c.read(path,512*c.MIB))==pin
             and identity(path)==before,"Node or CLI changed.")
        files[name]=(path,before)
    need(not any(data.iterdir()),"New pair profile required.")
    node_opts,cli_opts=arguments(data,bootstrap is not None)
    if bootstrap:
        need(bootstrap.is_absolute() and bootstrap.resolve(strict=True)==bootstrap and not any(data.iterdir()),
             "Fresh import profile required.")
        node_opts.append("-loadblock="+str(bootstrap))
    private_env=env(data.parent)
    cookie=data/".cookie"
    need(not os.path.lexists(cookie),"Old local RPC file found. Preserve the session.")
    start=time.monotonic()
    log=data.parent/("import.log" if bootstrap else "follower.log")
    with log.open("xb") as stream:
        daemon=subprocess.Popen([program(files,DAEMON),*node_opts],cwd=data.parent,env=private_env,
                stdin=subprocess.DEVNULL,stdout=stream,stderr=subprocess.STDOUT,
                start_new_session=os.name=="posix",close_fds=True)
    rpc=None
    stopped=False
    try:
        while not cookie.exists():
            if daemon.poll() is not None:
                code=daemon.returncode
                raise Stop("Wallet node exited before local startup (exit "+str(code)+"). Keep "+log.name+" local.")
            need(time.monotonic()-start<120,"No local RPC file appeared.")
            time.sleep(0.1)
        auth=cookie_state(cookie)
        def rpc(*args,wait=False):
            args=tuple(map(str,args))
            need((args and args[0] in ACTIONS and permitted(args,address))
                 or args in (("getvc471policy",),("getblockcount",),("getblocktemplate",features.GBT)),"Unexpected local action.")
            need(daemon.poll() is None and cookie_state(cookie)==auth,"Node or local RPC file changed.")
            flags=["-rpcwait","-rpcwaittimeout=90"] if wait else []
            result=subprocess.run([program(files,CLI),*cli_opts,*flags,*args],cwd=data.parent,env=private_env,
                stdin=subprocess.DEVNULL,capture_output=True,timeout=130 if wait else 45)
            need(result.returncode==0 and len(result.stdout)<1024**2,
                 "Local "+args[0]+" failed (exit "+str(result.returncode)+"). Preserve the directory.")
            value=result.stdout.decode("utf-8").strip()
            return value if args[0] in ("getblockhash","getblock","stop","unloadwallet") else json.loads(value)
        rpc("getnetworkinfo",wait=True)
        yield rpc
        check()
        rpc("stop")
        stopped=True
    finally:
        if not stopped and daemon.poll() is None:
            if rpc is not None:
                try:
                    rpc("stop")
                    stopped=True
                except Exception:
                    pass
            # On Windows terminate() would force-kill the node. Never do that.
            if not stopped and os.name=="posix" and daemon.poll() is None:
                daemon.terminate()
        try:
            code=daemon.wait(timeout=300)
        except subprocess.TimeoutExpired:
            raise Stop("Shutdown pending. Keep the system running and preserve the profile.") from None
    need(code==0 and not os.path.lexists(cookie),"Could not confirm clean shutdown.")


def peer(rpc, inbound):
    net = rpc("getnetworkinfo")
    peers = rpc("getpeerinfo")
    need(net.get("version") == 47100 and net.get("networkactive") is True and
         net.get("connections") == len(peers) == 1 and net.get("connections_in") == int(inbound) and
         net.get("connections_out") == int(not inbound), "Expected one isolated loopback connection.")
    remote = peers[0]
    need(remote.get("inbound") is inbound and remote.get("version", 0) > 0 and
         re.fullmatch(r"127\.0\.0\.1:[0-9]{1,5}", remote.get("addr", "")) and
         (remote.get("addrbind") if inbound else remote["addr"]) == HOST,
         "Peer role, endpoint or handshake mismatch.")
    return remote


def await_tip(rpc, check):
    end = time.monotonic() + 150
    while True:
        check()
        state = rpc("getblockchaininfo")
        height = state["blocks"]
        need(state["chain"] == "main" and state["pruned"] is False and
             type(height) is int and 0 <= height <= 8 and state["bestblockhash"] == f.KNOWN[height],
             "Peer reported a different chain.")
        if height == 8 and state["headers"] == 8:
            return
        need(time.monotonic() < end, "Loopback peer sync timed out. Preserve both test profiles.")
        time.sleep(.5)


def verify(rpc, bind, *, headless=False):
    need((headless or (rpc("listwallets") == [] and rpc("listwalletdir")["wallets"] == [])) and
         rpc("getrawmempool") == [] and rpc("verifychain", 4, 0) is True,
         "Loopback validation, mempool or wallet isolation failed.")
    for i, block_id in enumerate(f.KNOWN):
        need(rpc("getblockhash", i) == block_id and p.block_bytes(rpc, block_id) == bind["blocks"][i],
             "A loopback block differs from the sealed history.")
    need(rpc("getchaintips") == [dict(height=8, hash=f.KNOWN[-1], branchlen=0, status="active")],
         "Unexpected chain tip during peer test.")


def evidence(daemon_sha, cli_sha):
    return dict(scope="VC471-LOOPBACK-PAIR", platform="linux-x86_64",
                node_sha256=daemon_sha, cli_sha256=cli_sha, tip=f.KNOWN[8],
                manifest_sha256=c.MANIFEST, height=8, imported_nodes=1, synced_without_import=1,
                checkpoints_checked_per_node=9, raw_blocks_checked_per_node=9,
                public_profile=True, source_wallet_disabled=True, height9_templates=2, height9_miner_atoms=1900000000,
                vpop_template_version=1, epoch_length=60, test_only_tip_age_override=True,
                active_loopback_links=1, external_peers=0, wallets_loaded=0,
                clean_stops=2, new_blocks_created=0, production_authorized=False)


def test(root, images, bind, check):
    """root must exist and be empty. images maps filenames to absolute Paths."""
    c.folder(root)
    need(sys.platform == "linux" and not any(root.iterdir()) and set(images) == {DAEMON, CLI},
         "Fresh Linux loopback test inputs required.")
    check()
    import localnet
    localnet.loopback()
    programs = {}
    for name, path in images.items():
        need(path.name == name and path.resolve(strict=True) == path, "Unexpected native image path.")
        raw = c.read(path, 512*c.MIB)
        if name == DAEMON:
            c.check_daemon(raw, bind)
            need(engine.MARKER in raw, "Expected a mainnet wallet node.")
        programs[name] = (path, sha(raw))
    del raw
    ids, frames, manifest = f.assemble(bind["blocks"], bind["policy"])
    need(ids == f.KNOWN and frames == bind["frames"] and sha(manifest) == c.MANIFEST,
         "Unexpected bootstrap history.")
    bootstrap = root/"source"/"bootstrap.dat"
    c.put(bootstrap, frames)
    source, follower = [root/x/"probe"/"data" for x in ("source", "follower")]
    for data in (source, follower):
        data.mkdir(parents=True, mode=0o700)
    print("[INFO] Linux loopback sync. Only the source node imports the sealed blocks.", flush=True)
    with node(programs, source, bind["address"], check, bootstrap=bootstrap) as a:
        await_tip(a, check)
        need(a("getpeerinfo") == [] and a("getnetworkinfo")["networkactive"] is True,
             "Source node already connected before the follower started.")
        with node(programs, follower, bind["address"], check) as b:
            await_tip(b, check)
            peer(a, True)
            peer(b, False)
            verify(a, bind, headless=True)
            verify(b, bind)
            need(features.template(a,bind)==features.template(b,bind),"Public template mismatch.")
            print("[PASS] Both public-mode nodes returned height 9 templates with the sealed parent, 19 VC and no accrued payouts.")
            print("[INFO] Isolated template test only. No block mined or submitted.")
            peer(a, True)
            peer(b, False)
            check()
    check()
    localnet.loopback()
    need(c.read(bootstrap) == frames and all(sha(c.read(path, 512*c.MIB)) == digest
         for path,digest in programs.values()), "Peer programs or input changed.")
    print("[PASS] Linux follower synced 0-8 with no import. Both nodes matched all blocks and stopped cleanly.")
    return evidence(programs[DAEMON][1], programs[CLI][1])
