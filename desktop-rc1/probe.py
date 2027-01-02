"""Run two independent launches on a new profile using only the local companion CLI."""
from contextlib import contextmanager
from pathlib import Path
import json, stat, os, re, time, subprocess
import common as c, fixture as f, features
from review import need, Stop, sha, pack
EXE=".exe" if os.name=="nt" else ""
DAEMON="virtualcoind"+EXE
CLI="virtualcoin-cli"+EXE
RPC_PORT="28754"
NAME="VC471Probe"

def env(root):
    if os.name=="nt":
        system=os.environ["SystemRoot"]
        return {"SystemRoot":system,"WINDIR":system,"PATH":str(Path(system)/"System32"),
                "TEMP":str(root),"TMP":str(root),"USERPROFILE":str(root),
                "LOCALAPPDATA":str(root),"APPDATA":str(root)}
    return {"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C","HOME":str(root),"TMPDIR":str(root)}

def identity(path):
    t=path.lstat()
    need(stat.S_ISREG(t.st_mode) and t.st_nlink==1 and not getattr(t,"st_file_attributes",0)&1024 and
         t.st_size>0,"Unexpected local file identity.")
    if os.name=="posix":
        need(t.st_uid==os.geteuid() and not t.st_mode&0o6022,"Unexpected local file permissions.")
    return (t.st_dev,t.st_ino,t.st_size,t.st_mtime_ns)

def verify_network(net,peers):
    need(type(net) is dict and type(net.get("version")) is int and net["version"]==47100,
         "Unexpected native node version.")
    need(net.get("networkactive") is False and peers==[] and all(
        type(net.get(k)) is int and net[k]==0 for k in ("connections","connections_in","connections_out")),
        "Expected disabled P2P with zero peers.")


def arguments(data):
    both=["-chain=main","-noconf","-datadir="+str(data),"-rpcport="+RPC_PORT]
    daemon=both+["-nosettings","-disablewallet=0","-nowallet","-walletbroadcast=0","-server=1","-rpcservertimeout=1800","-rpcbind=127.0.0.1",
        "-rpcallowip=127.0.0.1","-networkactive=0","-connect=0","-listen=0","-listenonion=0",
        "-discover=0","-dnsseed=0","-fixedseeds=0","-dns=0","-nodebuglogfile",
        "-printtoconsole=0","-prune=0","-assumevalid=0","-checklevel=4","-checkblocks=0","-par=2"]
    client=both+["-rpcconnect=127.0.0.1","-rpcclienttimeout=30"]
    return daemon,client


def cookie_state(path):
    # Check only file metadata. The native CLI handles its own local authentication.
    current=identity(path)
    need((os.name=="nt" or path.lstat().st_mode & 0o077==0) and current[2]>0,"Unexpected local RPC file permissions.")
    return current


def program(files,name):
    file,original=files[name]
    need(identity(file)==original,"A validated program changed.")
    return str(file)


# This fresh profile is allowed a single test wallet.
READS={("getchaintips",),("getnetworkinfo",),("getpeerinfo",),("getblockchaininfo",),("getrawmempool",),
       ("verifychain","4","0"),("stop",),("listwallets",),("listwalletdir",),("getwalletinfo",),
       ("createwallet",NAME,"true","true"),("loadwallet",NAME),("unloadwallet",NAME)}


def permitted(args,address):
    if args in (("getvc471policy",),("getmininginfo",)) or (len(args)==2 and args[0]=="help" and args[1] in features.HELP):
        return True
    if args in READS or args==("validateaddress",address):
        return True
    if len(args)==2 and args[0]=="getblockhash":
        return args[1] in tuple(map(str,range(9)))
    if len(args)==3 and args[0]=="getblock" and args[2]=="0":
        return args[1] in f.KNOWN
    return False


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
    node_opts,cli_opts=arguments(data)
    if bootstrap:
        need(bootstrap.is_absolute() and bootstrap.resolve(strict=True)==bootstrap and not any(data.iterdir()),
             "Fresh import profile required.")
        node_opts.append("-loadblock="+str(bootstrap))
    private_env=env(data.parent)
    cookie=data/".cookie"
    need(not os.path.lexists(cookie),"Old local RPC file found. Preserve the session.")
    start=time.monotonic()
    log=data.parent/("import.log" if bootstrap else "restart.log")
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
            need(permitted(args,address),"Unexpected local action.")
            need(daemon.poll() is None and cookie_state(cookie)==auth,"Node or local RPC file changed.")
            flags=["-rpcwait","-rpcwaittimeout=90"] if wait else []
            result=subprocess.run([program(files,CLI),*cli_opts,*flags,*args],cwd=data.parent,env=private_env,
                stdin=subprocess.DEVNULL,capture_output=True,timeout=130 if wait else 45)
            need(result.returncode==0 and len(result.stdout)<1024**2,
                 "Local "+args[0]+" failed (exit "+str(result.returncode)+"). Preserve the directory.")
            value=result.stdout.decode("utf-8").strip()
            return value if args[0] in ("getblockhash","getblock","stop","unloadwallet","help") else json.loads(value)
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


def state(rpc,h,tip):
    verify_network(rpc("getnetworkinfo"),rpc("getpeerinfo"))
    need(rpc("getrawmempool")==[],"Mempool is not empty.")
    info=rpc("getblockchaininfo")
    need(info["chain"]=="main" and info["pruned"] is False
         and all(type(info[k]) is int and info[k]==h for k in ("blocks","headers"))
         and info["bestblockhash"]==tip and rpc("getblockhash",h)==tip,
         "Unexpected local height or tip. Preserve all history.")


def block_bytes(rpc,blockid):
    text=rpc("getblock",f.digest(blockid),0)
    need(type(text) is str and len(text)%2==0 and 160<len(text)<32768
         and re.fullmatch("[0-9a-f]+",text),"Unexpected block bytes.")
    return bytes.fromhex(text)


def destination(rpc,info):
    result=rpc("validateaddress",info["address"])
    need(result.get("isvalid") is True and result.get("address")==info["address"]
         and result.get("scriptPubKey")==info["payout_script"] and result.get("witness_version")==1
         and result.get("witness_program")==info["payout_script"][4:],
         "Native node disagrees with mining receipt.")


def check_full(rpc,blocks,policy):
    ids,bootstrap,manifest=f.assemble(blocks,policy)
    state(rpc,8,ids[-1])
    for h,expected in enumerate(ids):
        need(rpc("getblockhash",h)==expected and block_bytes(rpc,expected)==blocks[h],
             "Live headers or blocks differ from the stored prefix.")
    need(rpc("verifychain",4,0) is True,"Native verifychain failed.")
    state(rpc,8,ids[-1])
    need(ids==f.KNOWN and rpc("getchaintips")==[dict(height=8,hash=ids[8],branchlen=0,status="active")],
         "Unexpected active tip or an alternate branch.")
    return ids,bootstrap,manifest


def wallet(rpc,first):
    need(rpc("listwallets")==[],"A wallet was unexpectedly loaded on startup.")
    def directory():
        return [obj["name"] for obj in rpc("listwalletdir")["wallets"]]
    need(directory()==([] if first else [NAME]),"Unexpected test wallet directory.")
    result=rpc("createwallet",NAME,"true","true") if first else rpc("loadwallet",NAME)
    need(result.get("name")==NAME and rpc("listwallets")==[NAME],"Blank test wallet is not the sole loaded wallet.")
    info=rpc("getwalletinfo")
    need(info["walletname"]==NAME and info["format"]=="sqlite" and info["private_keys_enabled"] is False
         and info["descriptors"] is True and info["blank"] is True and info["external_signer"] is False
         and info["keypoolsize"]==info["keypoolsize_hd_internal"]==info["txcount"]==0,
         "Expected one empty descriptor wallet with private keys disabled.")
    last=info["lastprocessedblock"]
    need(last["height"]==8 and last["hash"]==f.KNOWN[8],"The wallet and node tips differ.")
    rpc("unloadwallet",NAME)
    need(rpc("listwallets")==[] and directory()==[NAME],"Could not verify clean test wallet unload.")

def evidence(platform,bind,want):
    report=dict(scope="VC471-STEP11-OFFLINE",platform=platform,version=47100,chain="main",
        source_sha256=sha(pack(want)),inputs_sha256=c.INPUT,r2_sha256=c.RECEIPT,manifest_sha256=c.MANIFEST,
        public_header_sha256=want[c.PAY],checkpoint_header_sha256=want[c.PREFIX],
        checkpoint_ids=f.KNOWN,tip=f.KNOWN[8],height=8,public_keys=6,threshold=3,
        mining_public_sha256=sha(bind["miner"]),signer_public_sha256=[sha(k) for k in bind["keys"]],
        bootstrap_sha256=sha(bind["frames"]),reward_vc=19,issued_vc=152,unissued_vc=8,
        wallet_support=True,blank_wallet_reload=True,private_keys_enabled=False,
        raw_blocks_matched_twice=True,full_chain_verified_twice=True,clean_stops=2,
        peer_connections=0,new_blocks_created=0,gui_built=False,signed_enrollment=False,
        independent_backup_verified=False,production_authorized=False)

    import engine
    if report["source_sha256"]!=engine.STEP11:
        report.update(scope="VC471-MAIN-RC1-ISOLATED-PROBE",
                policy_rpc_sha256=sha(pack(features.expected(bind,"offline"))),
                rpc_help=list(features.HELP),both_peer_names_checked=True)
    return report

def validate_report(report,platform,bind,want):
    expected=evidence(platform,bind,want)
    suffix=".exe" if platform=="windows-x64" else ""
    images=report["images"]
    need(set(images)=={"virtualcoind"+suffix,"virtualcoin-cli"+suffix} and
         all(f.digest(pin) for pin in images.values()) and len(set(images.values()))==2,
         "Wrong platform image inventory.")
    need(pack(report)==pack(dict(expected,images=images)),"Wallet results or platform inputs differ.")

def run(root,images,bind,want,check):
    c.folder(root)
    need(set(images)=={DAEMON,CLI},"Unexpected native program names.")
    check()
    pins={}
    for name,path in images.items():
        need(path.name==name and path.resolve(strict=True)==path and path.is_relative_to(root),
             "Unexpected program path.")
        body=c.read(path,512*c.MIB)
        if name==DAEMON: c.check_daemon(body,bind)
        pins[name]=sha(body)
    del body
    programs={n:(p,pins[n]) for n,p in images.items()}
    print("[PASS] Wallet node contains 9 block IDs and 6 full public keys.")
    ids,frames,manifest=f.assemble(bind["blocks"],bind["policy"])
    need(ids==f.KNOWN and frames==bind["frames"] and sha(manifest)==c.MANIFEST,
         "Unexpected bootstrap inputs.")
    folder=root/"fixture"
    folder.mkdir(mode=0o700)
    for name,block in zip(f.RAW_NAMES,bind["blocks"],strict=True): c.put(folder/name,block)
    c.put(folder/"manifest.json",manifest)
    bootstrap=folder/"bootstrap.dat"
    c.put(bootstrap,frames)
    data=root/"probe"/"data"
    data.parent.mkdir(mode=0o700)
    data.mkdir(mode=0o700)
    for first in (True,False):
        need(f.validate_bundle(folder,c.MANIFEST)==ids,"Local block bundle changed.")
        with node(programs,data,bind["address"],check,bootstrap=bootstrap if first else None) as rpc:
            destination(rpc,dict(address=bind["address"],payout_script=bind["policy"]["payout_script"]))
            end=time.monotonic()+120
            while first and rpc("getblockchaininfo")["blocks"]<8 and time.monotonic()<end:
                time.sleep(.25)
            need(check_full(rpc,bind["blocks"],bind["policy"])[2]==manifest,
                 "Wallet node history changed.")
            if first: features.offline(rpc,bind)
            else: features.check_policy(rpc,bind,"offline")
            wallet(rpc,first)
            state(rpc,8,ids[8])
        print("[PASS]", "Import and blank wallet creation" if first else "Restart and blank wallet reload",
              "verified. All nine blocks matched. No peers. Clean stop.")
    check()
    need(f.validate_bundle(folder,c.MANIFEST)==ids and
         all(sha(c.read(p,512*c.MIB))==pins[n] for n,p in images.items()),"Output changed.")
    platform="windows-x64" if EXE else "linux-x86_64"
    report=dict(evidence(platform,bind,want),images=pins)
    validate_report(report,platform,bind,want)
    return report

def diagnostic(scratch):
    # Only a small allowlisted status can leave the fresh QA directory.
    path=scratch/"qa-failure.txt"
    if path.exists():
        try:
            line=c.read(path,256).decode("ascii").strip()
            if re.fullmatch(r"[A-Za-z0-9_-]{1,40} [A-Za-z0-9_]{1,60} (?:backend|gui|storage7|unknown|windows_entry)\.py:[0-9]{1,7}",line):
                return line
        except (OSError,UnicodeError,Stop):
            pass
    stage="before private profile"
    for p in scratch.glob("vcqa-*/scratch"):
        stage="profile created"
        if (p/"chain").exists(): stage="chain directory ready"
        if (p/"initialized").exists(): stage="node verified"
        if (p/"chain/.cookie").exists(): stage+=" / node shutdown unconfirmed"
    return stage
