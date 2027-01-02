"""VirtualCoin desktop. Only a normal launch may use the public node and wallet."""
import hashlib,json,os,re,stat,subprocess,sys,tempfile,time,uuid
from decimal import Decimal
from pathlib import Path
from contextlib import ExitStack
import storage7
from pins471 import ASSETS, BLOCKS, IDS, TREASURY

WIN=os.name=="nt"
EXE=".exe" if WIN else ""
DAEMON="virtualcoind"+EXE
CLI="virtualcoin-cli"+EXE
NO_WINDOW=0x08000000 if WIN else 0
SEEDS=("node1.virtualcoin.ca","node2.virtualcoin.ca")
HEX=re.compile(r"[0-9a-f]{64}")
PQ=re.compile(r"vq1p[023456789acdefghjklmnpqrstuvwxyz]{109}")
PUBLIC_RPC=frozenset(("walletcreatefundedpsbt","decodepsbt","walletprocesspsbt","decoderawtransaction",
                      "testmempoolaccept","sendrawtransaction","generatetoaddress","restorewallet","gettxout"))
SLOW_RPC=frozenset(("createwallet","loadwallet","restorewallet","backupwallet","getnewaddress","verifychain",
                    "walletpassphrase","walletprocesspsbt","walletcreatefundedpsbt","generatetoaddress"))

class WalletError(Exception):
    def __init__(self,text):
        self.user_message=text
        super().__init__(text)

def need(ok,text="The local wallet check did not pass. Keep the profile for review."):
    if not ok: raise WalletError(text)

def value(v):
    text=format(v,"f") if isinstance(v,Decimal) else str(v)
    need(type(v) in (str,int,Decimal) and re.fullmatch(r"[0-9]{1,9}(?:\.[0-9]{1,8})?",text),
         "An amount must have at most eight decimal places.")
    n=Decimal(text)
    need(0<n<=221000000,"Amount out of range.")
    return n

def ordinary(p):
    info=storage7.plain(p)
    need(p.is_absolute() and p.resolve(strict=True)==p and stat.S_ISREG(info.st_mode))
    return (info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns)

def digest(p):
    before=ordinary(p)
    h=hashlib.sha256()
    with p.open("rb") as file:
        for b in iter(lambda:file.read(1024**2),b""): h.update(b)
    need(before==ordinary(p))
    return h.hexdigest()

def valid(name):
    return isinstance(name,str) and re.fullmatch("[A-Za-z][A-Za-z0-9]{0,31}",name) and not re.fullmatch(
        "CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9]|VC471Probe|wallets|export|blocks|chainstate|indexes|regtest",name,re.I)

def password(value):
    need(isinstance(value,str) and re.fullmatch(r"[ -~]{20,512}",value) and value==value.strip(),
         "Use 20 to 512 printable ASCII characters with no spaces at the ends.")
    return value.encode("ascii")

def environment(root):
    env={"HOME":str(root),"TMPDIR":str(root),"PATH":"/usr/bin:/bin","LC_ALL":"C"}
    if WIN:
        sysroot=os.environ["SystemRoot"]
        env={"SystemRoot":sysroot,"WINDIR":sysroot,"PATH":str(Path(sysroot)/"System32"),
             "TEMP":str(root),"TMP":str(root),"APPDATA":str(root),"LOCALAPPDATA":str(root),"USERPROFILE":str(root)}
    return env

def profile(test):
    if test:
        p=Path(tempfile.mkdtemp(prefix="vcqa-",dir=Path.cwd()))
        return storage7.secure_dir(p/"scratch")
    if WIN:
        parent=Path(os.environ["LOCALAPPDATA"])
        need(parent.is_absolute() and parent.resolve(strict=True)==parent and parent.drive.endswith(":"))
        name="VirtualCoin-471-Main"
    else:
        import pwd
        parent=Path(pwd.getpwuid(os.getuid()).pw_dir)
        need(os.geteuid()>0 and parent.parent==Path("/home") and parent.resolve()==parent)
        name=".virtualcoin-471-main"
    root=storage7.secure_dir(parent/name)
    need(root.resolve()==root)
    return root

def arguments(data,qa=True):
    both=["-chain=main","-noconf","-datadir="+str(data),"-rpcport=28754"]
    network=(["-networkactive=0","-walletbroadcast=0","-connect=0","-dnsseed=0","-dns=0"] if qa else
             ["-networkactive=1","-walletbroadcast=1","-dns=1","-dnsseed=1","-port=28755",
              *["-addnode="+host+":28755" for host in SEEDS]])
    daemon=both+network+["-nosettings","-disablewallet=0","-nowallet","-server=1","-rpcservertimeout=1800",
        "-rpcbind=127.0.0.1","-rpcallowip=127.0.0.1","-listen=0","-listenonion=0",
        "-discover=0","-fixedseeds=0","-nodebuglogfile","-printtoconsole=0","-prune=0",
        "-assumevalid=0","-checklevel=4","-checkblocks=0","-par=2"]
    client=both+["-rpcconnect=127.0.0.1","-rpcclienttimeout=1800"]
    return daemon,client


class Backend:
    def __init__(self):
        self.stack=ExitStack()
        self.daemon=None
        self.name=None
        self.auth=None
        self.assets=Path(getattr(sys,"_MEIPASS",Path(__file__).resolve().parent))/"pc1"
        self.qa=bool(sys.argv[1:])
        self.pending=None

    def rpc(self,method,*args,wallet=None,secret=None,wait=False):
        need(not self.qa or method not in PUBLIC_RPC,"This action requires the main network.")
        need(self.daemon is not None and self.daemon.poll() is None,"The local node is unavailable.")
        need(self.auth and ordinary(self.cookie)==self.auth and ordinary(self.assets/CLI)==self.client_stat)
        flags=["-rpcwait","-rpcwaittimeout=90"] if wait else []
        if wallet:
            need(valid(wallet))
            flags.append("-rpcwallet="+wallet)
        blob=b""
        if method=="createwallet":
            flags.append("-stdin")
            blob=password(secret)+b"\nfalse\ntrue\n"
        elif method=="walletpassphrase":
            flags.append("-stdinwalletpassphrase")
            blob=password(secret)+b"\n"
        else:
            need(secret is None)
            # PSBTs and signed transactions may exceed the Windows argument limit.
            if method in PUBLIC_RPC:
                need(all("\n" not in str(v) and "\r" not in str(v) for v in args))
                flags.append("-stdin")
                blob="".join(str(v)+"\n" for v in args).encode("utf8")
                args=()
        result=subprocess.run([str(self.assets/CLI),*self.client,*flags,method,*map(str,args)],
                 cwd=self.root,env=environment(self.root),input=blob,stdout=subprocess.PIPE,
                 stderr=subprocess.DEVNULL,timeout=1850 if method in SLOW_RPC else 145,
                 creationflags=NO_WINDOW)
        need(result.returncode==0 and len(result.stdout)<4*1024**2,
             {"walletpassphrase":"The wallet could not be unlocked. Check your passphrase.",
              "walletcreatefundedpsbt":"Could not fund the payment. Check confirmed funds, amount and fee rate.",
              "restorewallet":"Recovery failed. Keep the original backup and check the wallet name."}.get(
                method,"The local node declined "+method+". Check your wallet and node."))
        raw=result.stdout.decode("utf8").strip()
        if method in ("getblockhash","stop","getnewaddress","unloadwallet","sendrawtransaction"): return raw
        if method in ("walletpassphrase","walletlock","backupwallet"): need(raw in ("","null"));return None
        return json.loads(raw,parse_float=Decimal)

    def verify_policy(self):
        p=self.rpc("getvc471policy")
        need(p["chain"]=="main" and p["profile"]==("offline" if self.qa else "public") and
             p["monetary_policy"] is True and p["treasury_test"] is False and
             p["launch_tip"]==IDS[8] and p["genesis"]==IDS[0] and p["p2p_port"]==28755 and
             p["pq_height"]==1 and p["seeds"]==list(SEEDS) and
             re.fullmatch("[0-9a-f]{128}",TREASURY) and p["treasury_commitment"]==TREASURY,
             "The bundled node reported an unexpected chain policy.")

    def verify_tip(self):
        net=self.rpc("getnetworkinfo")
        peers=net["connections"]
        need(net["version"]==47100 and net["networkactive"] is (not self.qa) and type(peers) is int and peers>=0,
             "The local 4.71 node reported an unexpected network mode.")
        chain=self.rpc("getblockchaininfo")
        height=chain["blocks"]
        need(chain["chain"]=="main" and type(height) is int and height>=8 and HEX.fullmatch(chain["bestblockhash"])
             and (height>8 or chain["bestblockhash"]==IDS[8]),"Unexpected chain. Preserve this profile.")
        if self.qa:
            need(height==8 and peers==0 and self.rpc("getpeerinfo")==[],"An isolated 4.71 node is required.")
        else:
            # The launch prefix is immutable, even while the tip advances.
            for i,pin in enumerate(IDS):
                need(self.rpc("getblockhash",i)==pin,"Unexpected checkpoint. Preserve this profile.")
        return dict(height=height,tip=chain["bestblockhash"],peers=peers,online=not self.qa,
                    headers=chain["headers"],syncing=chain["initialblockdownload"] or chain["headers"]!=height)

    @staticmethod
    def can_operate(tip,mine=False):
        return (tip["online"] and tip["peers"]>0 and tip["headers"]==tip["height"] and
                (not tip["syncing"] or (mine and tip["height"]==8)))

    def available(self,mine=False):
        need(not self.qa and self.name and self.can_operate(self.verify_tip(),mine),
             "Wait for a connected node and synchronized headers, then refresh.")
        self.keys_locked()

    def start(self):
        need(self.daemon is None)
        need(self.assets.resolve(strict=True)==self.assets)
        for name,pin in ASSETS.items():
            if name!="database.bin": need(digest(self.assets/name)==pin,"Bundled file verification failed.")
        self.client_stat=ordinary(self.assets/CLI)
        self.root=profile(self.qa)
        self.stack.enter_context(storage7.exclusive(self.root))
        self.data=self.root/"chain"
        first=not os.path.lexists(self.data)
        marker=self.root/"initialized"
        if not first:
            need(storage7.plain(marker) and marker.read_bytes()==IDS[-1].encode(),
                 "Previous setup was incomplete. Preserve the profile.")
        storage7.secure_dir(self.data)
        self.cookie=self.data/".cookie"
        need(not os.path.lexists(self.cookie),"Node already open or shutdown incomplete. Wait for a clean stop.")
        opts,self.client=arguments(self.data,self.qa)
        if first: opts.append("-loadblock="+str(self.assets/"bootstrap.dat"))
        self.daemon=subprocess.Popen([str(self.assets/DAEMON),*opts],cwd=self.root,env=environment(self.root),
            stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
            creationflags=NO_WINDOW,start_new_session=not WIN)
        until=time.monotonic()+120
        while not self.cookie.exists():
            need(self.daemon.poll() is None and time.monotonic()<until,"The local node could not start. Close other instances.")
            time.sleep(.1)
        self.auth=ordinary(self.cookie)
        self.rpc("getnetworkinfo",wait=True)
        self.verify_policy()
        while self.rpc("getblockcount")<8 and time.monotonic()<until:time.sleep(.2)
        self.verify_tip()
        need(self.rpc("listwallets")==[] and self.rpc("verifychain",4,0) is True)
        for i,pin in enumerate(IDS):need(self.rpc("getblockhash",i)==pin,"Unexpected block ID.")
        if first:
            with marker.open("xb") as out:
                out.write(IDS[8].encode());out.flush();os.fsync(out.fileno())
        self.export=storage7.secure_dir(self.data/"export")
        return self.state()

    def keys_locked(self):
        info=self.rpc("getwalletinfo",wallet=self.name)
        need(info.get("unlocked_until")==0 and info.get("private_keys_enabled") is True
             and info["walletname"]==self.name and info["descriptors"] is True
             and info["format"]=="sqlite" and info["external_signer"] is False,
             "An encrypted, locked local descriptor wallet is required.")

    def state(self):
        tip=self.verify_tip()
        names=[d["name"] for d in self.rpc("listwalletdir")["wallets"]]
        need(all(valid(n) for n in names))
        need(self.rpc("listwallets")==([self.name] if self.name else []))
        caps=["block","create","load"]
        if not self.qa:caps.extend(["restore","lookup"])
        result=dict(**tip,wallet=self.name,wallets=sorted(names),locked=True,
                    balance=None,pending=None,immature=None,transactions=[],capabilities=caps)
        if tip["height"]>8:
            result["recent"]=[self.block(h) for h in range(tip["height"],max(8,tip["height"]-5),-1)]
        if self.name:
            self.keys_locked()
            funds=self.rpc("getbalances",wallet=self.name)["mine"]
            rows=self.rpc("listtransactions","*",50,0,"true",wallet=self.name)
            fmt=lambda v:format(Decimal(v),".8f")
            result.update(balance=fmt(funds["trusted"]),pending=fmt(funds["untrusted_pending"]),immature=fmt(funds["immature"]),
                transactions=[dict(txid=t["txid"],time=t.get("time"),amount=fmt(t["amount"]),
                                   confirmations=t.get("confirmations",0)) for t in reversed(rows)])
            caps.extend(["lock","receive","backup"])
            if self.can_operate(tip):caps.extend(["review","send"])
            if self.can_operate(tip,True):caps.append("mine")
        return result

    def lock(self):
        if self.name:
            self.rpc("walletlock",wallet=self.name)
            self.keys_locked()

    def switch(self,action,name,secret,path=None):
        need(valid(name),"Choose a different wallet name.")
        have=self.state()["wallets"]
        if action=="restore":
            need(not self.qa and path)
            source=Path(path)
            need(source.is_absolute() and source.suffix.lower()==".dat" and ":" not in source.name and
                 (not WIN or source.drive.endswith(":")) and not source.is_relative_to(self.root) and
                 not source.is_relative_to(self.assets.parent) and ordinary(source)[2]>0,
                 "Select a regular local .dat backup outside the wallet and installation folders.")
            original=digest(source)
        if action in ("create","restore"):
            if action=="create":password(secret)
            need(name.casefold() not in {v.casefold() for v in have},"That wallet name is already in use.")
        else: need(name in have)
        if self.name:
            self.lock()
            self.rpc("unloadwallet",self.name)
            self.name=None
        if action=="create":
            info=self.rpc("createwallet",name,"false","false",secret=secret)
        elif action=="restore":
            info=self.rpc("restorewallet",name,source)
        else:
            info=self.rpc("loadwallet",name)
        self.name=name
        try:
            need(info["name"]==name and not info.get("warnings"),
                 "Wallet loading returned warnings. Preserve the wallet for inspection.")
            if action=="restore":need(digest(source)==original,"Backup changed during recovery.")
            return self.state()
        except Exception:
            self.rpc("unloadwallet",name)
            self.name=None
            raise

    def receive(self,label,secret):
        need(self.name and re.fullmatch(r"[a-zA-Z0-9 _-]{1,48}",label) and label.strip()==label)
        self.keys_locked()
        try:
            self.rpc("walletpassphrase",120,wallet=self.name,secret=secret)
            a=self.rpc("getnewaddress",label,"bech32pq","ml-dsa-44",wallet=self.name)
        finally:
            self.lock()
        need(re.fullmatch("vq1p[023456789acdefghjklmnpqrstuvwxyz]{109}",a))
        info=self.rpc("validateaddress",a)
        detail=self.rpc("getaddressinfo",a,'{"include_pqhd_origin":false}',wallet=self.name)
        need(info["isvalid"] is True and info["address"]==a and info["witness_version"]==1 and
             info["scriptPubKey"]==detail["scriptPubKey"] and detail["ismine"] is True and detail["solvable"] is True and
             detail["address"]==a and detail["ischange"] is False and detail["iswatchonly"] is False and
             detail["labels"]==[label] and re.fullmatch("5140[0-9a-f]{128}",info["scriptPubKey"]))
        return {"address":a}

    def backup(self,target):
        self.keys_locked()
        p=Path(target)
        need(p.is_absolute() and p.suffix.lower()==".dat" and not os.path.lexists(p)
             and p.parent.resolve(strict=True)==p.parent and not p.is_relative_to(self.data)
             and not p.is_relative_to(self.assets.parent) and ":" not in p.name
             and (not WIN or p.drive.endswith(":")),"Choose a new local .dat file outside this wallet.")
        raw=self.export/("VC"+uuid.uuid4().hex+".dat")
        need(not os.path.lexists(raw))
        self.rpc("backupwallet",str(raw),wallet=self.name)
        pin=digest(raw)
        need(raw.stat().st_size>0)
        with raw.open("rb") as src,os.fdopen(os.open(p,os.O_CREAT|os.O_EXCL|os.O_WRONLY|getattr(os,'O_BINARY',0),0o600),"wb") as out:
            for b in iter(lambda:src.read(1048576),b""):out.write(b)
            out.flush()
            os.fsync(out.fileno())
        need(pin==digest(p)==digest(raw),"Backup readback failed. Keep both copies.")
        raw.unlink()
        return self.state()

    def block(self,h):
        need(type(h) is int and 0<=h<=2147483647)
        block_id=self.rpc("getblockhash",h)
        if h<=8:
            need(block_id==IDS[h])
            return dict(BLOCKS[h])
        need(not self.qa and HEX.fullmatch(block_id))
        row=self.rpc("getblock",block_id,1)
        need(row["hash"]==block_id and row["height"]==h and row["confirmations"]>0)
        return dict(height=h,hash=block_id,time=row["time"],txids=row["tx"])

    def script(self,address,owned=False,change=None):
        need(isinstance(address,str) and PQ.fullmatch(address),"Enter a complete vq1p address.")
        info=self.rpc("validateaddress",address)
        need(info["isvalid"] is True and info["address"]==address and info["witness_version"]==1
             and re.fullmatch("5140[0-9a-f]{128}",info["scriptPubKey"]),
             "The address is invalid for this network.")
        if owned:
            detail=self.rpc("getaddressinfo",address,'{"include_pqhd_origin":false}',wallet=self.name)
            need(detail["address"]==address and detail["scriptPubKey"]==info["scriptPubKey"]
                 and detail["ismine"] is True and detail["solvable"] is True and detail["iswatchonly"] is False
                 and (change is None or detail["ischange"] is change),
                 "The selected wallet does not own the expected address.")
        return info["scriptPubKey"]

    def check_payment(self,tx,address,amount,fee,pos):
        """Only one recipient and at most one owned internal change output, with live input values."""
        need(HEX.fullmatch(tx["txid"]) and type(pos) is int and pos in (-1,0,1))
        need(len(tx["vout"])==(1 if pos==-1 else 2) and tx["vin"])
        change=Decimal(0)
        change_address=None
        for n,out in enumerate(tx["vout"]):
            spk=out["scriptPubKey"]
            dest=spk["address"]
            need(type(out["n"]) is int and out["n"]==n)
            if n==pos:
                need(dest!=address and spk["hex"]==self.script(dest,True,True))
                change=value(out["value"])
                change_address=dest
            else:
                need(dest==address and spk["hex"]==self.script(address) and value(out["value"])==amount,
                     "The payment does not match your recipient or amount.")
        inputs=set()
        funds=Decimal(0)
        for row in tx["vin"]:
            key=(row["txid"],row["vout"])
            need(HEX.fullmatch(key[0]) and type(key[1]) is int and key[1]>=0 and key not in inputs
                 and row["scriptSig"]["hex"]=="")
            inputs.add(key)
            prev=self.rpc("gettxout",*key,"true")
            need(prev and prev["confirmations"]>0,"A selected input is no longer confirmed and unspent.")
            spk=prev["scriptPubKey"]
            need(spk["hex"]==self.script(spk["address"],True))
            funds+=value(prev["value"])
        need(funds==amount+fee+change,"Input values do not agree with the displayed fee.")
        return dict(address=address,amount=amount,fee=fee,total=amount+fee,change=change,
                    change_address=change_address,txid=tx["txid"])

    def review(self,address,amount,fee_rate):
        self.pending=None
        self.available()
        self.script(address)
        amount=value(amount)
        need(type(fee_rate) is int and 1<=fee_rate<=1000,"Choose a fee rate from 1 to 1000 tid/vB.")
        options=dict(add_inputs=True,minconf=1,include_unsafe=False,change_type="bech32pq",
                     fee_rate=fee_rate,replaceable=False)
        outputs=json.dumps([{address:format(amount,".8f")}])
        funded=self.rpc("walletcreatefundedpsbt","[]",outputs,0,json.dumps(options),wallet=self.name)
        psbt=funded["psbt"]
        need(re.fullmatch("[A-Za-z0-9+/]+=*",psbt))
        decoded=self.rpc("decodepsbt",psbt)
        fee=value(funded["fee"])
        need(fee==value(decoded["fee"]) and fee<=Decimal("0.1"),"Fee check failed.")
        pos=funded["changepos"]
        review=self.check_payment(decoded["tx"],address,amount,fee,pos)
        token=uuid.uuid4().hex
        self.pending=(token,self.name,time.monotonic()+180,psbt,pos,review)
        return dict(review,token=token)

    def send(self,token,secret,approved):
        pending,self.pending=self.pending,None
        need(not self.qa and approved is True and pending and token==pending[0] and self.name==pending[1]
             and time.monotonic()<pending[2],"Review this payment again before signing.")
        _,_,expires,psbt,pos,review=pending
        self.available()
        def matches(tx):
            need(self.check_payment(tx,review["address"],review["amount"],review["fee"],pos)==review,
                 "The transaction changed after review.")
        decoded=self.rpc("decodepsbt",psbt)
        need(value(decoded["fee"])==review["fee"])
        matches(decoded["tx"])
        need(time.monotonic()<expires,"This review expired. Check the payment again.")
        try:
            self.rpc("walletpassphrase",60,wallet=self.name,secret=secret)
            signed=self.rpc("walletprocesspsbt",psbt,"true","ALL","true","false",wallet=self.name)
        finally:
            self.lock()
        # Native walletprocesspsbt returns the extracted transaction when complete.
        need(signed["complete"] is True and re.fullmatch("(?:[0-9a-f]{2})+",signed["hex"]),
             "The wallet could not fully sign this transaction.")
        raw=signed["hex"]
        matches(self.rpc("decoderawtransaction",raw))
        test=self.rpc("testmempoolaccept",json.dumps([raw]))
        need(len(test)==1 and test[0].get("allowed") is True and test[0]["txid"]==review["txid"]
             and value(test[0]["fees"]["base"])==review["fee"],
             "The node did not accept the signed payment for relay. Nothing was broadcast.")
        self.available()
        try:
            txid=self.rpc("sendrawtransaction",raw)
            need(txid==review["txid"])
        except Exception:
            raise WalletError("Broadcast status unknown. Check your wallet history before retrying. Transaction ID "
                              +review["txid"]) from None
        return dict(txid=txid)

    def mine(self,address,approved,attempts=256):
        # A long session is orchestrated one bounded call at a time. Recheck
        # the node, all nine checkpoints, lock and reward address each time.
        need(not self.qa and approved is True and type(attempts) is int and attempts in (256,10000),
             "Choose a supported mining batch and confirm the work.")
        self.available(mine=True)
        self.script(address,True,False)
        hashes=self.rpc("generatetoaddress",1,address,attempts)
        need(isinstance(hashes,list) and len(hashes)<=1 and all(HEX.fullmatch(h) for h in hashes))
        return dict(block=hashes[0] if hashes else None)

    def close(self):
        proc=self.daemon
        try:
            if proc is not None:
                if proc.poll() is None:
                    try:
                        if self.name:self.lock()
                    finally:
                        try:self.rpc("stop")
                        except Exception:
                            if not WIN and proc.poll() is None:proc.terminate()
                need(proc.wait(timeout=300)==0 and not os.path.lexists(self.cookie),
                     "Could not verify clean shutdown. Keep the profile.")
        finally:
            self.daemon=None
            self.name=None
            self.stack.close()
        return {}

    def call(self,action,**kwargs):
        if action!="send":self.pending=None
        if action=="close":return self.close()
        if action=="open":
            try:return self.start()
            except Exception:
                self.close()
                raise
        if action=="block":
            h=kwargs["height"]
            need(type(h) is int and 0<=h<=8 and self.rpc("getblockhash",h)==IDS[h])
            return dict(BLOCKS[h])
        if action=="refresh":return self.state()
        need(not self.qa,"No wallet writes in display checks.")
        if action in ("load","create","restore"):
            return self.switch(action,kwargs["name"],kwargs.get("passphrase"),kwargs.get("path"))
        if action=="lookup":
            return self.block(kwargs["height"])
        need(self.name is not None)
        if action=="lock":self.lock();return self.state()
        if action=="receive":return self.receive(kwargs["label"],kwargs["passphrase"])
        if action=="backup":return self.backup(kwargs["path"])
        if action=="review":return self.review(kwargs["address"],kwargs["amount"],kwargs["fee_rate"])
        if action=="send":return self.send(kwargs["token"],kwargs["passphrase"],kwargs.get("approved"))
        if action=="mine":return self.mine(kwargs["address"],kwargs.get("approved"),kwargs.get("attempts",256))
        raise WalletError("Unknown wallet action.")

def rehearse(report=None):
    """Local, non-funded test only. No external input, outputs, credentials or signing."""
    if sys.argv[1:]!=["--wallet-drill"]: return 2
    b=Backend()
    stage=10
    try:
        need(b.qa and b.start()["wallets"]==[])
        root=b.root
        stage=11
        code=os.urandom(32).hex()
        state=b.switch("create","TrialWallet",code)
        need(state["wallet"]=="TrialWallet" and state["locked"] and Decimal(state["balance"])==0)
        stage=12
        a=b.receive("Rehearsal",code)["address"]
        b.keys_locked()
        stage=13
        backup=root/"TrialCopy.dat"
        b.backup(backup)
        original=digest(backup)
        stage=14
        b.rpc("unloadwallet",b.name)
        b.name=None
        need(b.rpc("listwallets")==[])
        # Find the native default location in this new, disposable QA tree only.
        matches=[d for d in (b.data,b.data/"wallets") if (d/"TrialWallet"/"wallet.dat").is_file()]
        need(len(matches)==1)
        storage7.plain(matches[0])
        folder=storage7.secure_dir(matches[0]/"RestoreCheck")
        file=folder/"wallet.dat"
        with backup.open("rb") as src,file.open("xb") as out:
            for part in iter(lambda:src.read(1024**2),b""): out.write(part)
            out.flush()
            os.fsync(out.fileno())
        need(digest(file)==original)
        stage=15
        restored=b.switch("load","RestoreCheck",None)
        need(restored["locked"] and restored["wallet"]=="RestoreCheck" and not restored["transactions"])
        try:
            b.rpc("walletpassphrase",120,wallet=b.name,secret=code)
            row=b.rpc("getaddressinfo",a,'{"include_pqhd_origin":false}',wallet=b.name)
            need(row["ismine"] is True and row["address"]==a and row["solvable"] is True and
                 row["labels"]==["Rehearsal"])
        finally:
            b.lock()
        need(digest(backup)==original)
        stage=16
        b.close()
        need(not os.path.lexists(b.cookie))
        with (root/"drill.ok").open("xb") as done:
            done.write(IDS[-1].encode("ascii"))
            done.flush()
            os.fsync(done.fileno())
        return 0
    except Exception as exc:
        if report:report("drill-"+str(stage),exc)
        try: b.close()
        except Exception: return 16
        return stage
