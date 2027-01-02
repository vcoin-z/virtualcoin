"""Run the offline build in the same Ubuntu WSL2 instance as Build A."""
import ctypes, tempfile, json, shutil
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

ROOT = Path.home() / "VC7Build"
HERE = Path(__file__).absolute().parent
DISTRO = "Ubuntu-22.04"
RUNNER_SHA='d24539473f2d3e20fc38513a8d7e8e41b5a0fc1ee57068ab31c5cbf5178b7c2d'
PINS={
    "00.raw": "e3dbe3d3d0a937834247188aa24ceac9a526b27cf7ceacc00a8840dd525e9ac1",
    "Policy-Review.md": "4d7805bb8c343bd784707075ac641ffef5616b9eaac22ee5efe2f8927268b2dc",
    "audit.cpp": "32d1fa7d060b5e0d3bb73e2b95c80a9a931ef5f13ed6389ea43a74e5dd2ec6a6",
    "backend.py": "bb5fd76c51aa831c4aaa8b6943e130e0ef91a1c6c22da3e29d9a617cb26b93d3",
    "common.py": "2b07da502658d0b1d6b005b82e8a3ca18a22fab4e207e341901a10fa99f1dbaa",
    "compile_node.py": "d7c21f22c3adcec62957ae0ad56747dd431b9883be1ac76b0ec7eaae825f4a91",
    "consensus_review.py": "cabd4bd348bb03662cfd952211b81d0c7ec065383deb09728cf3f9686c9d70ae",
    "deployment.py": "eca2cff69333ffca1c4672702e9f059100ad94dcb254874bed26cdf4ff91cc61",
    "desktop.py": "8dac8cff7e93986699237052a8a739f5b99ed39817a21a956eed8779c28af7a0",
    "engine.py": "7902cfeb85cdad971d126995afba82e5c893f5e410dd8a24219ca05ca92f4d63",
    "enginepair.py": "bc0451d0bfa03ede9114051cb89e5e521b6005d911c737b03fa83773b65a6371",
    "features.py": "421fb5be8bd2ba313bce55b8e29932e232b73207d5ff45e5df93c4f5de219c57",
    "fixture.py": "d484fd7e13844630acd8daa87aa9220ff68fdd281d01dd4477fa680a9ddfa758",
    "freeze.py": "95f32d1dca356a19b0479006cb2fb734bd0d2cfd8a2b8ecb2a983e6af0d8693c",
    "gui.py": "58aed81bf22332356288f0c40ee33aa058ad71128e5a93d51a3a3e4dd3abda4f",
    "headers.py": "992cd116f67f0d5c804248af69141e0d03a6e34e3ef67768abac82a445a4c20d",
    "launch.py": "5769375b63e15e1162f8fcfa3128c290c1adb33bc95410051a0bc9cbc35c62b4",
    "linux_stage.py": "90b360b058fbb80b25d4b58e6d26fa84e6725eaf149cc653e2232fa7e371dbcf",
    "localnet.py": "9856961660243070995ddbda5fc4252a3e5be4017006a069c978c8b7eb86102e",
    "pairs.py": "e2309ee9d8c265196732e8c362d7dcac85f1c245e037a04e853796514f78d496",
    "policy_test.cpp": "dad8a87abc56cd9154876f7ca381de29170b58ecf07b51cc27c8c26a28c48cfa",
    "probe.py": "e6b9d5a10c12e92164aedf28d3b5dda6b8b6a506164ffc90fdf6c58178ad14f3",
    "public_node.py": "719c5b0dc897daf725f6e2ddff35cd95f2af579ae7366407ecfe1aebc49cab1f",
    "public_policy.py": "de3db6f0f5de0d790ab9e0045f3126dc11824f629bb67400cefbd0c52f308573",
    "refresh_explorer.py": "7d5b21d31b0213d2eaee30d2adce4e3f33984b1b3438bba7eb74775d13d119d9",
    "review.py": "238e75aa96cd461fcd1c80096d982535a32c278ab724c363015d6a4b7385be4a",
    "runtime.json": "cdff639deb5e56d520194b96f3fa061e6dd89f26ba90b776c06dbf5064915301",
    "runtime.zip": "223dd239637b21d67bc74fba8b7b9462ae7e928047fc7c4aa1e7038d9fa17a5d",
    "seed.sh": "1695fc1e13887e88bbfb84815eb4d9a478b4507be9e663d6e31652fce79d7e44",
    "site.zip": "ca3045d3c693189b7b2b7b4bf60881c02750e1493623896ea3d2ac93023e40f9",
    "storage7.py": "389bca63f374a3d71ade7471ba4beb659af08b524ed35a8d40d10b58b82e948b",
    "wallet.json": "e859fa8df5bd5edc44bd4c49607ccc7fcc6eaf85b18509b712e178dc909f30f3",
    "wallet.patch": "1a958885a005f5a293c5b06191d874e856f8a91d2e42f1d9ec12855bc34f8b86",
    "walletdrill.py": "166767e97f2b2ee44a75b5313808115b4c51c7a05ade539b8e41ee2171b5ed1d",
    "webexport.py": "7a9d2333427edfad624e781123fcae24fa2c351aafdd167029cb6b077eef72a8",
    "winbuild.py": "e247a7c8bd5034b3886989b0d2c5b5045343e3e794d9b5ec0e32b6053daa0952",
    "wincheck.py": "adf25efd4247fb3a801a7f923d5c9e79dbdcabc6255d15be155e4436b389a4b2",
    "windows_entry.py": "4551b88abca92584993298cfaf903d9cc4e1a7f3b77364dce47c1d5c77b52d87"
}
class Stop(Exception):
    pass


def need(ok, message):
    if not ok:
        raise Stop(message)


def verified_runner(path,pin=RUNNER_SHA):
    info = path.lstat()
    limit = 64*1024**2 if path.name=="runtime.zip" else 256*1024
    need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= limit
         and not (getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT),
         "Expected the original build tool file.")
    with path.open("rb") as stream:
        need(os.path.samestat(info, os.fstat(stream.fileno())), "The runner changed before reading.")
        content = stream.read(limit + 1)
    need(len(content) == info.st_size and hashlib.sha256(content).hexdigest() == pin,
         "The build tool checksum differs. Nothing launched.")
    return content


def has_target(data):
    # WSL output can be UTF-16LE or UTF-8. State names are localized.
    encoding = "utf-16le" if data.startswith(b"\xff\xfe") or b"\0" in data else "utf-8-sig"
    lines = data.decode(encoding, errors="replace").lstrip("\ufeff").splitlines()
    pattern = r"\s*\*?\s*" + re.escape(DISTRO) + r"\s+\S.*?\s+2\s*"
    return sum(bool(re.fullmatch(pattern, line)) for line in lines) == 1


# Windows queries are local and make no adapters, route, or firewall changes.
HOST_CHECK = r"""
$ErrorActionPreference = "Stop"
try {
    $up = @(Get-NetAdapter -Physical -IncludeHidden | Where-Object { $_.Status -eq "Up" })
    $routes = @(Get-NetRoute -PolicyStore ActiveStore | Where-Object {
        $_.DestinationPrefix -in @("0.0.0.0/0","::/0")
    })
    if ($up.Count -or $routes.Count) { exit 10 }
    Write-Output "VC471-PC1-DISCONNECTED"
    exit 0
} catch {
    exit 11
}
"""

BOOT = ("import sys,hashlib;path=sys.argv.pop(1);pin=sys.argv.pop(1);"
        "source=open(path,'rb').read(262145);"
        "hashlib.sha256(source).hexdigest()==pin or sys.exit('[STOP] Helper checksum differs.');"
        "exec(compile(source,'runner.py','exec'))")


def host_check(powershell):
    result=subprocess.run([powershell,"-NoLogo","-NoProfile","-NonInteractive","-Command",HOST_CHECK],
        cwd=ROOT,stdin=subprocess.DEVNULL,capture_output=True,timeout=60)
    need(result.returncode!=10,"Windows sees an active physical adapter or default route. Stay disconnected.")
    need(result.returncode==0 and result.stdout.strip()==b"VC471-PC1-DISCONNECTED",
         "Unable to verify host network state. No completion recorded.")



DATA_PIN="fd6f9b0b23690c9cae6a53181230a37f4c566c2afc8b26be8c745a59c88b91a6"
SITE_PIN="78e2b626364c9931950ca1d23abde7fd9e91bdb0df4857e9a21ab256cb1b0097"
PREV="s12b-acxrva6u"
PRIOR="25e2da288d197ed0b575b3b7ce9cdae0630eef4458477642db71e25b64c2173a"
PRIOR_LINUX="14bf8fa9e47a88cd1f85bfd47cdea5ccbfface76e447963c6ee8846657df46d6"
TAR="VirtualCoin-4.71-Linux-x64.tar.gz"
SITE="explorer.virtualcoin.ca.zip"

def file_hash(p,limit=768*1024**2):
    meta=p.lstat()
    need(stat.S_ISREG(meta.st_mode) and meta.st_nlink==1 and 0<meta.st_size<=limit
         and not getattr(meta,"st_file_attributes",0)&1024,"Unexpected file type or length.")
    h=hashlib.sha256()
    with p.open("rb") as fp:
        need(os.path.samestat(meta,os.fstat(fp.fileno())),"File changed while opening.")
        for buf in iter(lambda:fp.read(1024**2),b""): h.update(buf)
        need(fp.tell()==meta.st_size and meta.st_mtime_ns==os.fstat(fp.fileno()).st_mtime_ns,"Output changed.")
    return h.hexdigest()

def preview(p,pin):
    need(file_hash(p,8*1024**2)==pin,"Linux preview digest mismatch.")
    with p.open("rb") as f:
        need(f.read(8)==b"\x89PNG\r\n\x1a\n","Missing Linux PNG.")
        f.seek(-8,2)
        need(f.read(4)==b"IEND","Incomplete Linux preview.")

def prior(review,w):
    import common as c, fixture as f
    root=ROOT/PREV
    c.folder(root)
    data=json.loads(c.fixed(root/"step12b.json",PRIOR,32768))
    linux=json.loads(c.fixed(root/"linux12b.json",PRIOR_LINUX,32768))
    need(data["windows_receipt_sha256"]==w.RECEIPT and data["linux_review_sha256"]==PRIOR_LINUX and
         data["review"]==linux["review"] and data["tip"]==f.KNOWN[8] and
         all(data["review"][k]==v for k,v in review.items()) and data["review"]["checkpoint_ids"]==f.KNOWN and
         data["production_authorized"] is False and data["preview_sha256"]==linux["preview_sha256"],
         "Step 12B and Step 12A outputs disagree.")
    preview(root/"preview.png",data["preview_sha256"])
    print("[PASS] Step 12B receipt, Linux review and offscreen PNG match the last PC1 run.")

def linux(wsl,powershell,base,kit,w,derived,bind):
    import common as c, enginepair, probe
    prefix=[wsl,"--distribution",DISTRO,"--exec"]
    translate=subprocess.run([*prefix,"/usr/bin/wslpath","-a","-u",str(kit/"runner.py")],cwd=ROOT,timeout=90,
                             stdin=subprocess.DEVNULL,capture_output=True)
    location=translate.stdout.decode("utf-8").strip()
    need(translate.returncode==0 and location.startswith("/") and location.isprintable()
         and location.endswith("/runner.py"),"Could not locate verified helper inside Ubuntu.")
    args=[*prefix,"/usr/bin/python3","-I","-B","-S","-u","-c",BOOT,location,RUNNER_SHA]
    host_check(powershell)
    handoff=[]
    with subprocess.Popen(args,cwd=ROOT,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE) as child:
        for line in child.stdout:
            message=line.decode("utf-8","replace").rstrip()
            found=re.fullmatch(r"\[HANDOFF\] ([0-9a-f]{64})",message)
            if found: handoff.append(found[1])
            else: print(message,flush=True)
    need(child.returncode==30 and len(handoff)==1,"Linux stage incomplete. Preserve both build folders.")
    host_check(powershell)
    for name,pin in {**PINS,"runner.py":RUNNER_SHA,"windows12a.json":w.RECEIPT}.items():
        verified_runner(kit/name,pin)
    saved=c.fixed(base/"linux-mega.json",handoff[0],262144)
    data=json.loads(saved)
    need(data["map_sha256"]==c.sha(c.pack(derived)) and data["production_authorized"] is False
         and data["archive_sha256"]==file_hash(base/TAR),"Linux results do not match the candidate source.")
    need(data["scope"]=="VC471-MAIN-RC1-LINUX" and data["version"]=="4.71" and data["qt"]=="6.12.1" and
         data["gui_rendered_offscreen"] is True and data["existing_wallet_used"] is False and
         data["policy_activation"] is True and data["payments_enabled"] is True and data["mining_enabled"] is True and re.fullmatch("[0-9a-f]{64}",data["policy_unit_test_sha256"]) and
         data["previous_sha256"]==PRIOR_LINUX,"Unexpected Linux acceptance record.")
    preview(base/"preview.png",data["preview_sha256"])
    probe.validate_report(data["native"],"linux-x86_64",bind,derived)
    images=data["native"]["images"]
    need(data["peer_sync"]==enginepair.evidence(images["virtualcoind"],images["virtualcoin-cli"]),
         "Two-node loopback synchronization report mismatch.")
    return data

def issue(stage,exc):
    import common as c,fixture
    tb=exc.__traceback__
    where="controller"
    while tb:
        n=Path(tb.tb_frame.f_code.co_filename).name
        if n in PINS or n=="pc1.py": where=n+" line "+str(tb.tb_lineno)
        tb=tb.tb_next
    detail=str(exc) if isinstance(exc,(Stop,RuntimeError,c.Stop,fixture.Invalid)) else type(exc).__name__
    print("[STOP]",stage,where,detail[:240],flush=True)

def assemble(base,kit,w,wsl,powershell):
    import common as c, desktop, engine, fixture, webexport, probe
    def check(): host_check(powershell)
    review=w.check(ROOT)
    prior(review,w)
    bind,want=desktop.inputs(ROOT/desktop.OLD)
    need(review["bootstrap_sha256"]==c.sha(bind["frames"]),"Step 12A and Step 11 bootstraps differ.")
    derived,changes=engine.derive(ROOT/desktop.OLD/"s",want)
    changed_names=sorted(changes)
    print("[PASS] Derived native overlays from the exact unmodified 11-R2 inventory.")
    print("[INFO] Mainnet VPoP and scheduled payout code selected. Test policy off.")
    print("[INFO] Node defaults include node1.virtualcoin.ca and node2.virtualcoin.ca on TCP 28755.")
    print("[INFO] Existing schedule includes the height 50 adjustment and height 50000 allocation of 200000000 VC.")
    digest=c.sha(c.pack(derived))
    check()
    site=base/"web"
    site.mkdir()
    web=webexport.publish(site,bind)
    need(web["archive_sha256"]==file_hash(site/SITE) and web["data_sha256"]==file_hash(site/"data.json"),
         "Web snapshot readback failed.")
    need(web["archive_sha256"]==SITE_PIN
         and web["data_sha256"]==DATA_PIN,
         "Explorer snapshot differs from the prior run.")
    print("[PASS] Explorer archive with checkpoint transactions verified at", site/SITE)
    print("[PASS] Explorer ZIP SHA-256",web["archive_sha256"])
    print("[PASS] Snapshot data.json SHA-256",web["data_sha256"])
    print("[INFO] Explorer snapshot only. No wallet data, scripts or node credentials.")
    with (kit/"windows12a.json").open("xb") as out:
        out.write(verified_runner(ROOT/w.RUN/"step12a.json",w.RECEIPT))
    verified_runner(kit/"windows12a.json",w.RECEIPT)
    failures=[]
    import deployment,consensus_review
    operator=base/"operator"
    operator.mkdir()
    c.put(operator/"source-changes.json",c.canonical({key:{"before":want[key],"after":derived[key]} for key in changed_names}))
    plan=deployment.prepare(ROOT/desktop.OLD/"s",operator,want)
    results=operator/"consensus"
    results.mkdir()
    audit=None
    try:
        audit=consensus_review.review(ROOT/desktop.OLD/"s",results)
        need(audit["production_authorized"] is False and
             audit["report_sha256"]==file_hash(results/"consensus-review.md") and
             audit["vectors_sha256"]==file_hash(results/"consensus-vectors.json"),"Private review output changed.")
        print("[PASS] Private VPoP schedule review written to",results)
    except Exception as exc:
        issue("Consensus review",exc)
        failures.append("separate policy review")
    # All earlier pins must agree. A build failure on one platform leaves the other independently testable.
    check()
    try:
        lin=linux(wsl,powershell,base,kit,w,derived,bind)
        if lin.get("wallet_drill") is not True: failures.append("Linux disposable wallet drill")
        print("[PASS] Linux archive SHA-256",lin["archive_sha256"])
    except Exception as exc:
        issue("Linux stage",exc)
        failures.append("Linux")
    check()
    for name,pin in {**PINS,"runner.py":RUNNER_SHA,"windows12a.json":w.RECEIPT}.items():
        verified_runner(kit/name,pin)
    win=base/"win"
    win.mkdir()
    try:
        result=desktop.run(win,bind,want,check)
        need(json.loads(c.read(win/"windows-wallet.json",262144))==result and
             result["map_sha256"]==digest and result["archive_sha256"]==file_hash(win/desktop.ARCHIVE)
             and result["production_authorized"] is False and result["gui_self_test"] is True
             and result["policy_activation"] is True and result["payments_enabled"] is True and result["mining_enabled"] is True
             and result["checkpoint_ids"]==fixture.KNOWN and result["public_keys"]==6,
             "Windows result or inventory mismatch.")
        native=json.loads(c.fixed(win/"windows-probe.json",result["native_probe_sha256"],262144))
        probe.validate_report(native,"windows-x64",bind,derived)
        if result.get("wallet_drill") is not True: failures.append("Windows disposable wallet drill")
    except Exception as exc:
        issue("Windows stage",exc)
        failures.append("Windows")
    check()
    if failures:
        c.put(base/"incomplete.json",c.canonical(dict(failed=failures,production_authorized=False)))
        raise Stop("Incomplete checks: "+", ".join(failures)+". Keep this output folder and previous runs.")
    need(native["policy_rpc_sha256"]==lin["native"]["policy_rpc_sha256"] and
         native["rpc_help"]==lin["native"]["rpc_help"],"Packaged runtime policies differ across platforms.")
    portable={desktop.ARCHIVE:(win/desktop.ARCHIVE,result["archive_sha256"]),TAR:(base/TAR,lin["archive_sha256"]),
              SITE:(site/SITE,web["archive_sha256"]),"data.json":(site/"data.json",web["data_sha256"])}
    tmp=base/"Candidates.partial"
    tmp.mkdir()
    manifest={}
    for name,(source,pin) in sorted(portable.items()):
        with source.open("rb") as src,(tmp/name).open("xb") as dst:
            shutil.copyfileobj(src,dst,1024**2)
        need(file_hash(tmp/name)==pin,"Candidate transfer failed.")
        manifest[name]=pin
    data=dict(scope="VC471-MAIN-RC1",version="4.71",qt="6.12.1",map_sha256=digest,prior=PRIOR,
        checkpoints=fixture.KNOWN,public_keys=6,issued_vc=152,unissued_vc=8,blocks_generated=0,
        windows_receipt_sha256=file_hash(win/"windows-wallet.json"),linux_receipt_sha256=file_hash(base/"linux-mega.json"),
        linux_pair_sync=lin["peer_sync"],wallet_test="disposable encrypted wallets on both platforms",
        peer_plan_sha256=plan,private_review_sha256=audit["report_sha256"],
        policy_activation=True,mining_enabled=True,test_policy=False,
        peers=[h+":28755" for h in engine.HOSTS],native_changes=changed_names,real_payment_tested=False,
        signed_enrollment_verified=False,independent_recovery_verified=False,
        policy_rpc_sha256=native["policy_rpc_sha256"],rpc_methods_checked=native["rpc_help"],policy_unit_test_sha256=lin["policy_unit_test_sha256"],
        files=manifest,production_authorized=False,external_peers_tested=False,interactive_desktops_tested=False,
        payments_enabled=True,explorer="offline verified 0-8 snapshot",signed=False)
    raw=c.canonical(data)
    c.put(tmp/"build-report.json",raw)
    index=dict(manifest,**{"build-report.json":c.sha(raw)})
    c.put(tmp/"SHA256SUMS",''.join(pin+"  "+name+"\n" for name,pin in sorted(index.items())).encode("ascii"))
    check()
    final=base/"Candidates"
    need(not os.path.lexists(final),"Keep existing candidates.")
    tmp.rename(final)
    print("[PASS] Windows and Linux matched source map",digest)
    print("[PASS] Nine checkpoints and six public keys. Height 8",fixture.KNOWN[8])
    print("[PASS] Private results folder",final)
    print("[PASS] Build report SHA-256",c.sha(raw))
    print("[PASS] MAINNET RC1 BUILD COMPLETE. Public peer, send, receive and mining code enabled.")
    print("[PASS] No deployment, mining or real transfer performed by the build.")
    print("[HOLD] Unsigned candidates. Verify activation boundaries, independent recovery, real payments and external peers before release.")
    return 0

def interactive(wsl,powershell):
    for name,pin in {**PINS,"runner.py":RUNNER_SHA}.items():
        verified_runner(HERE/name,pin)
    need(all(x.isatty() for x in (sys.stdin,sys.stdout,sys.stderr)),
         "Run in your own normal PowerShell console without redirection.")
    inventory=subprocess.run([wsl,"--list","--verbose"],cwd=ROOT,timeout=90,stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
    need(inventory.returncode==0 and has_target(inventory.stdout),"Expected Ubuntu-22.04 on WSL2.")
    print("[PASS] Verified 4.71 mainnet RC1 build kit and found Ubuntu-22.04 WSL2.")
    print("Keep Step 10 stopped and close VirtualCoin programs normally. Disconnect Ethernet, Wi-Fi and tethering.")
    print("Rebuild both platforms and prepare the public-data snapshot. No downloads, installation or mining.")
    print("Only new disposable test wallets. Never enter passwords here. No personal wallet is opened.")
    print("Stay disconnected until the PowerShell prompt returns. Keep both previous runs.")
    need(input("Once disconnected, press Enter only. ")=="","Use Enter only.")
    host_check(powershell)
    print("[PASS] Windows reports no active physical adapter or default route.")
    need(shutil.disk_usage(ROOT).free>=6*1024**3,"Allow 6 GiB free on the Windows build drive.")
    base=Path(tempfile.mkdtemp(dir=ROOT,prefix="vcfinal-"))
    print("[INFO] New Windows results folder",base)
    kit=base/"kit"
    kit.mkdir()
    def copy(src,name,pin):
        with (kit/name).open("xb") as fp: fp.write(verified_runner(src,pin))
        verified_runner(kit/name,pin)
    for name,pin in {**PINS,"runner.py":RUNNER_SHA}.items():
        copy(HERE/name,name,pin)
    sys.path.insert(0,str(kit))
    import wincheck as w
    return assemble(base,kit,w,wsl,powershell)

def main():
    need(os.name == "nt" and sys.version_info[:2] == (3, 12) and sys.maxsize > 2**32
         and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
         and len(sys.argv) == 1 and Path(sys.executable).samefile(ROOT / "b7-mfti06kt/env/Scripts/python.exe"),
         "Use Build-All.cmd with the original PC1 Python environment.")
    need(not ctypes.windll.shell32.IsUserAnAdmin(), "Use a normal PowerShell window.")
    wsl = Path(os.environ["SystemRoot"]) / "System32" / "wsl.exe"
    need(wsl.is_file(), "Windows Subsystem for Linux was not found.")
    powershell=Path(os.environ["SystemRoot"])/"System32/WindowsPowerShell/v1.0/powershell.exe"
    need(powershell.is_file(),"Missing Windows PowerShell.")
    return interactive(wsl,powershell)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (Stop,RuntimeError) as error:
        print("[STOP]", error)
        sys.exit(1)
    except (Exception, KeyboardInterrupt) as exc:
        tb=exc.__traceback__
        where="launcher"
        while tb:
            n=Path(tb.tb_frame.f_code.co_filename).name
            if n in PINS or n=="pc1.py":
                where=n+" line "+str(tb.tb_lineno)
            tb=tb.tb_next
        print("[STOP]",type(exc).__name__,"in",where,". Preserve all files.")
        sys.exit(1)
