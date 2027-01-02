"""Build and validate the mainnet Linux desktop in a fresh WSL namespace."""
from pathlib import Path
import gzip, tarfile, io, json, os, shutil, stat, subprocess, sys, tempfile, zipfile
import common as c
import fixture as f
import wincheck as w
import localnet, probe, engine, enginepair, webexport
import compile_node as native
from review import need, sha, canonical, pack

PREVIOUS="VC471-Step11-wh50nsng"
SOURCE="948dae4d59976f01a86101a747a0fd940615a9a8959612d61f5a71cee50e5ce7"
LINUX="a57383974642c60a5067e3407d5265620e2924007e5034c0a5a9a4dc679fe229"
NODE="b7b19bf6c760aba7198a78671b982d18ff0d05d243fb396fedad2eefcb262b2e"
CLI="ada2024de4d5a68c53e2cddf7b6330ec9530aa60122e0cc807416fe381a42377"
WIN_NODE="8f948d108400a3678d604c61a053a9b114b308dd2241172e9bb4cef8976b0188"
WIN_CLI="718e16e36a3ad797da606c5c55bb9c1f7d8d1fb49e1ea8d0f0c9e6a3b6d6d6e9"
PRIOR_RUN="VC471-Step12B-7y23gwlw"
PRIOR_REPORT="14bf8fa9e47a88cd1f85bfd47cdea5ccbfface76e447963c6ee8846657df46d6"
PRIOR_FILES="4eb7c26de1464f8b8fd379c92303b25f720268f9a2b11db7ebb81785f525863a"
APP="VirtualCoin-Wallet"
ARCHIVE_DIR="VirtualCoin-4.71-Linux-x64"
ARCHIVE=ARCHIVE_DIR+".tar.gz"
LAUNCH="VirtualCoin-Review"
INDEX="wallet-files.json"
INSTRUCTIONS="""VirtualCoin 4.71 | Ubuntu 22.04 x86-64 | Unsigned mainnet release candidate

Manual launch connects to the public network. The build itself runs under
network isolation. Never place production key stores in the package folder.
Use only disposable wallets until independent release review and recovery
tests are complete. A signed public distribution has not been approved.

Extract the full archive under a normal local account on a Linux filesystem.
Use Python 3.10 and a local X11 or XWayland display. Keep all files together.
Run ./VirtualCoin-Wallet for the desktop. Never run the desktop as root.
Qt 6.12.1 is included. The new profile is ~/.virtualcoin-471-main.
Allow the app to close its own node before closing the terminal.
The client checks the original nine checkpoints, then syncs from peers.
It can create real keys and sign payments. Keep backups separate and private.
Use Receive to obtain a wallet address. Verify every recipient, amount and
fee before signing. Mining is manual. Peer TCP 28755, local RPC 28754.
Do not run the seed service and desktop on the same host and RPC port.
The optional Linux seed launcher is for a dedicated node after release review.
"""

def verify(home):
    c.folder(home)
    meta=home/c.R2
    original=meta/"shared/source"
    old=home/PREVIOUS
    for folder in (old,old/"build",old/"build/bin"):
        c.folder(folder)
    bind=c.validate(meta,original)
    need(c.read(home/(".VC471-First8-"+f.GENESIS[:12]+".verified"),4096)==bind["seal"],
         "Eight-block history seal changed.")
    _,_,want=c.overlay(bind["tree"])
    need(c.check_tree(old/"s",want)==SOURCE and
         c.read(old/"wallet-source-map.json",8*c.MIB)==canonical(want) and
         c.validate(meta,old/"s")==bind,"Step 11 wallet source changed.")
    linux=json.loads(c.fixed(old/"linux.json",LINUX,32768))
    probe.validate_report(linux,"linux-x86_64",bind,want)
    need(linux["images"]=={"virtualcoind":NODE,"virtualcoin-cli":CLI},"Linux engine receipt differs.")
    for name,pin in linux["images"].items():
        body=c.fixed(old/"build/bin"/name,pin,512*c.MIB)
        if name=="virtualcoind": c.check_daemon(body,bind)
    review=dict(version="4.71",height=8,checkpoint_ids=f.KNOWN,public_keys=6,
        windows_node_sha256=WIN_NODE,windows_cli_sha256=WIN_CLI,
        linux_node_sha256=NODE,source_sha256=SOURCE,production_authorized=False,
        gui_mode="review-only",bootstrap_sha256=sha(bind["frames"]))
    if os.path.lexists(c.KIT/"windows12a.json"):
        record=json.loads(c.fixed(c.KIT/"windows12a.json",w.RECEIPT,32768))
        need(record["desktop_sha256"]==w.DESKTOP and record["inventory_sha256"]==w.INVENTORY
             and record["native_probe_sha256"]==w.NATIVE and record["production_authorized"] is False
             and canonical(record["review"])==canonical(review),"Step 12A and Linux disagree.")
    previous=home/PRIOR_RUN
    desktop=previous/"desktop"
    for d in (previous, desktop):
        c.folder(d)
    report=json.loads(c.fixed(previous/"linux12b.json",PRIOR_REPORT,32768))
    review.update(linux_cli_sha256=CLI,windows_desktop_sha256=w.DESKTOP)
    need(report["run"]==PRIOR_RUN and report["scope"]=="VC471-STEP12B-LINUX-REVIEW" and
         report["windows_receipt_sha256"]==w.RECEIPT and report["linux_receipt_sha256"]==LINUX and
         report["desktop_inventory_sha256"]==PRIOR_FILES and report["production_authorized"] is False and
         report["native_matched"] is True and report["gui_rendered_offscreen"] is True and
         canonical(report["review"])==canonical(review),"Prior Linux desktop record differs.")
    rows=json.loads(c.fixed(desktop/"review-files.json",PRIOR_FILES,1024**2))
    need(rows["pc1/virtualcoind"]==NODE and rows["pc1/virtualcoin-cli"]==CLI and
         rows["pc1/bootstrap.dat"]==sha(bind["frames"]),"Prior Linux package assets changed.")
    c.check_tree(desktop,{**rows, "review-files.json": PRIOR_FILES, LAUNCH:report["launcher_sha256"]})
    need(c.check_tree(original,bind["tree"])==c.SOURCE,"Original R2 source changed.")
    print("[PASS] Step 11 Linux source, Step 12B package and recorded Windows review match.")
    return bind,want


def stage_runtime(dst):
    raw=c.read(c.KIT/"runtime.zip",64*c.MIB)
    want=json.loads(c.read(c.KIT/"runtime.json",262144))
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        entries=archive.infolist()
        need(10<len(entries)==len(want)<=250 and set(archive.namelist())==set(want)
             and sum(i.file_size for i in entries)<140*c.MIB,
             "Unexpected Qt runtime inventory.")
        for i in entries:
            name=c.safe(i.filename)
            need(stat.S_ISREG(i.external_attr>>16) and i.file_size<=48*c.MIB,
                 "Unexpected runtime entry.")
            data=archive.read(i)
            need(sha(data)==want[name],"Qt runtime component checksum mismatch.")
            c.put(dst/name,data)
    return {"runtime/"+k:v for k,v in want.items()}

def package(root, built, bind, source_map, expected):
    out=root/"desktop"
    out.mkdir(mode=0o700)
    hashes=stage_runtime(out/"runtime")
    images={}
    def add(name, data, executable=False):
        c.put(out/name,data)
        if executable:
            (out/name).chmod(0o700)
        hashes[name]=sha(data)
    add("README.txt",INSTRUCTIONS.encode("ascii"))
    add("COPYING",c.fixed(root/"s/COPYING",source_map["COPYING"],1024**2))
    for name in ("gui.py","backend.py","storage7.py"):
        add(name,c.read(c.KIT/name,262144))
    add("pc1/bootstrap.dat",bind["frames"])
    need(set(built)==set(expected)=={probe.DAEMON,probe.CLI},"Unexpected native executable set.")
    for name, path in built.items():
        add("pc1/"+name,c.fixed(path,expected[name],512*c.MIB),True)
        images[name]=out/"pc1"/name
    seed=c.read(c.KIT/"seed.sh",32768)
    for tag,name in [(b"@@NODE@@",probe.DAEMON),(b"@@CLI@@",probe.CLI),(b"@@BOOT@@","bootstrap.dat")]:
        need(seed.count(tag)==1,"Unexpected seed launcher tag.")
        seed=seed.replace(tag,hashes["pc1/"+name].encode("ascii"))
    add("VirtualCoin-Seed",seed,True)
    webexport.pins(out/"pins471.py",out/"pc1",bind)
    hashes["pins471.py"]=sha(c.read(out/"pins471.py",262144))
    index=sha(canonical(hashes))
    c.put(out/INDEX,canonical(hashes))
    template=c.read(c.KIT/"launch.py",262144)
    need(template.count(b"@@INDEX@@")==1,"Unexpected launcher template.")
    add(APP,template.replace(b"@@INDEX@@",index.encode("ascii")),True)
    hashes[INDEX]=index
    c.check_tree(out,hashes)
    print("[PASS] Packaged Qt 6.12.1 wallet, fonts, native Linux tools and pinned bootstrap.")
    return out,images,hashes


def desktop_test(root,out):
    # The GUI's offscreen mode runs its own isolated node with no user wallet.
    scratch=root/"ui-check"
    scratch.mkdir(mode=0o700)
    exe=out/APP
    status=subprocess.run(["/usr/bin/python3","-I","-B","-S",str(exe),"--render-preview"],
                          env=localnet.env(scratch),cwd=scratch,stdin=subprocess.DEVNULL,
                          capture_output=True,timeout=600)
    if status.returncode!=0:
        import re
        code="Qt, node startup or package verification"
        names=re.findall(rb'\b(lib[a-zA-Z0-9_+-]+\.so(?:\.\d+)*)\b',status.stderr)
        if names:
            code="Linux runtime library "+names[0].decode("ascii")
        elif b"No module named" in status.stderr:
            code="Python import"
        elif b"could not connect to display" in status.stderr:
            code="display initialization"
        raise c.Stop("Linux wallet rendering failed at "+code+" "+probe.diagnostic(scratch)+". Preserve the folder.")
    png=c.read(scratch/"preview.png",8*c.MIB)
    need(len(png)>15000 and png[:8]==b"\x89PNG\r\n\x1a\n" and
         png[12:16]==b"IHDR" and int.from_bytes(png[16:20],"big")>=1000 and
         int.from_bytes(png[20:24],"big")>=700 and png[-8:-4]==b"IEND",
         "Invalid Qt wallet preview.")
    markers=list(scratch.glob("vcqa-*/scratch/initialized"))
    need(len(markers)==1 and c.read(markers[0],128)==f.KNOWN[-1].encode("ascii")
         and not list(scratch.rglob(".cookie")), "Desktop did not verify height 8 and shut down cleanly.")
    print("[PASS] Qt desktop rendered offscreen and verified all nine checkpoints on a fresh node.")
    return png


def archive(out, hashes, path):
    """Build a private, flat-inventory tarball. No build paths, reports or user data."""
    c.check_tree(out,hashes)
    files={ARCHIVE_DIR+"/"+c.safe(key):pin for key,pin in hashes.items()}
    executables={ARCHIVE_DIR+"/"+name for name in (APP,"VirtualCoin-Seed","pc1/virtualcoind","pc1/virtualcoin-cli")}
    modes={name:(0o700 if name in executables else 0o600) for name in files}
    dirs={q.as_posix() for n in files for q in Path(n).parents if q!=Path(".")}
    modes.update({name:0o700 for name in dirs})
    with path.open("xb") as target:
        with gzip.GzipFile(fileobj=target,filename="",mode="wb",mtime=0,compresslevel=6) as zipped:
            with tarfile.open(fileobj=zipped,mode="w",format=tarfile.PAX_FORMAT) as tar:
                for name in sorted(modes):
                    info=tarfile.TarInfo(name)
                    info.mode=modes[name]
                    if name in dirs:
                        info.type=tarfile.DIRTYPE
                        tar.addfile(info)
                    else:
                        data=c.fixed(out/name.split("/",1)[1],files[name],512*c.MIB)
                        info.size=len(data)
                        tar.addfile(info,io.BytesIO(data))
        target.flush()
        os.fsync(target.fileno())
    raw=c.read(path,256*c.MIB)
    with tarfile.open(fileobj=io.BytesIO(raw),mode="r:gz") as tar:
        entries=tar.getmembers()
        need(len(entries)==len(modes) and {i.name for i in entries}==set(modes),
             "Linux archive member list differs.")
        for entry in entries:
            need(entry.mode==modes[entry.name] and entry.uid==entry.gid==0 and
                 not entry.linkname and (entry.isdir() if entry.name in dirs else entry.isreg()),
                 "Unexpected archived entry permissions or type.")
            if entry.name in files:
                with tar.extractfile(entry) as stream:
                    need(sha(stream.read())==files[entry.name], "Archived desktop file changed.")
    c.check_tree(out,hashes)
    return raw


def run(home):
    localnet.loopback()
    bind,prior_map=verify(home)
    need(shutil.disk_usage(home).free>=6*1024**3,"Make at least 6 GiB available in Ubuntu.")
    root=Path(tempfile.mkdtemp(dir=home,prefix="VC471-Final-"))
    print("[INFO] New Linux build folder ~/"+root.name)
    source=root/"s"
    want=engine.stage(home/PREVIOUS/"s",source,prior_map)
    digest=sha(pack(want))
    c.put(root/"wallet-source-map.json",canonical(want))
    need(c.validate(home/c.R2,source)==bind,"Staged public-key and history bindings changed.")
    print("[PASS] Mainnet wallet source map SHA-256",digest)
    audit=root/"audit"
    audit.mkdir(mode=0o700)
    native.audit(source/"src",audit,c.KIT)
    print("[PASS] Native key, payment, checkpoint and block 9 parent checks.")
    localnet.loopback()
    # Exercise the same split and settlement implementation that main now selects.
    executable=audit/"policy_test"
    native.launch(audit,"policy-compile",["g++","-std=c++20","-O2","-I",source/"src",
                  c.KIT/"policy_test.cpp","-o",executable])
    native.launch(audit,"policy-test",[executable])
    checks=c.read(audit/"policy-test.log",1024)
    need(checks.split()==b"""Native scheduled allocation totals 1824375206825000 275624793175000 20000000000000000
183333333 133333333 183333334
PASS native reward schedule, settlement, unissued and special epoch""".split(),
         "Native scheduled policy unit checks disagree with the separate review.")
    print("[PASS] Native split schedule and synthetic settlement tests.")
    c.MARKER=engine.MARKER
    built=native.build(root,want,bind)
    record=json.loads(c.read(root/"build.json",65536))
    pins={n:i["sha256"] for n,i in record["images"].items()}
    need(record["source_sha256"]==digest and record["wallet_support"] is True and
         record["production_authorized"] is False, "Linux compile receipt mismatch.")
    localnet.loopback()
    out,images,files=package(root,built,bind,want,pins)
    native_report=probe.run(root,images,bind,want,localnet.loopback)
    need(native_report["images"]==pins,"Packaged Linux executables differ from build.")
    pair_root=root/"peer-test"
    pair_root.mkdir(mode=0o700)
    peers=enginepair.test(pair_root,images,bind,localnet.loopback)
    need(peers==enginepair.evidence(pins[probe.DAEMON],pins[probe.CLI]),"Peer test record mismatch.")
    localnet.loopback()
    png=desktop_test(root,out)
    localnet.loopback()
    need(c.check_tree(source,want)==digest and c.validate(home/c.R2,source)==bind,
         "Staged Linux inputs changed during testing.")
    bundle=archive(out,files,root/ARCHIVE)
    import walletdrill
    drill=walletdrill.test(root, out/APP, localnet.loopback)
    need(type(drill) is bool, "Unexpected wallet drill result.")
    localnet.loopback()
    c.check_tree(out,files)
    result=dict(scope="VC471-MAIN-RC1-LINUX",run=root.name,version="4.71",platform="linux-x86_64",
        height=8,tip=f.KNOWN[-1],checkpoint_ids=f.KNOWN,public_keys=6,threshold=3,
        policy_unit_test_sha256=sha(checks),policy_activation=True,payments_enabled=True,mining_enabled=True,
        previous_sha256=PRIOR_REPORT,prior_map_sha256=SOURCE,map_sha256=digest,
        images=pins,native=native_report,peer_sync=peers,archive_sha256=sha(bundle),
        preview_sha256=sha(png),inventory_sha256=files[INDEX],launcher_sha256=files[APP],
        qt="6.12.1",gui_rendered_offscreen=True,interactive_display_tested=False,
        existing_wallet_used=False,wallet_drill=drill,operational_keys_generated=False,production_authorized=False)
    report=canonical(result)
    c.put(root/"linux-mega.json",report)
    c.put(root/"preview.png",png)
    c.put(c.KIT/ARCHIVE,bundle)
    c.put(c.KIT/"preview.png",png)
    c.put(c.KIT/"linux-mega.json",report)
    localnet.loopback()
    print("[PASS] Linux candidate archive SHA-256",result["archive_sha256"])
    print("[PASS] Linux receipt SHA-256",sha(report))
    print("[INFO] Keep unsigned candidate private. Stay offline for the Windows build.")
    return 30
