"""PC1 only. Verify Step 11-R2, compile, freeze and exercise a fresh Windows wallet."""
from pathlib import Path
import hashlib
import os
import zipfile
import json
import subprocess
import common as c
import fixture as f
import engine
import freeze
import pairs
import winbuild
import probe

OLD="s11r2-74f8zq8s"
FINAL="d0d770dd89ce6cf9eab82a14f08bc6d5e540da3c2fd145b388d609305462d71e"
SOURCE="948dae4d59976f01a86101a747a0fd940615a9a8959612d61f5a71cee50e5ce7"
WINDOWS="6af14800646b64fa9e120e8cb38cefc97e59a2049125d59a21582df71d3e7ff3"
LINUX="a57383974642c60a5067e3407d5265620e2924007e5034c0a5a9a4dc679fe229"
LINUX_NODE="b7b19bf6c760aba7198a78671b982d18ff0d05d243fb396fedad2eefcb262b2e"
LINUX_CLI="ada2024de4d5a68c53e2cddf7b6330ec9530aa60122e0cc807416fe381a42377"
NODE="virtualcoind.exe"
CLI="virtualcoin-cli.exe"

ARCHIVE="VirtualCoin-4.71-Windows-x64.zip"

def inputs(old):
    for folder in (old,old/"w",old/"w/bin"):
        c.folder(folder)
    receipt=json.loads(c.fixed(old/"step11.json",FINAL,32768))
    c.need(receipt["scope"]=="VC471-STEP11-NATIVE-R2" and
        receipt["production_authorized"] is False and receipt["gui_built"] is False and
        receipt["checkpoint_ids"]==f.KNOWN and receipt["tip"]==f.KNOWN[8] and
        receipt["height"]==8 and receipt["public_keys"]==6 and
        receipt["windows_sha256"]==WINDOWS and receipt["linux_sha256"]==LINUX and
        receipt["source_sha256"]==SOURCE and receipt["inputs_sha256"]==c.INPUT,
        "Step 11-R2 receipts disagree.")
    bind=c.validate(old,old/"s")
    _,_,want=c.overlay(bind["tree"])
    c.need(c.check_tree(old/"s",want)==SOURCE and
           c.read(old/"wallet-source-map.json",8*c.MIB)==c.canonical(want),
           "Clean Windows source map differs from Step 11-R2.")
    linux=json.loads(c.fixed(old/"linux.json",LINUX,32768))
    windows=json.loads(c.fixed(old/"windows.json",WINDOWS,32768))
    probe.validate_report(linux,"linux-x86_64",bind,want)
    probe.validate_report(windows,"windows-x64",bind,want)
    c.need(linux["images"]=={"virtualcoind":LINUX_NODE,"virtualcoin-cli":LINUX_CLI} and
           windows["images"]=={k:freeze.PINS[k] for k in (NODE,CLI)},
           "Wrong Step 11 engine identifiers.")
    for name,pin in windows["images"].items():
        body=c.fixed(old/"w/bin"/name,pin,512*c.MIB)
        if name==NODE: c.check_daemon(body,bind)
    print("[PASS] Step 11-R2 records, clean source map, Windows engine and CLI, nine blocks and six public keys.")
    return bind,want

def build_native(base,bind,newmap,check):
    source=base/"c"
    work=base/"w"
    source.mkdir()
    work.mkdir()
    # MSVC's CMake creates hard links for test sources. Keep the clean tree
    # in s for re-verification and use a disposable copy as the CMake input.
    for name,pin in sorted(newmap.items()):
        c.put(source/c.safe(name),c.fixed(base/"s"/name,pin,128*c.MIB))
    digest=c.sha(c.pack(newmap))
    c.need(c.check_tree(source,newmap)==digest,"Windows compile tree mismatch.")
    check()
    images=winbuild.build(source,work,expected_sha256=digest)
    check()
    native=json.loads(c.read(work/"windows-build.json",65536))
    c.need(native["source_sha256"]==digest and native["wallet_support"] is True and
           native["production_authorized"] is False and set(native["images"])==set(images)=={NODE,CLI} and
           pairs.verify(source,work/"b",newmap)==native["verified_test_pairs"] and
           c.check_tree(base/"s",newmap)==digest,"Windows build record or source changed.")
    for name,file in images.items():
        data=c.fixed(file,native["images"][name]["sha256"],512*c.MIB)
        if name==NODE:c.check_daemon(data,bind)
    return images,native

def stage(base,images,native,bind):
    import webexport
    assets=base/"assets"
    assets.mkdir()
    dummy=Path.home()/"database.bin"
    pins={name:native["images"][name]["sha256"] for name in (NODE,CLI)}
    pins.update({"database.bin":freeze.PINS["database.bin"],"bootstrap.dat":c.sha(bind["frames"])})
    c.need(dummy.stat().st_size==209715200 and freeze.sha(dummy)==pins["database.bin"],
           "Original 200 MiB dummy file mismatch.")
    for name,path in {**images,"database.bin":dummy}.items():
        freeze.copy_one(path,assets/name,pins[name])
    c.put(assets/"bootstrap.dat",bind["frames"])
    c.need(freeze.assets_map(assets)==pins,"Unexpected Windows asset inventory.")
    generated=base/"pins471.py"
    webexport.pins(generated,assets,bind)
    c.need(0<generated.stat().st_size<2*c.MIB and freeze.assets_map(assets)==pins,
           "Unexpected Windows pin source or changed asset set.")
    print("[PASS] Rebuilt daemon and CLI, same 200 MiB dummy, bootstrap and Windows runtime pins staged.")
    return assets,pins,generated

def package_map(work,exe,pins):
    out=work/"dist"/freeze.NAME
    c.need(exe==out/(freeze.NAME+".exe") and freeze.assets_map(out/"_internal/pc1")==pins,
           "Packaged Windows contents changed.")
    record=c.read(work/"wallet-files.json",8*c.MIB)
    files={}
    for p in out.rglob("*"):
        freeze.local(p)
        if not p.is_dir(): files[c.safe(p.relative_to(out).as_posix())]=freeze.sha(p)
    c.need(exe.name in files and c.canonical(files)==record and
           len({k.casefold() for k in files})==len(files),"Packaged Windows inventory mismatch.")
    return files

def gui_test(base,exe):
    scratch=base/"qt-test"
    scratch.mkdir()
    print("[INFO] The Windows desktop will open the isolated node and close automatically. Stay offline.",flush=True)
    # Never force-terminate a GUI that might still have a running node.
    env=probe.env(scratch)
    # Keep native qwindows and exercise the same real GUI, with a deterministic test scale.
    env.update(QT_ENABLE_HIGHDPI_SCALING="0",QT_SCALE_FACTOR="1",QT_FONT_DPI="96",
               QT_QPA_PLATFORM="windows",QT_OPENGL="software")
    app=subprocess.Popen([str(exe),"--self-test"],cwd=scratch,env=env,
                         stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        status=app.wait(timeout=900)
    except subprocess.TimeoutExpired:
        raise c.Stop("Desktop self-test pending. Keep PC1 offline and allow normal shutdown.") from None
    if status!=0:
        raise c.Stop("Windows desktop exit "+str(status)+" / "+probe.diagnostic(scratch))
    runs=list(scratch.glob("vcqa-*"))
    c.need(len(runs)==1,"Expected one private self-test profile.")
    root=runs[0]/"scratch"
    c.folder(root)
    c.folder(root/"chain")
    c.need(c.read(root/"initialized",128)==f.KNOWN[8].encode("ascii") and
           not os.path.lexists(root/"chain/.cookie"),"The Windows self-test did not finish cleanly.")
    print("[PASS] Packaged Qt desktop checked all nine blocks on a fresh node and closed cleanly.")

def archive(base,out,files):
    # Write only the exact pre-test inventory. No source, profiles, logs or wallet data.
    target=base/ARCHIVE
    stage=base/(ARCHIVE+".partial")
    names={freeze.NAME+"/"+c.safe(n):pin for n,pin in sorted(files.items())}
    with zipfile.ZipFile(stage,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=4) as z:
        for n in sorted(files):
            src=out/n
            c.need(freeze.sha(src)==files[n],"Windows inventory changed during archiving.")
            z.write(src,freeze.NAME+"/"+n)
    with zipfile.ZipFile(stage) as z:
        c.need(z.namelist()==list(names),"Unexpected Windows archive contents.")
        for n,pin in names.items():
            h=hashlib.sha256()
            with z.open(n) as stream:
                for b in iter(lambda:stream.read(c.MIB),b''):h.update(b)
            c.need(h.hexdigest()==pin,"Windows archive readback failed.")
    c.need(not os.path.lexists(target),"Preserve the existing Windows candidate.")
    stage.rename(target)
    return freeze.sha(target)

def run(base,bind,want,check):
    c.folder(base)
    c.need(os.name=="nt" and not any(base.iterdir()) and base.is_relative_to(winbuild.ROOT),
           "Use a fresh Windows staging folder under VC7Build.")
    check()
    newmap=engine.stage(winbuild.ROOT/OLD/"s",base/"s",want)
    digest=c.sha(c.pack(newmap))
    c.put(base/"wallet-source-map.json",c.canonical(newmap))
    c.MARKER=engine.MARKER
    print("[PASS] Staged mainnet Windows source SHA-256",digest,flush=True)
    images,native=build_native(base,bind,newmap,check)
    assets,pins,generated=stage(base,images,native,bind)
    check()
    work=base/"qt"
    work.mkdir()
    exe=freeze.build(work,c.KIT,assets,pins,generated,base/"w/bin/NATIVE-NOTICES.txt",native["notices_sha256"])
    inventory=package_map(work,exe,pins)
    check()
    files=exe.parent/"_internal/pc1"
    print("[INFO] Testing packaged Windows node and CLI on a new profile. Keep PC1 disconnected.",flush=True)
    report=probe.run(base,{n:files/n for n in (NODE,CLI)},bind,newmap,check)
    probe.validate_report(report,"windows-x64",bind,newmap)
    c.need(report["images"]=={n:pins[n] for n in images},"Windows engine or CLI changed after packaging.")
    c.put(base/"windows-probe.json",c.canonical(report))
    check()
    gui_test(base,exe)
    check()
    c.need(package_map(work,exe,pins)==inventory and c.check_tree(base/"s",newmap)==digest and
           pairs.verify(base/"c",base/"w/b",newmap)==native["verified_test_pairs"],
           "Windows runtime or source changed during tests.")
    print("[INFO] Writing and verifying the private Windows archive.",flush=True)
    package_hash=archive(base,exe.parent,inventory)
    check()
    import walletdrill
    drill_ok=walletdrill.test(base,exe,check)
    check()
    c.need(package_map(work,exe,pins)==inventory and freeze.sha(base/ARCHIVE)==package_hash,
           "Windows package changed during the disposable wallet test.")
    receipt=dict(wallet_drill=drill_ok,scope="VC471-MAIN-RC1-WINDOWS",platform="windows-x64",prior_sha256=FINAL,
        map_sha256=digest,archive_sha256=package_hash,archive=ARCHIVE,desktop_sha256=inventory[exe.name],
        inventory_sha256=c.sha(c.canonical(inventory)),qt="6.12.1",assets=pins,
        native_probe_sha256=c.sha(c.canonical(report)),gui_self_test=True,
        checkpoint_ids=f.KNOWN,public_keys=6,tip=f.KNOWN[8],height=8,
        payments_enabled=True,policy_activation=True,mining_enabled=True,production_authorized=False,existing_wallet_used=False,
        clipboard_manually_verified=False,code_signed=False)
    c.put(base/"windows-wallet.json",c.canonical(receipt))
    print("[PASS] Windows private wallet ZIP SHA-256",package_hash,flush=True)
    return receipt
