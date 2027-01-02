"""Start only the packaged local wallet in its dedicated disposable mode."""
import os,subprocess,sys
from pathlib import Path
import common as c, fixture as f, probe

def test(base,exe,check):
    check()
    folder=base/"wallet-qa"
    folder.mkdir(mode=0o700)
    c.folder(folder)
    c.need(exe.resolve()==exe and exe.is_relative_to(base) and exe.name=="VirtualCoin-Wallet"+probe.EXE,
           "Unexpected QA binary.")
    print("[INFO] Testing a disposable encrypted wallet, address, backup, recovery and lock. No user input.",flush=True)
    p=subprocess.Popen([str(exe),"--wallet-drill"],cwd=folder,env=probe.env(folder),
        stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    elapsed=0
    while True:
        try: result=p.wait(timeout=45); break
        except subprocess.TimeoutExpired:
            elapsed+=45
            print("[INFO] Disposable wallet check running for",elapsed,"seconds.",flush=True)
            if elapsed>=5500: raise c.Stop("Check still active. Allow normal shutdown.")
    check()
    roots=list(folder.glob("vcqa-*"))
    for root in roots:
        c.folder(root)
        c.need(not os.path.lexists(root/"scratch/chain/.cookie"),"QA node may still be active. Preserve the folder.")
    if result!=0 or len(roots)!=1:
        stage={10:"startup",11:"creation",12:"address",13:"backup",14:"copy",15:"recovery",16:"shutdown"}
        print("[STOP] Disposable wallet check incomplete at",stage.get(result,"launch"),"code",result,probe.diagnostic(folder),flush=True)
        return False
    root=roots[0]/"scratch"
    c.folder(root)
    c.need(c.read(root/"drill.ok",128)==c.read(root/"initialized",128)==f.KNOWN[8].encode("ascii"),
           "No verified completion for this disposable wallet.")
    print("[PASS] Disposable encrypted wallet created, backed up, recovered, ownership checked and locked.",flush=True)
    return True
