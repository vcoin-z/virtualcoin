"""Build the wallet-enabled Linux node and CLI from verified Step 11 sources."""
from pathlib import Path, PurePosixPath
import hashlib
import json
import os
import platform
import pwd
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time

from review import Stop, need, sha, pack
import common
DEFINE = "VIRTUALCOIN_471_PRIVATE_BOOTSTRAP"
PAYMENTS = "VIRTUALCOIN_471_PAYMENTS_ENABLED"
FLAGS = ["-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON",
         "-DBUILD_DAEMON=ON", "-DBUILD_CLI=ON",
         "-DENABLE_WALLET=ON","-DBUILD_WALLET_TOOL=OFF", "-DENABLE_IPC=OFF", "-DBUILD_TESTS=OFF",
         "-DBUILD_GUI=OFF", "-DBUILD_VIRTUALCOIN_BIN=OFF", "-DBUILD_TX=OFF",
         "-DBUILD_UTIL=OFF", "-DENABLE_EXTERNAL_SIGNER=OFF",
         "-DWITH_CCACHE=OFF", "-DINSTALL_MAN=OFF", "-DWITH_ZMQ=OFF",
         "-DFETCHCONTENT_FULLY_DISCONNECTED=ON", "-DCMAKE_FIND_USE_PACKAGE_REGISTRY=OFF",
         "-DCMAKE_FIND_USE_SYSTEM_PACKAGE_REGISTRY=OFF"]
UNITS = {"src/rpc/mining.cpp","src/init.cpp","src/node/blockstorage.cpp","src/validation.cpp","src/kernel/chainparams.cpp",
         "src/virtualcoind.cpp","src/virtualcoin-cli.cpp","src/wallet/rpc/addresses.cpp","src/wallet/rpc/wallet.cpp","src/wallet/init.cpp","src/rpc/server.cpp"}
BINS = ("virtualcoind", "virtualcoin-cli")
ENV = {"PATH":"/usr/local/bin:/usr/bin:/bin", "LC_ALL":"C", "VIRTUALCOIN_GENBUILD_NO_GIT":"1",
       "CCACHE_DISABLE":"1", "GIT_TERMINAL_PROMPT":"0", "PYTHONDONTWRITEBYTECODE":"1"}


def read(path, limit=128*1024**2):
    st=path.lstat()
    need(stat.S_ISREG(st.st_mode) and st.st_size <= limit, "Expected bounded regular file.")
    fd=os.open(str(path), os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        need(os.path.samestat(st,os.fstat(fd)), "Input changed before read.")
        data=stream.read(st.st_size+1)
    need(len(data)==st.st_size, "Input changed during read.")
    return data


def verified(path, expected, limit=128*1024**2):
    data=read(path,limit)
    need(sha(data)==expected,"Source, overlay or helper checksum mismatch.")
    return data


def write(path,data):
    with path.open("xb") as out:
        out.write(data)


def compile_audit(build,src):
    cache=read(build/"CMakeCache.txt",8*1024**2).decode("utf-8")
    found=dict(re.findall(r"^([A-Za-z0-9_]+):[A-Z_]+=(.*)$",cache,re.M))
    for flag in FLAGS:
        key,value=flag[2:].split("=",1)
        need(found.get(key)==value,"Unexpected CMake setting "+key+".")
    need(found.get("BUILD_WALLET_TOOL","OFF") in ("OFF","FALSE","0","NO"),
         "Unexpected standalone wallet utility.")
    commands=json.loads(read(build/"compile_commands.json",128*1024**2))
    matched=set()
    for row in commands:
        unit=Path(row["file"])
        if not unit.is_absolute():
            unit=Path(row["directory"])/unit
        unit=unit.resolve()
        args=row["arguments"] if "arguments" in row else shlex.split(row["command"])

        if not unit.is_relative_to(src):
            continue
        name=unit.relative_to(src).as_posix()
        need(name!="src/dummywallet.cpp" and not any(DEFINE in v or PAYMENTS in v for v in args),
             "Unexpected wallet-disabled unit or private replay configuration.")
        if name in UNITS: matched.add(name)
    need(matched==UNITS,"Missing wallet, RPC, CLI or consensus translation unit.")
    link=read(build/"src/CMakeFiles/virtualcoind.dir/link.txt",1024**2)
    need(b"libvirtualcoin_node.a" in link and b"libvirtualcoin_wallet.a" in link,
         "Expected both wallet and node libraries.")
    return sha(pack(commands))


def inspect_elf(path,daemon):
    st=path.lstat()
    need(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_uid==os.getuid() and
         not st.st_mode & 0o6022 and os.access(path,os.X_OK),"Invalid executable file or permissions.")
    data=read(path,512*1024**2)
    need(len(data)>64 and data[:7]==b"\x7fELF\x02\x01\x01" and data[16:18] in (b"\x02\0",b"\x03\0")
         and data[18:20]==b"\x3e\0","Expected a Linux x86-64 executable.")
    if daemon:
        for fragment in (b"VirtualCoin | 2027-01-01 | VirtualCoin.ca",common.MARKER):
            need(fragment in data,"Missing candidate wallet marker.")
    return {"bytes":len(data), "sha256":sha(data)}


def tools():
    missing=[t for t in ("gcc","g++","make","cmake") if not shutil.which(t,path=ENV['PATH'])]
    if missing:
        raise Stop("Missing build tools in Ubuntu: "+", ".join(missing)+". No packages installed.")
    versions={}
    for t in ("cmake","g++","gcc","make"):
        run=subprocess.run([t,"--version"],stdin=subprocess.DEVNULL,capture_output=True,env=ENV,timeout=15)
        m=re.search(rb"\b[0-9]+\.[0-9]+(?:\.[0-9]+)?\b",run.stdout.split(b"\n",1)[0])
        need(run.returncode==0 and m, "Could not identify "+t+".")
        versions[t]=m.group().decode("ascii")
    need(tuple(map(int,versions["cmake"].split(".")))>=(3,22), "CMake 3.22 or newer required.")
    print("CMake",versions["cmake"]," / G++",versions["g++"]," / Python",platform.python_version())
    return versions


def worker_count():
    available=0
    for line in Path("/proc/meminfo").read_text().splitlines():
        if line.startswith("MemAvailable:"):
            available=int(line.split()[1])*1024
    return max(1,min(6,len(os.sched_getaffinity(0)),(available-2*1024**3)//(3*1024**3)))


def classify(data):
    # No untrusted strings, addresses, file names or log lines cross the console boundary.
    data=data.lower()
    unresolved=[row for row in data.splitlines() if b"undefined reference" in row or b"undefined symbol" in row]
    methods=[label for name,label in ((b"auxpowminer::get(", "get"),
              (b"auxpowminer::createauxblock(", "createAuxBlock"),
              (b"auxpowminer::submitauxblock(", "submitAuxBlock"))
             if any(name in row for row in unresolved)]
    if methods:
        more=any(b"auxpowminer::" not in row for row in unresolved)
        return "AuxpowMiner unresolved ("+", ".join(methods)+")"+(" and other unresolved symbols" if more else "")
    if any(b"wallet" in row for row in unresolved):
        return "Other unresolved wallet symbols"
    if unresolved:
        return "Other unresolved symbols"
    return None


def report_issue(log):
    # Only fixed diagnostic categories leave the local build directory.
    with log.open("rb") as f:
        f.seek(max(0,log.stat().st_size-1024**2))
        data=f.read().lower()
    issue=classify(data)
    if issue: return issue
    for tokens,label in [
        ((b"killed signal",b"out of memory",b"cannot allocate memory"),"Memory pressure"),
        ((b"no space left",), "Insufficient free disk space"),
        ((b"could not find sqlite",b"sqlite3.h: no such"),"Check SQLite development files"),
        ((b"could not find libevent",b"libevent_core'",b"libevent_extra'",b"libevent_pthreads'"),"Check libevent development files"),
        ((b"could not find pkgconfig",),"Check pkg-config"),
        ((b"boostconfig.cmake",b"could not find boost",b"boost/"),"Check Boost 1.74+ development files"),
        ((b"undefined reference",b"ld returned"),"Native link failed"),
        ((b"fatal error:",b"error:"),"Configuration or compilation error")]:
        if any(token in data for token in tokens):
            return label
    return "See the private log locally"


def launch(run,label,command):
    log=run/(label+".log")
    print("Starting "+label+".")
    start=time.monotonic()
    with log.open("xb") as stream:
        with subprocess.Popen(command,cwd=run,env=ENV,stdin=subprocess.DEVNULL,
                              stdout=stream,stderr=subprocess.STDOUT) as proc:
            while True:
                try:
                    result=proc.wait(timeout=35)
                    break
                except subprocess.TimeoutExpired:
                    print(label, "active for",round(time.monotonic()-start),"s")
    if result:
        raise Stop(label+" failed. "+report_issue(log)+". Keep "+log.name+" local.")
    print("[PASS]",label,round(time.monotonic()-start,1),"s")


def build(root,hashes,bind):
    from review import tree_manifest,canonical,new_file
    src=root/"s"
    builddir=root/"build"
    ENV.update(HOME=str(root),TMPDIR=str(root),XDG_CACHE_HOME=str(root/"cache"))
    versions=tools()
    jobs=worker_count()
    title="VirtualCoin 4.71 Linux wallet candidate"
    print("[INFO] Compiling "+title+" with up to",jobs,"workers. No package downloads.")
    launch(root,"configure",["cmake","-S",str(src),"-B",str(builddir),"-G","Unix Makefiles",*FLAGS])
    commands=compile_audit(builddir,src)
    print("[PASS] Wallet library and Linux native build flags verified.")
    launch(root,"compile",["cmake","--build",str(builddir),"--target",*BINS,"--parallel",str(jobs)])
    need(commands==compile_audit(builddir,src) and hashes==tree_manifest(src),
         "Source or compile commands changed.")
    images={name:inspect_elf(builddir/"bin"/name,name==BINS[0]) for name in BINS}
    image=verified(builddir/"bin"/BINS[0],images[BINS[0]]["sha256"],512*1024**2)
    common.check_daemon(image,bind)
    record=canonical(dict(target=title,versions=versions,workers=jobs,source_sha256=sha(pack(hashes)),
        commands_sha256=commands,images=images,keys_present=6,checkpoints=9,wallet_support=True,
        production_authorized=False))
    new_file(root/"build.json",record)
    print("[PASS] "+title+" SHA-256 "+images[BINS[0]]["sha256"])
    return {name:builddir/"bin"/name for name in images}


def audit(src,work,kit):
    """Use the same portable headers and consensus code on the candidate source tree."""
    flags=["-O2","-ffunction-sections","-fdata-sections","-I",src]
    ENV.update(HOME=str(work),TMPDIR=str(work))
    launch(work,"chainparams",["g++","-std=c++20",*flags,"-fsyntax-only",src/"kernel/chainparams.cpp"])
    objects=[]
    for i,file in enumerate(("pq/falcon512.c","pq/falcon1024.c","pq/falcon-512/codec.c","pq/falcon-1024/codec.c")):
        obj=work/f"support{i}.o"
        launch(work,"support-"+str(i),["gcc",*flags,"-c",src/file,"-o",obj])
        objects.append(obj)
    exe=work/"audit"
    launch(work,"native-audit",["g++","-std=c++20",*flags,kit/"audit.cpp",src/"pubkey.cpp",
            src/"script/solver.cpp",src/"script/script.cpp",src/"crypto/sha512.cpp",*objects,
            "-Wl,--gc-sections","-o",exe])
    launch(work,"table-check",[exe])
    need(read(work/"table-check.log",512)==b"PASS six keys, scripts, payment rules, IDs 0-8 and link to height 9\n",
         "Native prefix tests did not complete.")
    import public_policy
    public_policy.native_audit(src,work,launch,objects)
    print("[PASS] Native main parameters, scheduled outputs, VPoP layouts and reward boundaries.")
