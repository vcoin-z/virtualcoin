#!/usr/bin/python3 -IBS
"""Launch a mainnet VirtualCoin 4.71 desktop after verifying all package files."""
from pathlib import Path
import hashlib, json, os, pwd, re, resource, shutil, stat, subprocess, sys, tempfile
from xml.sax.saxutils import escape

INDEX = "@@INDEX@@"
BOOT = """import runpy,sys
sys.path[:0]=[sys.argv[1],sys.argv[2]]
sys.argv=sys.argv[3:]
runpy.run_path(sys.argv[0],run_name="__main__")
"""


def require(ok):
    if not ok:
        raise ValueError("Package check failed")


def file_hash(path):
    h=hashlib.sha256()
    st=path.lstat()
    require(st.st_uid==os.geteuid() and not st.st_mode&0o6022 and stat.S_ISREG(st.st_mode)
            and st.st_nlink==1 and 0<st.st_size<=512*1024**2)
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as stream:
        require(os.path.samestat(st,os.fstat(stream.fileno())))
        for part in iter(lambda:stream.read(1048576),b''):
            h.update(part)
        require(stream.tell()==st.st_size and st.st_ctime_ns==path.lstat().st_ctime_ns)
    return h.hexdigest()


def check(root):
    ledger=root/"wallet-files.json"
    require(file_hash(ledger)==INDEX and ledger.stat().st_size<1024*1024)
    rows=json.loads(ledger.read_bytes())
    found=set()
    def walk(d):
        st=d.lstat()
        require(stat.S_ISDIR(st.st_mode) and st.st_uid==os.geteuid() and not st.st_mode&0o022)
        for p in d.iterdir():
            if stat.S_ISDIR(p.lstat().st_mode):
                walk(p)
            elif p not in (ledger,root/"VirtualCoin-Wallet"):
                name=p.relative_to(root).as_posix()
                require(name in rows and file_hash(p)==rows[name])
                found.add(name)
    walk(root)
    require(found==set(rows))


def environment(root,cache,testing):
    rt=root/"runtime"
    plugins=rt/"PySide6/Qt/plugins"
    fonts=cache/"fonts"
    shutil.copytree(rt/"fonts",fonts)
    cfg=cache/"fonts.conf"
    cfg.write_text('<fontconfig><dir>'+escape(str(fonts))+'</dir><cachedir>'+
                   escape(str(cache))+'</cachedir></fontconfig>',encoding="utf8")
    # Avoid saving wallet backups or exports into the temporary font directory.
    home=cache if testing else Path(pwd.getpwuid(os.getuid()).pw_dir)
    if not testing:
        require(os.geteuid()==os.getuid()>0 and home.parent==Path("/home") and
                home.resolve(strict=True)==home and home.stat().st_uid==os.getuid() and
                not home.stat().st_mode&0o022)
    env={"PATH":"/usr/bin:/bin","LC_ALL":"C.UTF-8","HOME":str(home),"TMPDIR":str(cache),
         "XDG_DATA_HOME":str(home/".local/share"),"XDG_CACHE_HOME":str(cache),
         "XDG_CONFIG_HOME":str(cache),"XDG_RUNTIME_DIR":str(cache),
         "LD_LIBRARY_PATH":str(rt/"compat"),"FONTCONFIG_FILE":str(cfg),
         "QT_PLUGIN_PATH":str(plugins),"QT_QPA_PLATFORM_PLUGIN_PATH":str(plugins/"platforms"),
         "QT_QPA_PLATFORM":"offscreen" if testing else "xcb","QT_OPENGL":"software",
         "QT_STYLE_OVERRIDE":"Fusion"}
    if not testing:
        display=os.environ.get("DISPLAY","")
        if not re.fullmatch(r":[0-9]+(?:\.[0-9]+)?",display):
            sys.exit("Use a local X11 or XWayland desktop session.")
        env["DISPLAY"]=display
        auth=Path(os.environ.get("XAUTHORITY",str(home/".Xauthority")))
        if auth.is_absolute() and auth.is_file():
            env["XAUTHORITY"]=str(auth)
    return env


def main():
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    require(sys.platform=="linux" and sys.version_info[:2]==(3,10) and sys.flags.isolated
            and sys.flags.no_site and sys.dont_write_bytecode)
    require(sys.argv[1:] in ([],["--self-test"],["--render-preview"],["--preview"],["--wallet-drill"]))
    root=Path(__file__).absolute().parent
    require(root.resolve()==root and ":" not in str(root) and Path(__file__).name=="VirtualCoin-Wallet")
    check(root)
    testing=len(sys.argv)>1
    if testing:
        require(not Path.cwd().is_relative_to(root))
    with tempfile.TemporaryDirectory(prefix="vcqt-",dir=root.parent) as folder:
        env=environment(root,Path(folder),testing)
        args=["/usr/bin/python3","-I","-B","-S","-c",BOOT,str(root),str(root/"runtime"),
              str(root/"gui.py"),*sys.argv[1:]]
        timeout=5400 if sys.argv[1:]==["--wallet-drill"] else None
        return subprocess.run(args,env=env,stdin=subprocess.DEVNULL,timeout=timeout).returncode


if __name__=="__main__":
    try:
        sys.exit(main())
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError):
        sys.exit("Could not start the Linux wallet. Verify the package, Python 3.10 and local user session.")
