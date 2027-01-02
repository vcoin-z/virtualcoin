"""Freeze the mainnet 4.71 Windows wallet from verified PC1 build inputs."""
from pathlib import Path
import hashlib
import json
import os
import shutil
import stat
import subprocess

NAME="VirtualCoin-Wallet"
BASE=Path.home()/"VC7Build"
ENV=BASE/"vc471-hjka55tb/env"
R3=BASE/"Startup-R3/windows/kit/buildtools"
ICON_SHA="30ce03ccf484520293c7de44992ee6c0ea1e58e09b5828f12db6935572c16c28"
# Only desktop.inputs authenticates the previous Step 11-R2 executable pair.
# The new image digests come from the verified Windows compile record.
PINS={
    "virtualcoind.exe":"8f948d108400a3678d604c61a053a9b114b308dd2241172e9bb4cef8976b0188",
    "virtualcoin-cli.exe":"718e16e36a3ad797da606c5c55bb9c1f7d8d1fb49e1ea8d0f0c9e6a3b6d6d6e9",
    "database.bin":"2c925bda0eed71563408a96deda0a04d7b3e3e85890fd00817d853ce31d1e09c",
}
NAMES=set(PINS)|{"bootstrap.dat"}
LICENSES={
    "LGPL-3":"e3a994d82e644b03a792a930f574002658412f62407f5fee083f2555c5f23118",
    "GPL-3":"3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986"
}
INSTRUCTIONS=r"""VirtualCoin 4.71 | Windows x64 | Unsigned mainnet release candidate

Extract the entire wallet folder to a fresh local directory. Keep all
files together. The normal VirtualCoin-Wallet.exe launch can connect to
public peers. This build can hold actual keys, sign payments and mine.
Do not use operational funds until independent review and backup testing.
There is no code signature or public distribution approval in this package.

Local profile    %LOCALAPPDATA%\VirtualCoin-471-Main
Bundled tools    _internal\pc1
GUI runtime      Qt 6.12.1 and PySide6 6.12.1
Public P2P       TCP 28755
Local RPC only   127.0.0.1 port 28754

The node loads the original 0 through 8 history then syncs with peers.
Only one local instance can run. Use a new wallet and unique passphrase.
Back up privately to separate storage. Confirm the address, amount and fee
before signing. Never give anyone a passphrase, key file or wallet backup.
Choose Close wallet and allow the node to finish its shutdown.
"""

QT={
    "PySide6/Qt6Core.dll":"2ddd0de52a60683fb8ae000e81755334a2892eb75e3b7a720a5cf721e6539835",
    "PySide6/Qt6Gui.dll":"a03a55835fc415136c6853b3606dbf2bfb54869deffefb7b9529a2c56a8ca62e",
    "PySide6/Qt6Widgets.dll":"2cc6d2221d25d95c2571baabf6afbf7f014f2831e38939f1a206883db264ac76",
    "PySide6/QtCore.pyd":"ecc4112cb22e01739b93020a0a6ffb2e518abb8e743fa32aacc4b8ca0205e1ea",
    "PySide6/QtGui.pyd":"e777a631975e6b0af4cab322ac8b36a9cc635c6935d158e208c1888cdadc2653",
    "PySide6/QtWidgets.pyd":"1421084e9bd8423ba39b218ad7c5666515b517ec322580fc6dd94959dbe5581b",
    "PySide6/plugins/platforms/qwindows.dll":"876b67dfb5157bd3193c4a7827d71bb5a80a1d9ebf9ac6b81347a17a2a3eecdc",
    "shiboken6/shiboken6.abi3.dll":"64634a0f9591481a8ff4ec218d6fa42c1d9712906a8cf6bdd5a419d42469885b",
}
RUNTIMES={
    "PySide6/msvcp140.dll": "2869f84e6de14c91502fddde24b2e5922bffa7fc5bcf15148f062bd689c5bc78",
    "PySide6/msvcp140_1.dll": "bda93874952535bd1e6a0d681f0858a1876c5eccd5734b0b3ad6558a0009e682",
    "PySide6/msvcp140_2.dll": "ce032ef5f4b479dce9ec5535660957b77ddd17087038c8074a2cce376ca34334",
    "PySide6/msvcp140_codecvt_ids.dll": "45009bceaf65a02302565a46e35d44a3888972a85f4cb251cf18f3ad3c7bf2b6",
    "PySide6/vcruntime140.dll": "656637d48fd0a54d07dbde30db0a0c95fd78b6f5f14f152608e98fc437d5b4bf",
    "PySide6/vcruntime140_1.dll": "8340fe33fa8de1a3173676bdaec686746affb8e6082d3b7201b2dc7492c0d552"
}
TOOLS={
    "PyInstaller/__main__.py":"3ac6e316463fe9c8ee297027107a344c95643bfd674734ca0b7f830178e51c27",
    "PyInstaller/__init__.py":"9f09ef7d8d64b03ee1e27d2db3ed712e5835800504c3af9059eeb3a6aa25ca49",
    "PyInstaller/bootloader/Windows-64bit-intel/runw.exe":"8aecee0dbd166bff885c5c9ea4d46a8e23cb3fba4a68597b95dc35ead4e12660",
    "pefile.py":"0d0eb68f0f169182613dc64b3ab50b20855508c1c1d2faafe8fccf23edb6a345",
}
VERSION="""# UTF-8
VSVersionInfo(
  ffi=FixedFileInfo(filevers=(4,71,0,0), prodvers=(4,71,0,0),
    mask=0x3f, flags=0x0a, OS=0x40004, fileType=0x1, subtype=0, date=(0,0)),
  kids=[
    StringFileInfo([StringTable('040904B0', [
      StringStruct('CompanyName','VirtualCoin development'),
      StringStruct('FileDescription','VirtualCoin 4.71 mainnet wallet RC1'),
      StringStruct('FileVersion','4.71.0.0'),
      StringStruct('InternalName','VirtualCoin-Wallet'),
      StringStruct('OriginalFilename','VirtualCoin-Wallet.exe'),
      StringStruct('ProductName','VirtualCoin 4.71 - Mainnet Wallet RC1'),
      StringStruct('ProductVersion','4.71.0.0'),
      StringStruct('PrivateBuild','Private acceptance build - Do not fund')
    ])]),
    VarFileInfo([VarStruct('Translation',[1033,1200])])
  ])
"""
CHECK_ENV="""import sys
from pathlib import Path
from importlib.metadata import version
from PySide6.QtCore import qVersion
from PySide6.QtWidgets import QApplication
if not (sys.version_info[:2]==(3,12) and sys.maxsize>2**32 and Path(sys.prefix).samefile(sys.argv[1])
        and version('PyInstaller')=='6.19.0' and version('pefile')=='2024.8.26'
        and version('PySide6')==version('shiboken6')==qVersion()=='6.12.1'):
    sys.exit(1)
"""
CHECK_PE="""import sys,pefile
from PyInstaller.utils.win32.versioninfo import load_version_info_from_text_file
with pefile.PE(sys.argv[1],fast_load=True) as pe:
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_RESOURCE']])
    root,=(e for e in pe.DIRECTORY_ENTRY_RESOURCE.entries if e.id==pefile.RESOURCE_TYPE['RT_VERSION'])
    item,=root.directory.entries
    entry,=item.directory.entries
    data=entry.data.struct
    if pe.get_data(data.OffsetToData,data.Size)!=load_version_info_from_text_file(sys.argv[2]).toRaw():
        sys.exit(1)
    v,=pe.VS_FIXEDFILEINFO
    if (v.FileVersionMS,v.FileVersionLS,v.ProductVersionMS,v.ProductVersionLS,v.FileFlags,
        pe.FILE_HEADER.Machine,pe.OPTIONAL_HEADER.Magic,pe.OPTIONAL_HEADER.Subsystem)!=(0x40047,0,0x40047,0,10,0x8664,0x20b,2):
        sys.exit(2)
"""

def need(ok,msg):
    if not ok:
        raise RuntimeError(msg)

def local(p):
    s=p.lstat()
    need(p.is_absolute() and p.resolve(strict=True)==p and not getattr(s,"st_file_attributes",0)&1024,
         "Unexpected link in wallet build.")
    return s

def sha(p):
    s=local(p)
    need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_size<=512*1024**2,
         "Unexpected wallet file type or size.")
    h=hashlib.sha256()
    with p.open("rb") as f:
        need(os.path.samestat(s,os.fstat(f.fileno())),"Build file changed.")
        for chunk in iter(lambda:f.read(1048576),b""): h.update(chunk)
    e=p.lstat()
    need(os.path.samestat(s,e) and e.st_nlink==1 and s.st_mtime_ns==e.st_mtime_ns and s.st_size==e.st_size,
         "Wallet file changed while reading.")
    return h.hexdigest()

def assets_map(root):
    need(stat.S_ISDIR(local(root).st_mode) and {p.name for p in root.iterdir()}==NAMES,
         "Unexpected wallet asset set.")
    rows={n:sha(root/n) for n in sorted(NAMES)}
    need(rows["database.bin"]==PINS["database.bin"] and (root/"database.bin").stat().st_size==209715200,
         "Expected the approved 200 MiB dummy.")
    return rows

def copy_one(src,dst,pin):
    with src.open("rb") as f,dst.open("xb") as out:
        shutil.copyfileobj(f,out,1048576)
    need(sha(dst)==pin,"Readback of a staged wallet file failed.")

def environment(work):
    e={k:v for k,v in os.environ.items() if k.upper() in {
        "SYSTEMROOT","WINDIR","SYSTEMDRIVE","PROGRAMFILES","PROGRAMFILES(X86)","PROGRAMW6432",
        "PROGRAMDATA","ALLUSERSPROFILE","USERPROFILE","LOCALAPPDATA","APPDATA","COMSPEC","PATHEXT",
        "PROCESSOR_ARCHITECTURE","NUMBER_OF_PROCESSORS","HOMEDRIVE","HOMEPATH","USERNAME"}}
    system=Path(os.environ["SystemRoot"])
    e.update(PATH=os.pathsep.join(map(str,(ENV/"Scripts",system/"System32",system))),
             PYINSTALLER_CONFIG_DIR=str(work/"cache"),TEMP=str(work/"temp"),TMP=str(work/"temp"),
             PIP_NO_INDEX="1",PIP_DISABLE_PIP_VERSION_CHECK="1",PYTHONDONTWRITEBYTECODE="1")
    return e

def invoke(work,py,env,label,args):
    with (work/(label+".log")).open("xb") as log:
        try:
            result=subprocess.run([str(py),"-I","-B",*map(str,args)],cwd=work,env=env,
                stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,timeout=900)
        except subprocess.TimeoutExpired:
            raise RuntimeError("Wallet "+label+" timed out. Keep the folder local.") from None
    need(result.returncode==0,"Wallet "+label+" failed. Keep "+label+".log local.")

def verify_pins(folder,pins):
    for n,pin in pins.items():
        need(sha(folder/n)==pin,"R3 component checksum mismatch for "+n+".")

def package(work,out,assets,pins,notice,notice_pin):
    internal=out/"_internal"
    verify_pins(internal,QT)
    dest=internal/"pc1"
    dest.mkdir()
    for name,pin in pins.items():
        copy_one(assets/name,dest/name,pin)
    need(assets_map(dest)==pins==assets_map(assets),"Wallet assets changed.")
    copy_one(notice,out/"NATIVE-NOTICES.txt",notice_pin)
    for name,pin in LICENSES.items():
        copy_one(R3/"licenses"/name,out/(name+".txt"),pin)
    with (out/"README.txt").open("xb") as stream:
        stream.write(INSTRUCTIONS.replace("\n","\r\n").encode("ascii"))
    items={}
    for file in out.rglob("*"):
        if stat.S_ISDIR(local(file).st_mode): continue
        name=file.relative_to(out).as_posix()
        if name.lower().endswith(".exe"):
            need(name in (NAME+".exe","_internal/pc1/virtualcoind.exe","_internal/pc1/virtualcoin-cli.exe"),
                 "Unexpected executable in the offline wallet bundle.")
        need(file.name.lower() not in {"wallet.dat","seed.zip",".cookie","settings.json","mining.dat"},
             "Unexpected data in the offline wallet bundle.")
        items[name]=sha(file)
    with (work/"wallet-files.json").open("xb") as f:
        f.write((json.dumps(items,sort_keys=True,separators=(",",":"))+"\n").encode("ascii"))

def build(work:Path,kit:Path,assets:Path,pins:dict,generated:Path,notice:Path,notice_pin:str)->Path:
    need(os.name=="nt" and stat.S_ISDIR(local(work).st_mode) and not any(work.iterdir())
         and work.is_relative_to(BASE) and not work.is_relative_to(assets),
         "Use a fresh local wallet build directory on PC1.")
    need(pins==assets_map(assets),"The Windows assets changed before packaging.")
    py=ENV/"Scripts/python.exe"
    need(py.is_file(),"Missing R3 Windows build environment.")
    verify_pins(ENV/"Lib/site-packages",{**TOOLS,**QT,**RUNTIMES})
    (work/"temp").mkdir()
    env=environment(work)
    invoke(work,py,env,"qt-runtime",["-c",CHECK_ENV,ENV])
    print("[PASS] Existing Windows x64 Python 3.12, Qt 6.12.1 and PyInstaller 6.19.0 checked.")
    app=work/"windows_entry.py"
    for src in (kit/"windows_entry.py",kit/"gui.py",kit/"backend.py",kit/"storage7.py",generated):
        copy_one(src,work/src.name,sha(src))
    need(generated.name=="pins471.py","Unexpected private runtime pins file.")
    resource=work/"version.txt"
    resource.write_text(VERSION,encoding="ascii")
    icon=work/"coin.ico"
    copy_one(R3/"coin.ico",icon,ICON_SHA)
    print("[INFO] Packaging mainnet QtWidgets wallet. No downloads or installation.")
    runtime_args=["--paths",str(work)]
    for mod in ("backend","storage7","pins471","win32api","win32security","win32con","pywintypes"):
        runtime_args+=["--hidden-import",mod]
    for name in RUNTIMES:
        runtime_args+=["--add-binary",str(ENV/"Lib/site-packages"/name)+":PySide6"]
    invoke(work,py,env,"freeze",["-m","PyInstaller","--clean","--windowed","--onedir","--noupx",
        "--name",NAME,"--icon",icon,"--version-file",resource,"--distpath",work/"dist",
        "--specpath",work,"--workpath",work/"bundle","--contents-directory","_internal",*runtime_args,app])
    out=work/"dist"/NAME
    exe=out/(NAME+".exe")
    need(sha(exe) and resource.read_text(encoding="ascii")==VERSION,"Unverified Windows wallet image.")
    invoke(work,py,env,"version",["-c",CHECK_PE,exe,resource])
    package(work,out,assets,pins,notice,notice_pin)
    print("[PASS] Windows x64 wallet 4.71.0.0, Qt runtime, four assets and package inventory verified.")
    return exe
