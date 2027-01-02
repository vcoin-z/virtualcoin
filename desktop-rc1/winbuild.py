"""Build the Step 11 offline Windows x64 daemon and CLI on PC1.
The caller verifies the complete platform-independent source digest before use.
This module does not patch the source, run the binaries or install packages.
"""
from __future__ import annotations
import ctypes as ct
import pairs
import hashlib, json, os, re, shutil, struct, subprocess, sys
import xml.etree.ElementTree as ET
from pathlib import Path, PurePosixPath, PureWindowsPath

ROOT = Path.home() / "VC7Build"
OLD = ROOT / "b7-sdurdsn6/native/compile/b"
RECEIPT = ROOT / "b7-mfti06kt/native/nodebuild.json"
RECEIPT_SHA = "9446b3a31f36fbea9ba5770080eaa70f30bc374fd97a4340fd877f245c59b7df"
TARGETS = ("virtualcoind", "virtualcoin-cli")
UNITS = {
    "virtualcoind": ("src/virtualcoind.cpp",),
    "virtualcoin-cli": ("src/virtualcoin-cli.cpp",),
    "virtualcoin_common": ("src/kernel/chainparams.cpp",),
    "virtualcoin_node": ("src/rpc/mining.cpp","src/init.cpp","src/node/blockstorage.cpp",
                         "src/rpc/server.cpp","src/validation.cpp","src/wallet/init.cpp"),
    "virtualcoin_wallet": ("src/wallet/rpc/addresses.cpp","src/wallet/rpc/wallet.cpp"),
}
PROJECTS = tuple(UNITS)
PREVIOUS = ("virtualcoind", "test_virtualcoin", "virtualcoin_testkeys")
REQUIRED = {"src/kernel/virtualcoin_payee.h", "src/kernel/virtualcoin_first8.h",
            "src/kernel/chainparams.cpp", "src/validation.cpp", "src/init.cpp", "src/node/blockstorage.cpp",
            "src/virtualcoind.cpp", "src/virtualcoin-cli.cpp", "src/wallet/rpc/addresses.cpp",
            "src/virtualcoin-cli-res.rc", "src/virtualcoind-res.rc", "CMakeLists.txt",
            "src/CMakeLists.txt", "vcpkg.json", "COPYING"}
FLAGS = {
    "VCPKG_TARGET_TRIPLET": "x64-windows-static",
    "VCPKG_MANIFEST_MODE":"ON", "VCPKG_MANIFEST_INSTALL":"OFF",
    "VCPKG_MANIFEST_FEATURES":"wallet", "VCPKG_MANIFEST_NO_DEFAULT_FEATURES":"ON",
    "FETCHCONTENT_FULLY_DISCONNECTED":"ON", "CMAKE_MSVC_RUNTIME_LIBRARY":"MultiThreaded",
    "CMAKE_FIND_USE_PACKAGE_REGISTRY":"OFF", "CMAKE_FIND_USE_SYSTEM_PACKAGE_REGISTRY":"OFF",
    "BUILD_DAEMON":"ON", "BUILD_CLI":"ON", "ENABLE_WALLET":"ON",
    "BUILD_TESTS":"OFF", "BUILD_GUI":"OFF", "BUILD_WALLET_TOOL":"OFF",
    "BUILD_VIRTUALCOIN_BIN":"OFF", "BUILD_TX":"OFF", "BUILD_UTIL":"OFF",
    "ENABLE_IPC":"OFF", "ENABLE_EXTERNAL_SIGNER":"OFF", "WITH_ZMQ":"OFF",
    "BUILD_BENCH":"OFF", "BUILD_FUZZ_BINARY":"OFF", "WERROR":"OFF",
    "WITH_CCACHE":"OFF", "INSTALL_MAN":"OFF"
}

TRIPLET='x64-windows-static'
GENERATOR='Visual Studio 18 2026'
TOOLSET='v145'
PLATFORM='x64'
PRODUCT='Microsoft.VisualStudio.Product.BuildTools'
VS_RANGE='[18.0,19.0)'

def need(ok,msg):
    if not ok:
        raise RuntimeError(msg)

def sha(path):
    h=hashlib.sha256()
    with Path(path).open('rb') as f:
        for chunk in iter(lambda:f.read(1024*1024),b''):
            h.update(chunk)
    return h.hexdigest()

def pack(obj):
    return json.dumps(obj,sort_keys=True,separators=(',',':'),allow_nan=False).encode('ascii')

def linked(path):
    return path.is_symlink() or bool(getattr(path.lstat(),'st_file_attributes',0)&0x400)

def portable(rel):
    p=PurePosixPath(rel)
    need(bool(p.parts) and str(p)==rel and not p.is_absolute() and '..' not in p.parts
         and all(not re.search(r'[\\:*?"<>|\x00-\x1f]',part) and not part.endswith(('.', ' '))
                 and not PureWindowsPath(part).is_reserved() for part in p.parts),
         'Source path is not portable to Windows.')
    return rel

def system_imports(path):
    """Require AMD64 console PE32+ and only expected Windows DLL imports."""
    b=path.read_bytes()
    def word(off):return struct.unpack_from('<H',b,off)[0]
    def dword(off):return struct.unpack_from('<I',b,off)[0]
    need(len(b)>4096 and b[:2]==b'MZ','Not a Windows executable.')
    pe=dword(60)
    need(pe+264<=len(b) and b[pe:pe+4]==b'PE\0\0' and word(pe+4)==0x8664
         and not word(pe+22)&0x2000,'Expected Windows x64 EXE.')
    opt=pe+24
    need(word(opt)==0x20b and word(opt+68)==3 and word(pe+20)>=224 and dword(opt+108)>=14,
         'Expected PE32+ console subsystem.')
    need(not dword(opt+112+13*8),'Delayed imports require review.')
    sections=opt+word(pe+20)
    def fileoffset(rva):
        for n in range(word(pe+6)):
            s=sections+40*n
            delta=rva-dword(s+12)
            if 0<=delta<dword(s+16) and dword(s+20)+delta<len(b):
                return dword(s+20)+delta
        raise RuntimeError('Invalid PE import table.')
    imports=set()
    ptr=fileoffset(dword(opt+120))
    for _ in range(256):
        addr=dword(ptr+12)
        if not addr:
            break
        base=fileoffset(addr)
        name=b[base:b.index(b'\0',base,base+128)].decode('ascii').lower()
        need(re.fullmatch('[a-z0-9_.-]+[.]dll',name),'Unexpected PE import path.')
        imports.add(name)
        ptr+=20
    else:
        raise RuntimeError('Unterminated PE import table.')
    inbox=set(('advapi32 bcrypt cabinet cfgmgr32 comctl32 comdlg32 crypt32 cryptbase cryptsp '
               'dbghelp dnsapi dwmapi gdi32 imm32 iphlpapi kernel32 kernelbase mpr msvcrt '
               'mswsock ncrypt netapi32 normaliz ntdll ole32 oleaut32 powrprof propsys '
               'psapi rpcrt4 secur32 setupapi shell32 shlwapi shcore user32 userenv '
               'ucrtbase usp10 uuid version winhttp wininet winmm winnsi wintrust ws2_32 wtsapi32').split())
    external=[n for n in imports if n[:-4] not in inbox and not n.startswith(('api-ms-win-','ext-ms-win-'))]
    need('kernel32.dll' in imports and not external,'Non-system DLL dependencies require review: '+', '.join(sorted(external)))
    return sorted(imports)

def vs2026():
    where=Path(os.environ['ProgramFiles(x86)'])/'Microsoft Visual Studio/Installer/vswhere.exe'
    need(where.is_file(),'Missing Microsoft Visual Studio Installer or vswhere.')
    data=subprocess.check_output([str(where),'-latest','-products',PRODUCT,'-version',VS_RANGE,
                                  '-requires','Microsoft.VisualStudio.Component.VC.Tools.x86.x64',
                                  '-property','installationPath','-utf8'],timeout=30)
    vs=Path(data.decode('utf-8-sig').strip())
    need(vs.is_absolute() and (vs/'VC/Tools/MSVC').is_dir(),
         'Visual Studio Build Tools 2026 with the x64 MSVC workload is required.')
    vs=vs.resolve(strict=True)
    return vs

def cmake_version(cmake):
    raw=subprocess.check_output([str(cmake),'-E','capabilities'],timeout=30)
    info=json.loads(raw)
    version=info['version']
    need((version['major'],version['minor']) >= (4,2)
         and any(g.get('name')==GENERATOR for g in info['generators']),
         'CMake 4.2 or newer with the Visual Studio 18 2026 generator is required.')
    return version['string']

def configured(build,vs,cmake,projects_expected=PROJECTS):
    # CMake File API and the emitted MSBuild files describe what CMake actually selected.
    cache={}
    for line in (build/'CMakeCache.txt').read_text(encoding='utf-8-sig').splitlines():
        match=re.fullmatch(r'([A-Z0-9_]+):[A-Z_]+=(.*)',line)
        if match: cache[match[1]]=match[2]
    expected={'CMAKE_GENERATOR':GENERATOR,'CMAKE_GENERATOR_PLATFORM':PLATFORM,
              'CMAKE_GENERATOR_TOOLSET':TOOLSET,'VCPKG_TARGET_TRIPLET':TRIPLET}
    for key,value in expected.items():
        need(cache.get(key)==value,f'Unexpected {key} in the generated CMake cache. Expected {value}.')
    instance=cache.get('CMAKE_GENERATOR_INSTANCE','').split(',version=',1)[0]
    need(instance and Path(instance).resolve()==vs,'CMake selected another Visual Studio instance.')
    reply=build/'.cmake/api/v1/reply'
    indices=sorted(reply.glob('index-*.json'))
    need(indices,'Missing CMake File API reply for the compiler.')
    index=json.loads(indices[-1].read_bytes())
    need(index['cmake']['generator']['name']==GENERATOR
         and Path(index['cmake']['paths']['cmake']).resolve()==cmake,
         'CMake instance or generator changed.')
    record=index['reply']['toolchains-v1']
    name=record.get('jsonFile','')
    need(record.get('kind')=='toolchains' and record.get('version',{}).get('major')==1 and
         re.fullmatch(r'[A-Za-z0-9_.-]+\.json',name),'Missing CMake compiler record.')
    toolchains=json.loads((reply/name).read_bytes())['toolchains']
    compilers=[t['compiler'] for t in toolchains if t['language']=='CXX']
    need(len(compilers)==1,'CMake did not report a unique C++ compiler.')
    compiler=compilers[0]
    binary=Path(compiler.get('path','')).resolve()
    need(compiler.get('id')=='MSVC' and binary.is_file()
         and binary.name.lower()=='cl.exe' and binary.parent.name.lower()==PLATFORM
         and binary.is_relative_to(vs/'VC/Tools/MSVC'),
         'The C++ compiler must be x64 MSVC from the selected Build Tools 2026 installation.')
    version=compiler.get('version','')
    need(re.fullmatch(r'\d+\.\d+(?:\.\d+)*',version) and
         tuple(map(int,version.split('.')[:2]))>=(19,50),'Expected a v145 MSVC compiler, got '+version)
    projects={}
    for project in build.rglob('*.vcxproj'):
        if project.stem not in projects_expected: continue
        root=ET.parse(project)
        selected={(v.text or '').strip() for v in root.iterfind('.//{*}PlatformToolset')}
        configs={v.get('Include') for v in root.iterfind('.//{*}ProjectConfiguration')}
        need(selected=={TOOLSET} and 'Release|x64' in configs,
             'Unexpected toolset or platform in '+str(project))
        need(project.stem not in projects,'Duplicate target project '+project.stem)
        if projects_expected == PROJECTS:
            paths = [v.get('Include','').replace(chr(92),'/').lower()
                     for v in root.iterfind('.//{*}ClCompile') if v.get('Include')]
            need(all(any(('/'+path).endswith('/'+unit) for path in paths)
                     for unit in UNITS[project.stem]),'Missing wallet build units in '+project.stem)
            need(not any(path.endswith('dummywallet.cpp') for path in paths),
                 'Unexpected wallet-disabled unit.')
            definition_text=' '.join(root.getroot().itertext())
            need(not any(flag in definition_text for flag in ('VIRTUALCOIN_471_PRIVATE_BOOTSTRAP',
                 'VIRTUALCOIN_471_PAYMENTS_ENABLED')),'Unexpected private replay build flags.')
        projects[project.stem]=sha(project)
    need(set(projects)==set(projects_expected),'Missing MSBuild targets: '+', '.join(sorted(set(projects_expected)-projects.keys())))
    return dict(generator=GENERATOR,toolset=TOOLSET,platform=PLATFORM,triplet=TRIPLET,
                instance_verified=True,compiler_id=compiler['id'],compiler_version=version,
                compiler_sha256=sha(binary),cmake_version=index['cmake']['version']['string'],projects=projects)

def notices(source,prefix,out):
    # Include all available vcpkg copyright files. A manual distribution and
    # licence review is still required, including any bundled source notices.
    files=[source/'COPYING']
    files.extend(sorted((prefix/TRIPLET/'share').glob('*/copyright')))
    need(len(files)>1 and files[0].is_file(),'Missing native license texts. Check COPYING and the vcpkg share directory.')
    with (out/'NATIVE-NOTICES.txt').open('xb') as fp:
        for f in files:
            need(f.is_file() and not linked(f),'Expected ordinary license file.')
            label='VirtualCoin 4.71' if f.name=='COPYING' else f.parent.name
            fp.write(('===== '+label+' =====\n').encode())
            fp.write(f.read_text(encoding='utf-8-sig',errors='replace').encode('utf-8'))
            fp.write(b'\n\n')
    return sha(out/'NATIVE-NOTICES.txt')

class _GlobalStatus(ct.Structure):
    _fields_ = [('size', ct.c_uint32), ('load', ct.c_uint32),
                ('physical', ct.c_uint64), ('available', ct.c_uint64),
                ('others', ct.c_uint64 * 5)]


def available():
    status = _GlobalStatus()
    status.size = ct.sizeof(status)
    query = ct.WinDLL('kernel32.dll', use_last_error=True).GlobalMemoryStatusEx
    query.argtypes = [ct.POINTER(_GlobalStatus)]
    query.restype = ct.c_int32
    if not query(ct.byref(status)):
        return 0
    return status.available


def local(path,directory=True):
    path=Path(path)
    need(path.is_absolute() and not str(path).startswith(("//","\\\\")) and not linked(path)
         and path.resolve(strict=True)==path,"Expected a regular local build path.")
    need(path.is_dir() if directory else (path.is_file() and path.stat().st_nlink==1),
         "Unexpected build input or file type.")
    return path


def source_map(source):
    files={}
    seen=set()
    def error(exc):
        raise exc
    for base, dirs, names in os.walk(source,followlinks=False,onerror=error):
        for item in [*dirs,*names]:
            p=Path(base)/item
            name=portable(p.relative_to(source).as_posix())
            need(not linked(p) and name.casefold() not in seen,"Linked or colliding Windows source path.")
            seen.add(name.casefold())
            if item in names:
                need(p.is_file() and p.stat().st_nlink==1,"Invalid native source file.")
                files[name]=sha(p)
    need(len(files)==2856 and REQUIRED.issubset(files),"Incomplete Windows wallet source or resource set.")
    return files

def source_digest(source):
    return hashlib.sha256(pack(source_map(source))).hexdigest()


def tools():
    need(os.name=="nt" and sys.version_info[:2]==(3,12) and sys.maxsize>2**32
         and not ct.windll.shell32.IsUserAnAdmin(),"Use normal x64 PC1 Python 3.12.")
    raw=local(RECEIPT,False).read_bytes()
    need(hashlib.sha256(raw).hexdigest()==RECEIPT_SHA,"Unexpected PC1 compiler receipt.")
    original=json.loads(raw)
    vs=vs2026()
    cmake=vs/"Common7/IDE/CommonExtensions/Microsoft/CMake/CMake/bin/cmake.exe"
    vcpkg=vs/"VC/vcpkg"
    tc=vcpkg/"scripts/buildsystems/vcpkg.cmake"
    deps=local(OLD/"vcpkg_installed")
    for name in ("include","lib","share"):
        local(deps/TRIPLET/name)
    need((vcpkg/"vcpkg.exe").is_file() and sha(cmake)==original["cmake_sha256"]
         and sha(tc)==original["toolchain_sha256"],"PC1 build tools differ. Restore the verified MSVC setup.")
    version=cmake_version(cmake)
    need(configured(OLD,vs,cmake,PREVIOUS)==original["toolchain"],"Prior MSVC project evidence differs.")
    print("[PASS] PC1 CMake",version,"and",TOOLSET,"toolchain verified. Offline dependencies found.",flush=True)
    return vs,cmake,tc,deps,original


def environment(vs,cmake,tc,workers):
    blocked={"CL","_CL_","CFLAGS","CXXFLAGS","LDFLAGS","CC","CXX","LINK","_LINK_","INCLUDE","LIB","LIBPATH"}
    prefixes=("VC_R7_","VCPKG_","CMAKE_","MSBUILD","VSINSTALLDIR","VCINSTALLDIR","VCTOOLS","VISUALSTUDIOVERSION")
    env={k:v for k,v in os.environ.items() if not k.upper().startswith(prefixes) and k.upper() not in blocked}
    env.update(PATH=str(cmake.parent)+os.pathsep+env.get("PATH",""),
               VCPKG_ROOT=str(tc.parents[2]),VCPKG_VISUAL_STUDIO_PATH=str(vs),
               VCPKG_DISABLE_METRICS="1",VCPKG_MAX_CONCURRENCY=str(workers),
               CMAKE_BUILD_PARALLEL_LEVEL=str(workers),MSBUILDDISABLENODEREUSE="1",
               VIRTUALCOIN_GENBUILD_NO_GIT="1")
    return env


def configure(source,b,vs,cmake,tc,deps):
    return [str(cmake),"-S",str(source),"-B",str(b),"-G",GENERATOR,"-A",PLATFORM,"-T",TOOLSET,
            "-DCMAKE_GENERATOR_INSTANCE="+vs.as_posix(),"-DCMAKE_TOOLCHAIN_FILE="+tc.as_posix(),
            "-DVCPKG_INSTALLED_DIR="+deps.as_posix(),*["-D"+k+"="+v for k,v in FLAGS.items()]]


def audit(b,vs,cmake,tc,deps,original):
    proof=configured(b,vs,cmake)
    for k in ("generator","toolset","platform","triplet","compiler_id","compiler_sha256","compiler_version","cmake_version"):
        need(proof[k]==original["toolchain"][k],"Windows toolchain changed: "+k)
    cache=dict(re.findall(r"^([A-Za-z0-9_]+):[A-Z_]+=(.*)$",
        (b/"CMakeCache.txt").read_text(encoding="utf-8-sig"),re.M))
    for k in ("BUILD_DAEMON","BUILD_CLI","ENABLE_WALLET","BUILD_GUI","BUILD_TESTS",
              "VCPKG_MANIFEST_INSTALL","FETCHCONTENT_FULLY_DISCONNECTED","VCPKG_TARGET_TRIPLET"):
        need(cache.get(k)==FLAGS[k],"Unexpected cached option "+k)
    need(Path(cache["VCPKG_INSTALLED_DIR"]).resolve()==deps and Path(cache["CMAKE_TOOLCHAIN_FILE"]).resolve()==tc,
         "Unexpected vcpkg inputs in generated project.")
    need(sha(cmake)==original["cmake_sha256"] and sha(tc)==original["toolchain_sha256"],
         "CMake or vcpkg changed during build.")
    return proof


def diagnostic(log):
    # Never echo log lines, folder contents or local configuration values.
    text=log.read_bytes()[-1048576:].replace(b"\0",b"").decode("utf-8",errors="ignore")
    codes=sorted(set(re.findall(r"(?i)\berror\s+((?:C|LNK|MSB|RC|D|U)\d{4,5})\b",text)))
    if codes:
        return " ".join(codes[:8])
    if "CMake Error" in text:
        return "CMake configuration error"
    return "No standard error code detected"


def execute(args,work,env,stage):
    log=work/(stage+".log")
    print("[INFO] Windows x64",stage,"started.",flush=True)
    with log.open("xb") as out:
        with subprocess.Popen(args,cwd=work,env=env,stdin=subprocess.DEVNULL,stdout=out,stderr=subprocess.STDOUT) as proc:
            elapsed=0
            while True:
                try:
                    status=proc.wait(timeout=45)
                    break
                except subprocess.TimeoutExpired:
                    elapsed+=45
                    print("[INFO] Windows",stage,"active for",elapsed,"s",flush=True)
    if status:
        raise RuntimeError("Windows "+stage+" failed. "+diagnostic(log)+". Keep "+log.name+" local.")


def build(source:Path,work:Path,expected_sha256=None)->dict[str,Path]:
    """Source must be an independent, verified local copy. Return only the two unexecuted images."""
    source,work=local(source),local(work)
    base=local(ROOT)
    need(source.is_relative_to(base) and work.is_relative_to(base)
         and not source.is_relative_to(work) and not work.is_relative_to(source)
         and not any(work.iterdir()),"Use a fresh independent Windows staging folder.")
    vs,cmake,tc,deps,original=tools()
    want=source_map(source)
    before=hashlib.sha256(pack(want)).hexdigest()
    if expected_sha256 is not None:
        need(before==expected_sha256,"Windows input map differs from the approved common source.")
    gib=available()//(1024**3)
    workers=min(8,os.cpu_count() or 1,max(1,(gib-2)//2))
    env=environment(vs,cmake,tc,workers)
    b=work/"b"
    query=b/".cmake/api/v1/query"
    query.mkdir(parents=True)
    (query/"toolchains-v1").touch()
    print("[INFO] Wallet-enabled Windows daemon and CLI with up to",workers,"workers.",flush=True)
    execute(configure(source,b,vs,cmake,tc,deps),work,env,"configure")
    proof=audit(b,vs,cmake,tc,deps,original)
    count=pairs.verify(source,b,want)
    print("[PASS] Configured source matches all 2,856 file checksums. Verified CMake test hard links",count,flush=True)
    print("[PASS] MSVC",proof["compiler_version"],"x64 wallet projects verified.",flush=True)
    execute([str(cmake),"--build",str(b),"--config","Release","--parallel",str(workers),"--target",*TARGETS],
            work,env,"compile")
    print("[PASS] Windows build command returned success. Checking generated files.",flush=True)
    need(audit(b,vs,cmake,tc,deps,original)==proof and pairs.verify(source,b,want)==count,
         "Windows native projects or staged sources changed during compilation.")
    out=work/"bin"
    out.mkdir()
    images={}
    names={}
    for target in TARGETS:
        name=target+".exe"
        p=local(b/"bin"/"Release"/name,False)
        images[name]=dict(sha256=sha(p),imports=system_imports(p),size=p.stat().st_size)
        dest=out/name
        with p.open("rb") as src,dest.open("xb") as dst:
            shutil.copyfileobj(src,dst)
        need(sha(dest)==images[name]["sha256"],"Windows native image changed during copy.")
        names[name]=dest
    notice=notices(source,deps,out)
    report=dict(scope="VC471-PC1-WINDOWS-BUILD-R2",verified_test_pairs=count,source_sha256=before,images=images,
        toolchain=proof,cmake_sha256=sha(cmake),toolchain_sha256=sha(tc),notices_sha256=notice,
        dependency_install_requested=False,workers=workers,wallet_support=True,production_authorized=False)
    with (work/"windows-build.json").open("xb") as data:
        data.write(pack(report)+b"\n")
    print("[PASS] Windows x64 native images compiled. Runtime and checkpoint verification pending.",flush=True)
    return names
