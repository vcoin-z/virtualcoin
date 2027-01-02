"""Trusted combined build transport. Stage only digest-checked helpers in a new Ubuntu directory."""
from pathlib import Path
import hashlib, sys, subprocess, tempfile, os, stat, pwd, platform, resource
BOOT = ("import sys,hashlib;path=sys.argv.pop(1);pin=sys.argv.pop(1);"
        "source=open(path,'rb').read(262145);"
        "hashlib.sha256(source).hexdigest()==pin or sys.exit('[STOP] Helper checksum differs.');"
        "exec(compile(source,'runner.py','exec'))")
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
    "windows_entry.py": "4551b88abca92584993298cfaf903d9cc4e1a7f3b77364dce47c1d5c77b52d87",
    "windows12a.json": "8cf2e8ee4655b23737817a8f288693b5ca512ff7b733b445c59b48213bfa9983"
}
def require(valid):
    if not valid:
        raise ValueError("Invalid transport")


def verified(file,pin):
    s=file.lstat()
    require(stat.S_ISREG(s.st_mode) and 0<s.st_size<=(64*1024**2 if file.name=="runtime.zip" else 262144))
    fd=os.open(file, os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW)
    with os.fdopen(fd,"rb") as f:
        require(os.path.samestat(s,os.fstat(fd)))
        data=f.read(s.st_size+1)
    require(len(data)==s.st_size and hashlib.sha256(data).hexdigest()==pin)
    return data


def namespace(name):
    return os.readlink("/proc/self/ns/"+name)


def invoke(kit,home,runner,python):
    with tempfile.TemporaryDirectory(dir=home,prefix="VC471-FinalBuildTools-") as folder:
        tmp=Path(folder)
        with (tmp/"runner.py").open("xb") as file:
            file.write(runner)
        for name,pin in PINS.items():
            data=verified(kit/name,pin)
            with (tmp/name).open("xb") as file:
                file.write(data)
        env={"LC_ALL":"C","PATH":"/usr/sbin:/usr/bin:/sbin:/bin","HOME":str(tmp),"TMPDIR":str(tmp)}
        args=["/usr/bin/unshare","--user","--map-root-user","--net","--",python,
              "-I","-B","-S","-u","-c",BOOT,str(tmp/"runner.py"),hashlib.sha256(runner).hexdigest(),
              "--worker",namespace("net"),namespace("user"),str(os.getuid()),str(os.getgid()),str(home)]
        result=subprocess.run(args,cwd=tmp,env=env)
        if result.returncode!=30:
            return 1
        require(kit.name=="kit" and kit.parent.name.startswith("vcfinal-"))
        for name,limit in (("preview.png",8*1024**2),("VirtualCoin-4.71-Linux-x64.tar.gz",768*1024**2),("linux-mega.json",262144)):
            data=tmp/name
            st=data.lstat()
            require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and 0<st.st_size<=limit)
            raw=data.read_bytes()
            require(len(raw)==st.st_size)
            dest=kit.parent/name
            with dest.open("xb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            require(dest.read_bytes()==raw)
        print("[HANDOFF]",hashlib.sha256(raw).hexdigest(),flush=True)
        return 30


def guest(kit,args):
    mode,net,user,uid,gid,origin=args
    home=Path(origin)
    require(mode=="--worker" and kit==Path.cwd() and kit.parent==home and kit.name.startswith("VC471-FinalBuildTools-")
            and kit.stat().st_uid==os.geteuid() and stat.S_IMODE(kit.stat().st_mode)==0o700)
    for name,pin in PINS.items():
        verified(kit/name,pin)
    sys.path.insert(0,str(kit))
    import localnet as history, review, linux_stage as workflow, fixture
    try:
        history.inside_network(net,user,uid,gid)
        history.loopback(True)
        print("[PASS] Only isolated loopback is available to the Linux build and node.")
        result=workflow.run(home)
        history.loopback()
        return result
    except (review.Stop,fixture.Invalid,RuntimeError) as exc:
        print("[STOP]",exc,flush=True)
        return 1
    except subprocess.TimeoutExpired:
        print("[STOP] Local process timed out. Preserve the profile. Do not start another instance.")
        return 1
    except Exception as exc:
        tb=exc.__traceback__
        where="worker"
        while tb:
            n=Path(tb.tb_frame.f_code.co_filename).name
            if n in PINS:
                where=n+" line "+str(tb.tb_lineno)
            tb=tb.tb_next
        print("[STOP] "+type(exc).__name__+" in "+where+". Preserve all folders.")
        return 1


def main():
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    require(sys.platform=="linux" and sys.version_info[:2]==(3,10) and sys.flags.isolated
            and sys.dont_write_bytecode and sys.flags.no_site and isinstance(globals().get("source"),bytes))
    kit=Path(path).parent
    if sys.argv[1:]:
        return guest(kit,sys.argv[1:])
    require("microsoft" in platform.release().lower() and platform.machine()=="x86_64"
            and os.getuid()==os.geteuid()>0 and os.getgid()==os.getegid()>0)
    home=Path(pwd.getpwuid(os.getuid()).pw_dir)
    require(home.parent==Path("/home") and home.resolve(strict=True)==home and home.stat().st_uid==os.getuid()
            and not home.stat().st_mode&0o022)
    fs=subprocess.run(["/usr/bin/findmnt","--noheadings","--output","FSTYPE","--target",str(home)],
                      capture_output=True,stdin=subprocess.DEVNULL,timeout=15)
    require(fs.returncode==0 and fs.stdout.strip()==b"ext4")
    return invoke(kit,home,source,"/usr/bin/python3")


if __name__=="__main__":
    try:
        sys.exit(main())
    except (Exception,KeyboardInterrupt):
        print("[STOP] combined build interrupted or software checks incomplete. Keep all files. Do not mine again.")
        sys.exit(1)
