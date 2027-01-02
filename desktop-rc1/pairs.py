"""Audit CMake's exact Windows test links. No file is moved, deleted or modified."""
import hashlib, os, stat
from pathlib import Path

def require(cond, msg):
    if not cond:
        raise RuntimeError(msg)

def eligible(name):
    return name.startswith("test/functional/") or name=="test/fuzz/test_runner.py"

def plain_dir(p):
    info=p.lstat()
    require(stat.S_ISDIR(info.st_mode) and not getattr(info,"st_file_attributes",0)&0x400,
            "Source or build directory is a link or reparse point.")

def root(p):
    plain_dir(p)
    require(p.is_absolute() and p.resolve(strict=True)==p, "Unexpected build root.")

def ordinary(p):
    info=p.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_ino and
            not getattr(info,"st_file_attributes",0)&0x400, "Invalid source or test file type.")
    return info

def unchanged(a,b):
    return os.path.samestat(a,b) and a.st_nlink==b.st_nlink and a.st_size==b.st_size and a.st_mtime_ns==b.st_mtime_ns

def digest(path,info):
    require(info.st_size<=128*1024**2,"Oversized build input.")
    flags=os.O_RDONLY | getattr(os,"O_BINARY",0) | getattr(os,"O_NOFOLLOW",0) | getattr(os,"O_NONBLOCK",0)
    with os.fdopen(os.open(path,flags),"rb") as f:
        require(unchanged(info,os.fstat(f.fileno())),"Input identity changed on open.")
        state=hashlib.sha256()
        for chunk in iter(lambda:f.read(1024*1024),b""):
            state.update(chunk)
        require(unchanged(info,os.fstat(f.fileno())),"Input changed on read.")
    require(unchanged(info,ordinary(path)),"File was replaced during verification.")
    return state.hexdigest()

def verify(source:Path,builddir:Path,want:dict)->int:
    """Verify every file, not just the ones for which CMake created a second name."""
    root(source)
    root(builddir)
    require(not source.is_relative_to(builddir) and not builddir.is_relative_to(source),
            "Source and build roots overlap.")
    allowed_dirs={str(parent.as_posix()) for n in want for parent in Path(n).parents}
    seen=set()
    count=0
    def fail(e): raise e
    for folder,dirs,files in os.walk(source,onerror=fail,followlinks=False):
        base=Path(folder)
        for item in dirs:
            sub=base/item
            plain_dir(sub)
            require(sub.relative_to(source).as_posix() in allowed_dirs,"Unexpected source subdirectory.")
        for item in files:
            path=base/item
            name=path.relative_to(source).as_posix()
            require(name in want and name not in seen,"Unexpected or duplicate compiler input.")
            seen.add(name)
            s=ordinary(path)
            if s.st_nlink!=1:
                require(eligible(name),"Unexpected hard link outside the CMake test scripts.")
                require(s.st_nlink==2,"Expected exactly two names for a generated test link.")
                other=builddir/name
                parent=builddir
                for part in other.relative_to(builddir).parts[:-1]:
                    parent=parent/part
                    plain_dir(parent)
                require(other.resolve(strict=True)==other,"Unexpected generated test path.")
                linked=ordinary(other)
                require(unchanged(s,linked),"Test script alias points to a different file.")
                require(digest(other,linked)==want[name],"Generated test script checksum mismatch.")
                count+=1
            require(digest(path,s)==want[name],"Compiler input checksum mismatch.")
    require(seen==set(want),"Missing source after CMake.")
    return count
