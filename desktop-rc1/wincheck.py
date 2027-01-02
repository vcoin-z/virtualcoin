"""Read only the Step 12A receipt, inventory and packaged Windows review files."""
import hashlib
import json
import os
from pathlib import Path
import stat

RUN = "s12a-d7_5uv78"
RECEIPT = "8cf2e8ee4655b23737817a8f288693b5ca512ff7b733b445c59b48213bfa9983"
INVENTORY = "d58c8cd24bedce206441f3ca94bba346577dd5e228cac9a334c5bf794cf9dd81"
DESKTOP = "5c84473c6fbf0b277b93e1c076bdf611257be11e231404472b88e463a29771de"
PRIOR = "d0d770dd89ce6cf9eab82a14f08bc6d5e540da3c2fd145b388d609305462d71e"
NATIVE = "6af14800646b64fa9e120e8cb38cefc97e59a2049125d59a21582df71d3e7ff3"
DUMMY = "2c925bda0eed71563408a96deda0a04d7b3e3e85890fd00817d853ce31d1e09c"
APP = "VirtualCoin-Review"
PREFIX = "_internal/pc1/"
MIB = 1024**2


def _need(ok, reason):
    if not ok:
        raise RuntimeError("Step 12A Windows check failed. " + reason)


def _local(path):
    s = path.lstat()
    _need(not stat.S_ISLNK(s.st_mode) and not getattr(s,"st_file_attributes",0) & 1024
          and path.is_absolute() and path.resolve(strict=True) == path,
          "Unexpected link or redirected path.")
    return s


def _folder(path):
    _need(stat.S_ISDIR(_local(path).st_mode), "Expected an ordinary directory.")


def _verify(path, pin, label, *, json_limit=None):
    s = _local(path)
    _need(stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and
          s.st_size <= (json_limit or 512*MIB), "Unexpected file type, links or length in " + label + ".")
    flags = os.O_RDONLY | getattr(os,"O_BINARY",0) | getattr(os,"O_NOFOLLOW",0) | getattr(os,"O_NONBLOCK",0)
    h = hashlib.sha256()
    data = bytearray()
    with os.fdopen(os.open(path,flags),"rb") as fp:
        _need(os.path.samestat(s,os.fstat(fp.fileno())), "File changed before read.")
        for chunk in iter(lambda: fp.read(MIB), b""):
            _need(fp.tell() <= s.st_size, "File grew while reading.")
            h.update(chunk)
            if json_limit:
                data.extend(chunk)
        t = _local(path)
        _need(fp.tell() == t.st_size == s.st_size and os.path.samestat(s,t)
              and t.st_nlink == 1 and t.st_mtime_ns == s.st_mtime_ns,
              "File changed during read.")
    _need(h.hexdigest() == pin, label + " checksum differs.")
    if json_limit:
        return json.loads(data)


def _canon(data):
    return (json.dumps(data, sort_keys=True, separators=(",",":"), allow_nan=False)+"\n").encode("ascii")


def _check(root):
    run = root / RUN
    qt = run / "qt"
    package = qt / "dist" / APP
    for directory in (root, run, qt, qt/"dist", package):
        _folder(directory)
    receipt = _verify(run/"step12a.json", RECEIPT, "Receipt", json_limit=32768)
    inventory = _verify(qt/"review-files.json", INVENTORY, "Inventory", json_limit=8*MIB)
    review = receipt["review"]
    _need(receipt["scope"] == "VC471-STEP12A-OFFLINE-WINDOWS-REVIEW"
          and receipt["prior_sha256"] == PRIOR and receipt["native_probe_sha256"] == NATIVE
          and receipt["qt"] == "6.12.1" and receipt["gui_self_test"] is True
          and receipt["existing_wallet_used"] is False and receipt["production_authorized"] is False
          and receipt["desktop_sha256"] == inventory[APP+".exe"] == DESKTOP
          and receipt["inventory_sha256"] == INVENTORY, "Desktop receipt disagrees with the inventory.")
    _need(len(review) == 11 and review["version"] == "4.71" and review["height"] == 8
          and len(review["checkpoint_ids"]) == 9 and review["public_keys"] == 6
          and review["production_authorized"] is False and review["gui_mode"] == "review-only",
          "Unexpected review data.")
    assets = {
        "database.bin": DUMMY,
        "bootstrap.dat": review["bootstrap_sha256"],
        "virtualcoind.exe": review["windows_node_sha256"],
        "virtualcoin-cli.exe": review["windows_cli_sha256"],
        "review.json": hashlib.sha256(_canon(review)).hexdigest()
    }
    _need(assets == receipt["assets"] and all(inventory[PREFIX+k] == v for k,v in assets.items()),
          "Bundled data disagrees with the receipt.")
    # Names come from the filesystem. No paths from JSON are opened.
    seen = set()
    pending = [package]
    while pending:
        directory = pending.pop()
        _folder(directory)
        for path in directory.iterdir():
            if stat.S_ISDIR(_local(path).st_mode):
                pending.append(path)
                continue
            name = path.relative_to(package).as_posix()
            _need(name in inventory and name not in seen,"Unexpected package contents.")
            _verify(path, inventory[name], "Packaged file")
            seen.add(name)
    _need(seen == set(inventory), "One or more packaged files are missing.")
    return review


def check(root: Path) -> dict:
    """Check the fixed run under PC1's VC7Build and return the public review record."""
    try:
        review = _check(root)
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as exc:
        raise RuntimeError("Cannot verify Step 12A. Preserve the original " + RUN + " folder.") from None
    print("[PASS] Step 12A Windows receipt, full package inventory and checkpoint review verified.")
    return review
