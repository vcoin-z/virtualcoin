"""Local-only validation of the PC1 genesis and eight recorded successor blocks.

The isolated native proof reader and full node must also validate the result.
This module cannot access an RPC service, create blocks or write any files.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

GENESIS="842f63d32a5d81b244b70decac4e16f02c916d04d18be9ffe73e26b8b6b166f0"
MAGIC="cf077c45"
GENESIS_SHA="e3dbe3d3d0a937834247188aa24ceac9a526b27cf7ceacc00a8840dd525e9ac1"
# Copied from the user's eight Step 10 PASS lines. Production still on hold.
KNOWN=[GENESIS,
       "bc929e1e2479cedd77020bd4402fa9bf1e2a25f29c5c97bc9d9fc751e2310b16",
       "42acf3b13ed4d90da7f6edce7c6b144d0bf1780652007a080fe184228bd44da9",
       "7f3385727dd5e85d0cfa0132b1f0ca4b85ef891c5805979f4cd4726fd3a726a3",
       "2d7c0df2f67befb50ad5f2d1e0ce806c7905126a064751f73c8a63a3a3994eb1",
       "958534422ee0e8e7ae7c252dc3cb5fbacac78595c01ed7b0ecde6b59e1981043",
       "24e6fef35cda52e50e7c040519130f212f8c8d0aae214ead7c7976b622b8dde8",
       "b5b59d025f477115fb6a376c6259122d345107eebc61438663dcdfa6e06f2aa7",
       "efa9beea83f7797e684178f71cd79fc65708f880b067f013189f5eda96294f46"]
COIN = 100_000_000
LIMIT = 16384  # Step 10 accepted raw-block byte bound for this private candidate.
MAX_WEIGHT = 6_000_000
ZERO = "0" * 64
EXCLUDED_GENESIS = {
    ZERO,
    "bd1642d9e8c44039748389d1e03016c9216384344015183e750925a3ea1a3557",  # RC main
    "c19a1b559b1ea55d7c5ee23031c6a06fb917c641ae896587f42a1847bf2a2e8b",  # H50
    "7accb21d973d4111ae3247ada4f20b7812451f0e49e6b2dd29609f53a7433d2f",  # test
}
REGTEST_TREASURY = (
    "51401b913b4430fb3f404807257d4ea0322ce1630ec1625caceeea986ad0202ecdd9"
    "30efb39104225b417bf48a2482091d9411b75c2576205bf69cbd09d4bdbe8643"
)
# Reject the direct OP_TRUE script through the template filter, and its two
# common script-hash wrappers explicitly. Owners still need independent review.
EXCLUDED_SCRIPTS = {REGTEST_TREASURY, "0020" + hashlib.sha256(b"Q").hexdigest(),
                    "5140" + hashlib.sha512(b"Q").hexdigest()}
RAW_NAMES = [f"{i:02}.raw" for i in range(9)]
NAMES = {*RAW_NAMES, "bootstrap.dat", "manifest.json"}


class Invalid(ValueError):
    """Errors contain a fixed description only, never local paths or RPC data."""


def require(ok, reason):
    if not ok:
        raise Invalid(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def hash256(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def digest(value):
    require(type(value) is str and re.fullmatch("[0-9a-f]{64}", value) and value != ZERO,
            "Expected a nonzero lowercase 32-byte digest")
    return value


def pins(genesis, magic, payout_script, reward_vc, consensus_sha256):
    require(digest(genesis) == GENESIS and genesis not in EXCLUDED_GENESIS, "Genesis is excluded")
    require(type(magic) is str and magic == MAGIC and re.fullmatch("[0-9a-f]{8}", magic)
            and magic not in {"00000000", "faee9cb5", "fa714951", "a9f6d3b8", "d7b4e9c3"},
            "Expected reviewed main network magic in wire order")
    require(type(payout_script) is str and re.fullmatch(
            r"5140[0-9a-f]{128}", payout_script)
            and int(payout_script[4:], 16) and payout_script not in EXCLUDED_SCRIPTS,
            "Invalid approved payout script")
    require(type(reward_vc) is int and reward_vc == 19, "Expected exactly 19 VC")
    return dict(schema=1, chain="main", genesis=genesis, magic=magic,
                payout_script=payout_script, reward_vc=reward_vc,
                consensus_sha256=digest(consensus_sha256))


class Reader:
    def __init__(self, data):
        self.data, self.pos = data, 0

    def take(self, count):
        start = self.pos
        self.pos += count
        require(self.pos <= len(self.data), "Truncated block")
        return self.data[start:self.pos]

    def uint(self, size):
        return int.from_bytes(self.take(size), "little")

    def compact(self):
        prefix = self.uint(1)
        if prefix < 253:
            return prefix
        n = self.uint(1 << (prefix - 252))
        require(n >= (253, 65536, 2**32)[prefix - 253], "Noncanonical CompactSize")
        return n


def inspect_block(raw, height, previous, policy):
    """Recompute the block ID, single-transaction Merkle root and payout from bytes."""
    require(type(height) is int and 0 <= height <= 8, "Height outside checkpoint range")
    require(type(raw) is bytes and 80 < len(raw) <= LIMIT, "Block size outside bounds")
    require(type(policy) is dict and type(policy.get("schema")) is int and
            all(k in policy for k in ("genesis", "magic", "payout_script", "reward_vc", "consensus_sha256"))
            and policy == pins(policy["genesis"], policy["magic"], policy["payout_script"],
                               policy["reward_vc"], policy["consensus_sha256"]),
            "Unexpected checkpoint policy")
    require(len(KNOWN) == 9 and KNOWN[0] == GENESIS and
            previous == (KNOWN[height - 1] if height else ZERO), "Unexpected predecessor pin")
    r = Reader(raw)
    head = r.take(80)
    require(not (int.from_bytes(head[:4], "little") & 0x100), "Unexpected AuxPoW header")
    require(head[4:36][::-1].hex() == previous, "Incorrect predecessor")
    if height:
        require(int.from_bytes(head[72:76], "little") == 0x1e036ab8, "Unexpected startup target")
    else:
        require(sha(raw) == GENESIS_SHA, "Genesis bytes differ")
    require(r.compact() == 1, "Expected exactly one transaction")
    version = r.take(4)
    witness = raw[r.pos:r.pos + 1] == b"\0"
    if witness:
        require(height > 0 and r.take(2) == b"\0\x01", "Invalid witness marker")
    body_start = r.pos
    require(r.compact() == 1 and r.take(36) == bytes(32) + b"\xff" * 4,
            "Expected one coinbase input")
    script_sig = r.take(r.compact())
    require(2 <= len(script_sig) <= 106
            and (not height or script_sig[0] == 0x50 + height), "Unexpected coinbase height or length")
    r.take(4)  # sequence
    n = r.compact()
    require(1 <= n <= len(raw) // 9 and (height or n == 1), "Unexpected output count")
    paid = 0
    commitment = None
    expected = bytes.fromhex(policy["payout_script"])
    for _ in range(n):
        atoms = r.uint(8)
        script = r.take(r.compact())
        if height and script == expected:
            require(policy["reward_vc"] == 19 and atoms == 19 * COIN, "Incorrect coinbase value")
            paid += 1
        else:
            require(atoms == 0 and script.startswith(b"\x6a"), "Unexpected coinbase destination")
            if len(script) >= 38 and script.startswith(bytes.fromhex("6a24aa21a9ed")):
                commitment = script[6:38]
    require(paid == int(height != 0), "Missing or duplicated payout")
    body = raw[body_start:r.pos]
    if witness:
        require(r.compact() == 1 and r.compact() == 32
                and hash256(bytes(32) + r.take(32)) == commitment, "Witness commitment mismatch")
    else:
        require(commitment is None, "Missing coinbase witness")
    stripped = version + body + r.take(4)
    require(r.pos == len(raw) and len(raw) + 3 * (81 + len(stripped)) <= MAX_WEIGHT,
            "Noncanonical block length or weight")
    require(hash256(stripped) == head[36:68], "Coinbase Merkle root mismatch")
    actual = hash256(head)[::-1].hex()
    require(actual == KNOWN[height], "Recorded PC1 ID mismatch at height " + str(height))
    return actual


def assemble(blocks, policy):
    require(type(blocks) in (list, tuple) and len(blocks) == 9, "Expected heights 0 through 8")
    times = []
    previous, records, frames, ids = ZERO, [], [], []
    magic = bytes.fromhex(MAGIC)
    for i, raw in enumerate(blocks):
        block_id = inspect_block(raw, i, previous, policy)
        require(block_id not in ids, "Duplicate block ID")
        timestamp = int.from_bytes(raw[68:72], "little")
        # Native CBlockIndex::GetMedianTimePast selects the upper median of up to
        # 11 predecessors. The live node checks its own clock during validation.
        if times:
            require(timestamp > sorted(times)[len(times) // 2], "Timestamp fails median time past")
        times.append(timestamp)
        if i == 0:
            require(block_id == policy["genesis"] == GENESIS and sha(raw)==GENESIS_SHA, "Genesis pin mismatch")
        else:
            frames.append(magic + len(raw).to_bytes(4, "little") + raw)
        records.append(dict(height=i, hash=block_id, previous=previous, file=RAW_NAMES[i],
                            bytes=len(raw), sha256=sha(raw)))
        previous = block_id
        ids.append(block_id)
    bootstrap = b"".join(frames)
    manifest = dict(policy, blocks=records, bootstrap=dict(file="bootstrap.dat",
                    bytes=len(bootstrap), sha256=sha(bootstrap)))
    canonical = (json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
    return ids, bootstrap, canonical


def local_volume(path):
    # Check before traversing the path. Reject UNC, mapped shares and remote mounts.
    if os.name == "nt":
        import ctypes
        require(re.fullmatch("[A-Za-z]:", path.drive) and
                ctypes.windll.kernel32.GetDriveTypeW(path.anchor) in (2, 3, 6),
                "Use a local drive")
    elif sys.platform.startswith("linux"):
        best, fstype = -1, None
        with open("/proc/self/mountinfo", "rb") as mounts:
            for row in mounts:
                fields, props = row.split(b" - ", 1)
                point = re.sub(rb"\\([0-7]{3})", lambda m: bytes([int(m[1], 8)]), fields.split()[4])
                mount = Path(os.fsdecode(point))
                if len(point) >= best and (path == mount or mount in path.parents):
                    best, fstype = len(point), props.split()[0]
        require(fstype in {b"ext2", b"ext3", b"ext4", b"tmpfs", b"xfs", b"btrfs",
                           b"zfs", b"overlay", b"f2fs", b"vfat", b"exfat", b"ntfs3",
                           b"ramfs", b"bcachefs"}, "Use a supported local filesystem")
    elif sys.platform == "darwin":
        require(os.statvfs(path).f_flag & 0x1000, "Use a local volume")  # MNT_LOCAL
    else:
        raise Invalid("Local volume detection unavailable on this system")


def local(path, directory):
    path = Path(path)
    require(path.is_absolute() and path.anchor not in ("//", "") and ".." not in path.parts
            and not str(path).startswith(("//", "\\\\")), "Expected absolute local path")
    local_volume(path)
    for part in (*reversed(path.parents), path):
        info = part.lstat()
        require(not stat.S_ISLNK(info.st_mode)
                and not getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT,
                "Linked path rejected")
    require(stat.S_ISDIR(info.st_mode) if directory else
            stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "Unexpected filesystem object")
    return path


def read_bounded(path, limit):
    path = local(path, False)
    before = path.lstat()
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                 | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
    with os.fdopen(fd, "rb") as stream:
        opened = os.fstat(fd)
        require(stat.S_ISREG(opened.st_mode) and opened.st_nlink == 1
                and os.path.samestat(before, opened), "Unexpected file or link")
        data = stream.read(limit + 1)
        require(len(data) == opened.st_size and os.path.samestat(opened, path.lstat()),
                "Fixture changed while reading")
    require(0 < len(data) <= limit, "Fixture file size outside bounds")
    return data


def validate_bundle(folder: Path, expected_manifest_digest: str) -> list[str]:
    """Validate a strict fixture against an independent SHA-256. Return IDs in height order."""
    try:
        digest(expected_manifest_digest)
        folder = local(folder, True)
        require({p.name for p in folder.iterdir()} == NAMES, "Unexpected fixture inventory")
        data = read_bounded(folder / "manifest.json", 8192)
        require(sha(data) == expected_manifest_digest, "Manifest digest mismatch")
        manifest = json.loads(data)
        policy = pins(*(manifest[key] for key in
                        ("genesis", "magic", "payout_script", "reward_vc", "consensus_sha256")))
        blocks = [read_bounded(folder / name, LIMIT) for name in RAW_NAMES]
        ids, frames, canonical = assemble(blocks, policy)
        require(canonical == data, "Manifest does not exactly describe this fixture")
        require(read_bounded(folder / "bootstrap.dat", len(frames)) == frames,
                "Bootstrap bytes differ")
        return ids
    except Invalid:
        raise
    except (OSError, ValueError, TypeError, KeyError, RecursionError, IndexError):
        raise Invalid("Cannot read a valid local fixture") from None
