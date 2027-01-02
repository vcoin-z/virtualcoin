"""Optional manual snapshot refresh for a future separate, trusted VirtualCoin node.

This is never invoked by the build. Keep this tool and the node off the public
web host. Use an independently verified 4.71 virtualcoin-cli, an already
synchronized full main-chain node with loopback RPC, and a non-wallet node
profile. The local CLI uses its usual cookie. Never supply credentials to
this program. Fetch no CLI or snapshot from the web. Keep the original
data.json and its independently saved SHA-256 from the build receipt.

Example for a trusted Linux operator, substituting actual absolute local paths,
the node's local RPC port and the recorded 64-character digest:

  python3 -IBS /opt/vc/refresh_explorer.py --cli /opt/vc/virtualcoin-cli \
    --datadir /srv/vc/node --port 28754 --base /srv/vc/records/base/data.json \
    --sha256 RECORD_DIGEST --out /srv/vc/records/new-001

Only public getblockcount, getblockhash and getblock (verbosity 2) are read.
No node is started. Check the printed height, tip and digests independently.
The new directory contains data.js and data.json. Keep the new SHA-256 of
data.json for the next run. Copy only data.js into a NEW staging copy of the
seven-file static explorer. Test it locally before any separate publication.
The JSON is also usable via Open snapshot. Neither file auto-syncs.

At most 128 new blocks per run, 16 MiB per snapshot, 16,384 blocks total.
Rerun with the last verified output as base and a fresh destination to catch
up. For a reorg start from an earlier verified common base, down to the original
height-8 snapshot if necessary. Never edit a base to force a match. Discard
incomplete output if interrupted and choose a new destination.

Reward for each block means net new VC credited, i.e. coinbase outputs minus
transfer fees. The coinbase transaction shows gross outputs including fees.
No scripts, addresses, raw transactions or node metadata are published. The
header, Merkle and amount checks do not replace trusted full-node validation.
This bounded early-chain exporter stops on unsupported rules or ambiguous data.
"""
import argparse
from decimal import Decimal
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys
from threading import Timer
import time

# Generated from fixture.KNOWN so the operator needs no additional Python modules.
KNOWN = (
    "842f63d32a5d81b244b70decac4e16f02c916d04d18be9ffe73e26b8b6b166f0",
    "bc929e1e2479cedd77020bd4402fa9bf1e2a25f29c5c97bc9d9fc751e2310b16",
    "42acf3b13ed4d90da7f6edce7c6b144d0bf1780652007a080fe184228bd44da9",
    "7f3385727dd5e85d0cfa0132b1f0ca4b85ef891c5805979f4cd4726fd3a726a3",
    "2d7c0df2f67befb50ad5f2d1e0ce806c7905126a064751f73c8a63a3a3994eb1",
    "958534422ee0e8e7ae7c252dc3cb5fbacac78595c01ed7b0ecde6b59e1981043",
    "24e6fef35cda52e50e7c040519130f212f8c8d0aae214ead7c7976b622b8dde8",
    "b5b59d025f477115fb6a376c6259122d345107eebc61438663dcdfa6e06f2aa7",
    "efa9beea83f7797e684178f71cd79fc65708f880b067f013189f5eda96294f46",
)
ZERO = "0" * 64
COIN = 100_000_000
MAX_ATOMS = 221_000_000 * COIN
MAX_SIZE = 16 * 1024**2
MAX_BLOCKS = 16_384
BATCH = 128


class Stop(Exception):
    pass


def need(ok, message="Unexpected or unsupported public data."):
    if not ok:
        raise Stop(message)


def digest(b):
    return hashlib.sha256(b).hexdigest()


def double(b):
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def hexstr(s, length=64):
    need(type(s) is str and len(s) == length and re.fullmatch("[a-f0-9]+", s))
    return s


def integer(n, low=0, high=0xffffffff):
    need(type(n) is int and low <= n <= high)
    return n


def amount(n):
    # RPC decimal tokens are parsed directly, never through binary floats.
    need(type(n) in (int, Decimal))
    x = Decimal(n)
    need(x.is_finite() and -8 <= x.as_tuple().exponent <= 8 and
         len(x.as_tuple().digits) <= 17 and 0 <= x <= 221_000_000)
    return int(x * COIN)


def vc(atoms):
    integer(atoms, 0, MAX_ATOMS)
    return f"{atoms // COIN}.{atoms % COIN:08d}"


def read_vc(s):
    need(type(s) is str and re.fullmatch(r"(0|[1-9][0-9]{0,8})\.[0-9]{8}", s))
    return amount(Decimal(s))


def pairs(items):
    d = dict(items)
    need(len(d) == len(items), "Duplicate JSON field.")
    return d


def parse(raw):
    def number(s):
        need(len(s) <= 40)
        return Decimal(s)

    def invalid(_):
        raise Stop("Invalid JSON number.")

    return json.loads(raw.decode("utf-8"), parse_float=number, parse_constant=invalid,
                      object_pairs_hook=pairs)


def pack(obj):
    return json.dumps(obj, ensure_ascii=True, separators=(",", ":"), sort_keys=True,
                      allow_nan=False).encode("ascii")


def path(value, directory=False, new=False):
    p = Path(value)
    need(p.is_absolute() and not str(p).startswith(("//", "\\\\")) and ".." not in p.parts,
         "Use absolute local paths.")
    check = p.parent if new else p
    info = check.lstat()
    need(check.resolve(strict=True) == check and
         not getattr(info, "st_file_attributes", 0) & 1024 and
         (stat.S_ISDIR(info.st_mode) if directory or new else stat.S_ISREG(info.st_mode)),
         "Expected an ordinary local path.")
    if new:
        need(not os.path.lexists(p), "Output must be a new directory.")
    return p


class LocalCLI:
    def __init__(self, cli, datadir, port):
        self.cli = path(cli)
        self.datadir = path(datadir, directory=True)
        need(self.cli.name == ("virtualcoin-cli.exe" if os.name == "nt" else "virtualcoin-cli")
             and os.access(self.cli, os.X_OK), "Use the trusted local VirtualCoin CLI.")
        self.argv = [str(self.cli), "-chain=main", "-noconf", "-datadir="+str(self.datadir),
                     "-rpcconnect=127.0.0.1", "-rpcport="+str(integer(port, 1, 65535)),
                     "-rpcclienttimeout=15"]
        self.left = 96 * 1024**2
        self.end = time.monotonic() + 300
        self.identity = self.check()

    def check(self):
        s = self.cli.lstat()
        need(stat.S_ISREG(s.st_mode))
        return s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns

    def call(self, *args):
        if args[0] == "getblock":
            need(len(args) == 3 and args[2] == 2)
            hexstr(args[1])
            limit = 24 * 1024**2
        elif args[0] == "getblockhash":
            need(len(args) == 2)
            integer(args[1], 0, MAX_BLOCKS-1)
            limit = 256
        else:
            need(args == ("getblockcount",))
            limit = 256
        timeout = min(20, self.end - time.monotonic())
        need(timeout > 0 and self.identity == self.check(), "Time limit or changed CLI.")
        env = dict(PATH=os.defpath, LANG="C", LC_ALL="C")
        if os.name == "nt":
            env.update(SystemRoot=os.environ["SystemRoot"])
        with subprocess.Popen(self.argv + list(map(str, args)), shell=False,
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, cwd=self.cli.parent, env=env) as proc:
            timer = Timer(timeout, proc.kill)
            timer.start()
            try:
                raw = proc.stdout.read(min(limit, self.left)+1)
                self.left -= len(raw)
                need(len(raw) <= limit and self.left >= 0, "Local CLI response limit exceeded.")
                need(proc.wait(timeout=timeout) == 0, "Local CLI read failed or timed out.")
            finally:
                timer.cancel()
                if proc.poll() is None:
                    proc.kill()
        if args[0] == "getblockhash":
            return hexstr(raw.decode("ascii").strip())
        return parse(raw)


def root(ids):
    layer = [bytes.fromhex(txid)[::-1] for txid in ids]
    need(layer)
    while len(layer) > 1:
        if len(layer) % 2:
            layer.append(layer[-1])
        layer = [double(layer[i]+layer[i+1]) for i in range(0, len(layer), 2)]
    return layer[0]


def reward_cap(h):
    # Sanity bounds for the early snapshot range, in atoms. At a settlement
    # height the coinbase can include up to 60 participation budgets.
    need(0<=h<MAX_BLOCKS and MAX_BLOCKS<=50000)
    if h==0: return 0
    return 19*COIN+(4006825000 if h==50 else 0)+(60*COIN if h%60==0 else 0)

def verify(block, h, parent, outputs):
    """Validate the exact allowlisted snapshot schema before copying any data."""
    need(type(block) is dict and set(block) == {
        "hash", "height", "reward", "merkle", "bits", "version", "nonce", "time", "txs", "size"})
    need(integer(block["height"]) == h and type(block["txs"]) is list and block["txs"])
    size = integer(block["size"], 81, 6_000_000)
    ids, total_size, sums = [], 0, []
    for i, tx in enumerate(block["txs"]):
        need(type(tx) is dict and set(tx) == {"txid", "size", "coinbase", "outputs"}
             and tx["coinbase"] is (i == 0) and type(tx["outputs"]) is list and tx["outputs"])
        tid = hexstr(tx["txid"])
        need(tid not in outputs, "Duplicate transaction.")
        ids.append(tid)
        total_size += integer(tx["size"], 1, size)
        values = []
        for item in tx["outputs"]:
            need(type(item) is dict and set(item) == {"value"})
            values.append(read_vc(item["value"]))
        outputs[tid] = values
        sums.append(integer(sum(values), 0, MAX_ATOMS))
    need(total_size + 81 <= size)
    reward = read_vc(block["reward"])
    need(reward <= min(sums[0], reward_cap(h)) and (len(ids) > 1 or reward == sums[0]),
         "Unexpected reward.")
    if h < 9:
        need(block["hash"] == KNOWN[h] and len(ids) == 1 and reward == (19*COIN if h else 0),
             "Base checkpoint mismatch.")
    merkle = root(ids)
    need(merkle[::-1].hex() == hexstr(block["merkle"]), "Merkle mismatch.")
    header = struct.pack("<i32s32sIII", integer(block["version"], -2**31, 2**31-1),
                         bytes.fromhex(parent)[::-1], merkle, integer(block["time"]),
                         int(hexstr(block["bits"], 8), 16), integer(block["nonce"]))
    need(double(header)[::-1].hex() == hexstr(block["hash"]), "Header or parent mismatch.")


def load(base, pin):
    p = path(base)
    need(p.name == "data.json" and 0 < p.stat().st_size <= MAX_SIZE, "Expected a bounded data.json.")
    with p.open("rb") as stream:
        raw = stream.read(MAX_SIZE+1)
    need(len(raw) <= MAX_SIZE and digest(raw) == hexstr(pin.lower()), "Base SHA-256 mismatch.")
    data = parse(raw)
    need(type(data) is dict and set(data) == {"schema", "mode", "blocks"} and
         integer(data["schema"]) == 1 and data["mode"] == "snapshot" and
         type(data["blocks"]) is list and 9 <= len(data["blocks"]) <= MAX_BLOCKS and
         pack(data)+b"\n" == raw, "Expected the exact generated public data.json.")
    outputs, parent = {}, ZERO
    for h, b in enumerate(data["blocks"]):
        verify(b, h, parent, outputs)
        parent = b["hash"]
    return data, outputs, len(raw)


def convert(b, h, bid, parent, outputs, spent):
    need(type(b) is dict and b["hash"] == bid and integer(b["height"]) == h
         and b["previousblockhash"] == parent and integer(b["confirmations"], 1) > 0
         and type(b["tx"]) is list and integer(b["nTx"], 1) == len(b["tx"]),
         "Node returned an unexpected block or parent.")
    txs, local, fees = [], {}, 0
    for i, t in enumerate(b["tx"]):
        tid, ins, outs = hexstr(t["txid"]), t["vin"], t["vout"]
        need(type(ins) is list and ins and type(outs) is list and outs and
             tid not in outputs and tid not in local)
        values = []
        for n, out in enumerate(outs):
            need(integer(out["n"]) == n)
            values.append(amount(out["value"]))
        total = integer(sum(values), 0, MAX_ATOMS)
        if i == 0:
            need(len(ins) == 1 and type(ins[0].get("coinbase")) is str and
                 ins[0]["coinbase"] and "txid" not in ins[0] and "vout" not in ins[0]
                 and "fee" not in t, "Expected the first transaction to be coinbase.")
            gross = total
        else:
            incoming = 0
            for vin in ins:
                need("coinbase" not in vin, "Multiple coinbase transactions.")
                ref, index = hexstr(vin["txid"]), integer(vin["vout"])
                source = local.get(ref, outputs.get(ref))
                need(source and index < len(source) and (ref,index) not in spent,
                     "Missing or repeated output reference.")
                spent.add((ref,index))
                incoming += source[index]
            fee = integer(incoming - total, 0, MAX_ATOMS)
            need(incoming <= MAX_ATOMS and ("fee" not in t or amount(t["fee"]) == fee),
                 "Fee and referenced amounts disagree.")
            fees += fee
        local[tid] = values
        txs.append(dict(txid=tid, size=t["size"], coinbase=i == 0,
                        outputs=[{"value":vc(v)} for v in values]))
    need(0 <= gross - fees <= reward_cap(h), "Unsupported net coinbase amount.")
    block = dict(height=h, hash=bid, merkle=b["merkleroot"], bits=b["bits"], version=b["version"],
                 nonce=b["nonce"], time=b["time"], reward=vc(gross-fees), size=b["size"], txs=txs)
    verify(block, h, parent, outputs)
    return block


def refresh(call, base, pin, dest):
    dest = path(dest, new=True)
    data, outputs, used = load(base, pin)
    blocks = data["blocks"]
    start = len(blocks)
    height = integer(call("getblockcount"), 8, MAX_BLOCKS-1)
    need(height >= start, "No newer height in the supported range.")
    tip = hexstr(call("getblockhash", height))
    for i, known in enumerate(KNOWN):
        need(call("getblockhash", i) == known, "Node checkpoint mismatch.")
    need(call("getblockhash", start-1) == blocks[-1]["hash"],
         "Base no longer on this chain. Use an earlier verified snapshot.")
    spent = set()
    for h in range(start, min(height+1, start+BATCH)):
        bid = hexstr(call("getblockhash", h))
        block = convert(call("getblock", bid, 2), h, bid, blocks[-1]["hash"], outputs, spent)
        used += 1 + len(pack(block))
        need(used <= MAX_SIZE, "Snapshot too large for the static viewer.")
        blocks.append(block)
    final = blocks[-1]
    need(call("getblockhash", final["height"]) == final["hash"] and
         (final["height"] != height or tip == final["hash"]) and
         call("getblockhash", height) == tip and call("getblockcount") == height,
         "Node tip changed during export. Retry with the unchanged base.")
    content = pack(data)
    need(len(content)+1 == used)
    files = {"data.json":content+b"\n", "data.js":b"window.VC_DATA="+content+b";\n"}
    dest.mkdir(mode=0o700)
    for name, raw in files.items():
        with (dest/name).open("xb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        need((dest/name).read_bytes() == raw, "Write verification failed.")
    return final["height"], final["hash"], {name:digest(raw) for name,raw in files.items()}


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
                                allow_abbrev=False)
    for arg in ("cli","datadir","base","sha256","out"):
        p.add_argument("--"+arg, required=True)
    p.add_argument("--port", type=int, required=True)
    args = p.parse_args()
    cli = LocalCLI(args.cli, args.datadir, args.port)
    need(not path(args.out, new=True).is_relative_to(cli.datadir), "Keep output outside node storage.")
    h, tip, digests = refresh(cli.call, args.base, args.sha256, args.out)
    print("[PASS] Static snapshot height", h, tip)
    for name, value in digests.items():
        print(name, "SHA-256", value)
    print("New local files only. No deployment or automatic updates.")


if __name__ == "__main__":
    try:
        main()
    except Stop as e:
        sys.exit("[STOP] "+str(e))
    except Exception:
        sys.exit("[STOP] Local file, CLI or record error. Do not publish incomplete output.")
