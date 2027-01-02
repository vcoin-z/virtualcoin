"""Only reviewed public records feed the headers and the candidate decision."""
import hashlib
import json
import os
import re
import stat
from pathlib import Path

GENESIS="842f63d32a5d81b244b70decac4e16f02c916d04d18be9ffe73e26b8b6b166f0"
RECEIPT_SHA="ee68ccac6908d062d94e463c325fb719bdb07a7bc391fbbbada476b095ee688c"
INVENTORY="554aac618e205e7ce5524f6626d9c2c9d22a535b0d1d175e9de76f1d6038d75d"
SLOTS=("C01","C02","C03","C04","C05")
ALPHABET="qpzry9x8gf2tvdw0s3jn54khce6mua7l"
EXCLUDED={
    bytes(64),bytes(range(64)),hashlib.sha512(b"Q").digest(),
    bytes.fromhex("1b913b4430fb3f404807257d4ea0322ce1630ec1625caceeea986ad0202ecdd9"
                  "30efb39104225b417bf48a2482091d9411b75c2576205bf69cbd09d4bdbe8643")
}


class Stop(Exception):
    pass


def need(ok,message):
    if not ok:
        raise Stop(message)


def encode_vq(program):
    """Recreate the candidate's extended-length v1 Bech32m address from its 64-byte witness program."""
    need(type(program) is bytes and len(program)==64,"Expected a 64-byte witness program.")
    # 512 bits, padded with three zero bits to make 103 five-bit groups.
    n=int.from_bytes(program,"big")<<3
    data=[1]+[(n >> bit)&31 for bit in range(510,-1,-5)]
    hrp=[ord(x)>>5 for x in 'vq']+[0]+[ord(x)&31 for x in 'vq']
    generators=(0x3b6a57b2,0x26508e6d,0x1ea119fa,0x3d4233dd,0x2a1462b3)
    check=1
    for value in hrp+data+[0]*6:
        high=check>>25
        check=((check&0x1ffffff)<<5)^value
        for i,g in enumerate(generators):
            if (high>>i)&1:
                check^=g
    check^=0x2bc830a3
    return "vq1"+"".join(ALPHABET[v] for v in data+[(check>>bit)&31 for bit in range(25,-1,-5)])


def validate(raw):
    need(len(raw)==356 and hashlib.sha256(raw).hexdigest()==RECEIPT_SHA,
         "Public receipt differs from the Step 4 digest. Preserve the original files.")
    fields=json.loads(raw)
    need(type(fields) is dict and set(fields)=={"address","genesis","payout_script"} and
         all(type(v) is str for v in fields.values()) and fields["genesis"]==GENESIS and
         (json.dumps(fields,sort_keys=True,separators=(",",":"))+"\n").encode("ascii")==raw,
         "Expected exactly the three original public fields and the candidate genesis.")
    script=fields["payout_script"]
    need(re.fullmatch("5140[0-9a-f]{128}",script),"Unexpected mining output format.")
    program=bytes.fromhex(script[4:])
    need(program not in EXCLUDED and fields["address"]==encode_vq(program),
         "The mining address and output do not match or the program is reserved.")


TREE = "feff5a9bd98110040fac39229aa531747eda0ac99ad05a7ef924015605462648"

def sha(data):
    return hashlib.sha256(data).hexdigest()


def pack(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def read_file(p, limit):
    s = p.lstat()
    need(stat.S_ISREG(s.st_mode) and 0 <= s.st_size <= limit, "Unexpected file type or size.")
    need(s.st_uid == os.geteuid() and s.st_nlink == 1 and not s.st_mode & 0o022,
                "Unexpected local file ownership, link or permissions.")
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        need(os.path.samestat(s, os.fstat(fd)), "Local input changed before reading.")
        raw = f.read(limit+1)
    need(len(raw) == s.st_size, "Partial file read.")
    return raw


def new_file(p, raw):
    with p.open("xb") as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    need(read_file(p, len(raw)) == raw, "Failed local readback.")


def source_dir(d):
    s = d.lstat()
    need(d.is_absolute() and d.resolve(strict=True) == d and stat.S_ISDIR(s.st_mode)
            and s.st_uid == os.geteuid() and not s.st_mode & 0o022, "Unexpected Ubuntu folder.")


def canonical(obj):
    return pack(obj)+b"\n"


def scripts(keys,mining):
    ordered=sorted(keys,key=keys.get)
    witness=b"\x53"+b"".join(b"\x4d\x21\x05"+keys[s] for s in ordered)+b"\x55\xae"
    payout=b"\x51\x40"+hashlib.sha512(witness).digest()
    need(len(witness)==6583 and len(payout)==66 and payout!=mining,
         "Bad script length or collision with the separate mining destination.")
    for k in keys.values():
        need(b"\x51\x40"+hashlib.sha512(b"\x4d\x21\x05"+k+b"\xac").digest()!=mining,
             "A public key matches the separate mining payee.")
    return ordered,witness,payout


def apply_exact(stock, patch, allowed):
    """Apply the known unified hunks at exact offsets only. No external patch tool."""
    lines = patch.splitlines(keepends=True)
    index = 0
    result = {}
    while index < len(lines):
        old, new = lines[index:index+2]
        need(old.startswith(b'--- a/') and new == b'+++ b/' + old[6:], 'Unexpected patch target.')
        name = old[6:-1].decode('ascii')
        need(name in allowed and name not in result, 'Unapproved patch target.')
        original = stock[name].splitlines(keepends=True)
        patched = []
        cursor = 0
        index += 2
        while index < len(lines) and lines[index].startswith(b'@@ '):
            match = re.fullmatch(rb'@@ -(\d+),(\d+) \+(\d+),(\d+) @@\n', lines[index])
            need(match, 'Invalid source hunk.')
            start, removed, target, added = map(int, match.groups())
            need(cursor <= start - 1 <= len(original), 'Invalid source offset.')
            patched.extend(original[cursor:start-1])
            cursor = start - 1
            need(len(patched) == target - 1, 'Invalid overlay offset.')
            index += 1
            while index < len(lines) and lines[index][:1] in (b' ', b'+', b'-') and not lines[index].startswith(b'--- a/'):
                marker, data = lines[index][:1], lines[index][1:]
                if marker != b'+':
                    need(cursor < len(original) and original[cursor] == data, 'Source hunk did not match.')
                    cursor += 1
                if marker != b'-':
                    patched.append(data)
                index += 1
            need(cursor == start - 1 + removed and len(patched) == target - 1 + added,
                 'Incorrect source hunk length.')
        result[name] = b''.join(patched + original[cursor:])
    return result


REVIEW_PIN="5b6e49cd1ec641786065300da2eb3942fdfddd47975b3da4506973d97ea81192"


def original_candidate(receipt,keys,order,payout,miner):
    import fixture as f
    import headers
    validate(receipt)
    info=json.loads(receipt)
    payee=info["payout_script"]
    need(order==sorted(SLOTS,key=keys.get) and set(keys)==set(SLOTS) and miner not in keys.values(),
         "Duplicate or out-of-order launch keys.")
    data=canonical(dict(scope="VC471-PC1-ISOLATED-CANDIDATE",genesis=GENESIS,magic=f.MAGIC,
        build_a_sha256=TREE,mining_receipt_sha256=RECEIPT_SHA,public_inventory_sha256=INVENTORY,
        public_review_sha256=REVIEW_PIN,mining_tagged_sha256=sha(miner),
        tagged_sha256={s:sha(keys[s]) for s in SLOTS},sorted_slots=order,threshold=3,
        signers=5,operator_count=1,payout_script=payee,treasury_script=payout.hex(),
        heights=[1,10],startup_bits="1e036ab8",reward_vc=19,fees_vc=0,unissued_per_block_vc=1,
        special_allocation_enabled=False,policy_enrolled=False,independent_backup_verified=False,
        production_authorized=False))
    policy=f.pins(GENESIS,f.MAGIC,payee,19,sha(data))
    public_keys=[keys[s] for s in order]
    payee_h=headers.render(policy,public_keys,payout.hex(),miner,order)
    return data,policy,payee_h,public_keys


def candidate(receipt,keys,order,payout,miner):
    import fixture as f
    import headers
    # The S10 digest authenticated the original run and cannot be reused as the new policy.
    prior, _, _, public_keys = original_candidate(receipt,keys,order,payout,miner)
    fields=json.loads(prior)
    fields.update(scope="VC471-PC1-ISOLATED-EIGHT",heights=[1,8],
        original_candidate_sha256=sha(prior),checkpoint_ids=f.KNOWN,ordinary_rules_from=9)
    data=canonical(fields)
    policy=f.pins(GENESIS,f.MAGIC,fields["payout_script"],19,sha(data))
    return data,policy,headers.render(policy,public_keys,payout.hex(),miner,order),public_keys


def tree_manifest(src):
    source_dir(src)
    manifest={}
    for root,dirs,files in os.walk(src,followlinks=False):
        for name in dirs:
            source_dir(Path(root)/name)
        for name in files:
            path=Path(root)/name
            manifest[path.relative_to(src).as_posix()]=sha(read_file(path,128*1024**2))
    return manifest
