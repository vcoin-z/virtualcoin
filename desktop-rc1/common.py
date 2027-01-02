"""Cross-platform provenance checks. Only the verified public R2 payload crosses WSL."""
from pathlib import Path, PurePosixPath, PureWindowsPath
import os, re, json, stat, zipfile
import headers, fixture as f, review as r
from review import Stop, need, sha, canonical, pack

KIT=Path(__file__).resolve().parent
R2="VC471-Replay8-R2-02cfmqbd"
INPUT="5d980ce8d51001152759af51058db49b9a7d7a0c2dc12518cda62bdda03778ff"
RECEIPT="efbccccb18662acad01cf1d098c3bad01bc3adf8b3e74f73cb52484afa425126"
MANIFEST="fbec149d9b1098bc0d3649e687c2d10bf215dd5c3b172581fe4557025e1710b2"
SOURCE="c8cc04e890a72dac175b5a20067901969b9626c71016e400e121747d2fa3eb1f"
R2_NODE="5db03ee026eabb99284da06d37c8e5a239288d4840d532e851e062c05e13d58f"
PAY="src/kernel/virtualcoin_payee.h"
PREFIX="src/kernel/virtualcoin_first8.h"
META={"prefix8.json","wallet-inputs.json","shared/candidate.json","shared/source-map.json",
      "shared/one-history.json"} | {"shared/blocks/"+n for n in f.NAMES}
COUNT=2856
MIB=1024**2
MARKER=b"VC471 offline wallet candidate"

def read(path,limit=128*MIB):
    info=path.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and
         not getattr(info,'st_file_attributes',0)&1024 and info.st_size<=limit,
         "Unexpected input file, link or length.")
    if os.name=="posix":
        return r.read_file(path,limit)
    with path.open('rb') as s:
        need(os.path.samestat(info,os.fstat(s.fileno())),"Input changed.")
        data=s.read(limit+1)
    need(len(data)==info.st_size,"Incomplete input.")
    return data

def put(path,data):
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('xb') as s:
        s.write(data)
        s.flush()
        os.fsync(s.fileno())
    need(read(path,len(data))==data,"Local write verification failed.")

def folder(d):
    a=d.lstat()
    need(d.is_absolute() and stat.S_ISDIR(a.st_mode) and not getattr(a,'st_file_attributes',0)&1024
         and d.resolve(strict=True)==d,"Expected a local ordinary directory.")
    if os.name=='posix': r.source_dir(d)

def safe(name):
    p=PurePosixPath(name)
    need(name==p.as_posix() and not p.is_absolute() and p.parts and
         all(x not in ('.','..') and not x.endswith((' ','.')) and not PureWindowsPath(x).is_reserved()
             and not re.search(r'[\\:*?"<>|\x00-\x1f]',x) for x in p.parts),"Non-portable source path.")
    return name

def original_map(raw):
    tree=json.loads(raw)
    need(isinstance(tree,dict) and len(tree)==COUNT and raw==canonical(tree) and sha(pack(tree))==SOURCE,
         "Expected the exact Step 10B-R2 shared source map.")
    need(len({safe(n).casefold() for n in tree})==COUNT and all(f.digest(v) for v in tree.values()),
         "Source map collision or incorrect digest.")
    return tree

def overlay(tree):
    spec=json.loads(read(KIT/'wallet.json',16384))
    patch=read(KIT/'wallet.patch',131072)
    need(sha(patch)==spec['patch'] and set(spec['before'])==set(spec['after'])
         and set(spec['before']).isdisjoint((PAY,PREFIX))
         and all(tree.get(n)==v for n,v in spec['before'].items()),
         "Step 11 source change does not match R2.")
    return spec,patch,{**tree,**spec['after']}

def check_tree(src,want):
    folder(src)
    have=set()
    for p in src.rglob('*'):
        if p.is_dir():
            folder(p)
            continue
        name=p.relative_to(src).as_posix()
        need(name in want and sha(read(p))==want[name],"Staged source file differs.")
        have.add(name)
    need(have==set(want),"Missing staged source.")
    return sha(pack(want))

def stage(src,dst,tree):
    spec,delta,want=overlay(tree)
    folder(src)
    before={}
    for name in spec['before']:
        before[name]=read(src/name,8*MIB)
        need(sha(before[name])==tree[name],"Input differs before source change.")
    after=r.apply_exact(before,delta,spec['before'])
    need(set(after)==set(spec["after"]),"Patch touched an unexpected file.")
    dst.mkdir(mode=0o700)
    for name in sorted(tree):
        data=after[name] if name in after else read(src/name)
        need(sha(data)==want[name],"Patch or source digest mismatch.")
        target=dst/name
        target.parent.mkdir(parents=True,exist_ok=True)
        with target.open("xb") as stream: stream.write(data)
    check_tree(dst,want)
    return want

def fixed(path,digest,maxlen):
    data=read(path,maxlen)
    need(sha(data)==digest,"R2 record differs from the completed PC1 run.")
    return data

def validate(meta,src):
    # No private keys, wallet databases, credentials or signer containers are read.
    share=meta/'shared'
    for d in (meta,share,share/'blocks',src,src/'src',src/'src/kernel'): folder(d)
    result=json.loads(fixed(meta/'prefix8.json',RECEIPT,16384))
    inputs=json.loads(fixed(meta/'wallet-inputs.json',INPUT,32768))
    tree=original_map(read(share/'source-map.json',8*MIB))
    need(result['linux_pinned_sha256']==R2_NODE and result['manifest_sha256']==MANIFEST
         and result['production_authorized'] is False and result['wallet_support'] is False
         and result['imported_and_restarted'] is True and result['tip']==f.KNOWN[8]
         and result['height']==8 and result['public_keys']==6 and result['source_sha256']==SOURCE
         and inputs['targets']==['windows-x64','linux-x86_64'] and inputs['threshold']==3
         and inputs['verification_sha256']==RECEIPT and inputs['checkpoint_ids']==f.KNOWN
         and inputs['production_authorized'] is False and inputs['source_sha256']==SOURCE,
         "R2 records disagree.")
    decision=fixed(share/'candidate.json',inputs['consensus_record_sha256'],8192)
    obj=json.loads(decision)
    payee=fixed(src/PAY,tree[PAY],131072)
    prefix=fixed(src/PREFIX,tree[PREFIX],16384)
    need(sha(payee)==inputs['public_header_sha256']==result['payee_sha256'] and
         sha(prefix)==inputs['checkpoint_header_sha256']==result['prefix_sha256'] and
         prefix==headers.header(f.KNOWN,f.MAGIC,MANIFEST,sha(decision)), "Header binding mismatch.")
    fields=payee.split(b"kMining{{\n",1)[1].split(b"kCommitment{",1)[0]
    octets=bytes(int(x,16) for x in re.findall(rb'0x([0-9a-f]{2})',fields))
    need(len(octets)==1313*6,"Expected six complete tagged public keys.")
    miner=octets[:1313]
    keys=[octets[i:i+1313] for i in range(1313,len(octets),1313)]
    need(len(set([miner,*keys]))==6 and sha(miner)==inputs["mining_public_sha256"]
         and [sha(k) for k in keys]==inputs["signer_public_sha256"],"Reviewed public keys differ.")
    slots=dict(zip(obj["sorted_slots"],keys,strict=True))
    script=bytes.fromhex(obj["payout_script"])
    order,_,treasury=r.scripts(slots,script)
    address=r.encode_vq(script[2:])
    receipt=canonical(dict(genesis=r.GENESIS,address=address,payout_script=script.hex()))
    expect,policy,body,original_keys=r.candidate(receipt,slots,order,treasury,miner)
    need((expect,body,original_keys)==(decision,payee,keys),"Public header or 3-of-5 decision changed.")
    blockdir=share/'blocks'
    need(f.validate_bundle(blockdir,MANIFEST)==f.KNOWN,"Archived block list differs.")
    blocks=[read(blockdir/n,16384) for n in f.RAW_NAMES]
    ids,frames,manifest=f.assemble(blocks,policy)
    need(ids==f.KNOWN and sha(manifest)==MANIFEST and frames==read(blockdir/'bootstrap.dat',200000)
         and inputs['blocks']=={n:sha(read(blockdir/n,200000)) for n in f.NAMES},
         "Wrong block history, policy or bootstrap.")
    seal=canonical(dict(scope="VC471-EIGHT-PRIVATE-PREFIX",genesis=r.GENESIS,
        candidate_sha256=policy["consensus_sha256"],manifest_sha256=MANIFEST,
        height=8,block_ids=ids,reward_vc=19,issued_vc=152,unissued_vc=8,production_authorized=False))
    need(read(share/'one-history.json',4096)==seal,"R2 history record differs.")
    return dict(tree=tree,miner=miner,keys=keys,blocks=blocks,frames=frames,policy=policy,address=address,seal=seal)

def check_daemon(image,bind):
    if MARKER != b"VC471 offline wallet candidate":
        need(all(x in image for x in (b"node1.virtualcoin.ca",b"node2.virtualcoin.ca",b"getvc471policy")),
             "Missing peer names or policy query in release image.")
    need(MARKER in image and b"outside-private-launch-range" not in image and b"bad-launch-prefix" in image,
         "Expected a Step 11 wallet candidate without the old replay cap.")
    need(b''.join(bind['keys']) in image and bind['miner'] in image,
         "All six complete public key constants must be present in the wallet node.")
    need(b''.join(bytes.fromhex(n)[::-1] for n in f.KNOWN) in image,
         "Full 0-8 checkpoint table missing from executable.")

def archive(file,meta,source,want,report):
    # This local ZIP carries only reviewed files. Keep it inside the PC1 build workspace.
    with zipfile.ZipFile(file,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=3) as z:
        for n in sorted(META): z.writestr(n,read(meta/n,8*MIB))
        for n in sorted(want):
            b=read(source/n)
            need(sha(b)==want[n],"Staged file changed before Windows transfer.")
            z.writestr('s/'+n,b)
        z.writestr('linux.json',canonical(report))
    return sha(read(file,512*MIB))

def unpack(file,work,digest):
    import io
    raw=fixed(file,digest,512*MIB)
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        names=z.namelist()
        need(len(names)==len(set(names))==COUNT+len(META)+1 and
             all(i.file_size<=128*MIB and not i.is_dir() for i in z.infolist()) and
             sum(i.file_size for i in z.infolist())<=768*MIB,"Invalid archive inventory.")
        key='shared/source-map.json'
        need(z.getinfo(key).file_size<8*MIB,"Source map too large.")
        tree=original_map(z.read(key))
        _,_,want=overlay(tree)
        need(set(names)==META|{'s/'+n for n in want}|{'linux.json'},"Unexpected file in platform transfer.")
        for n in sorted(names):
            path=work/safe(n)
            data=z.read(n)
            if n.startswith('s/'):
                need(sha(data)==want[n[2:]],"Transferred source bytes changed.")
                path.parent.mkdir(parents=True,exist_ok=True)
                with path.open('xb') as s: s.write(data)
            else:
                need(len(data)<=8*MIB,"Oversized platform metadata.")
                put(path,data)
    need(check_tree(work/'s',want)==sha(pack(want)),"Source readback failed.")
    bind=validate(work,work/'s')
    return bind,want,json.loads(read(work/'linux.json',32768))
