"""Generate desktop pins and an offline, public, data-minimal block explorer snapshot."""
from io import BytesIO
from pathlib import Path
import stat
import zipfile

import common as c
import fixture as f


SITE = frozenset(("index.html", "styles.css", "logo.svg", "app.js", "data.js",
                  "manrope.woff2", "LICENSE-manrope.txt"))


def _vc(atoms):
    return f"{atoms // f.COIN}.{atoms % f.COIN:08d}"


def _record(height, block_id, raw):
    # Only called on fixture.assemble's exact, verified, single-coinbase blocks.
    r = f.Reader(raw)
    head = r.take(80)
    c.need(r.compact() == 1, "Unexpected checkpoint transaction count.")
    offset = r.pos
    r.take(4)  # transaction version
    if raw[r.pos:r.pos+1] == b"\0":
        c.need(r.take(2) == b"\0\x01", "Unexpected witness marker.")
    c.need(r.compact() == 1, "Unexpected checkpoint input count.")
    r.take(36)
    r.take(r.compact())  # do not export the coinbase script
    r.take(4)
    outputs, reward = [], 0
    for _ in range(r.compact()):
        atoms = r.uint(8)
        r.take(r.compact())  # omit all scripts, including zero-valued commitments
        outputs.append(dict(value=_vc(atoms)))
        reward += atoms
    c.need(reward == (19 * f.COIN if height else 0), "Unexpected checkpoint reward.")

    # In a single-transaction block the verified Merkle root is the stripped TXID.
    txid = head[36:68][::-1].hex()
    tx = dict(txid=txid, coinbase=True, size=len(raw)-offset, outputs=outputs)
    return dict(height=height, hash=block_id, size=len(raw), reward=_vc(reward),
                time=int.from_bytes(head[68:72], "little"), txs=[tx], merkle=txid,
                nonce=int.from_bytes(head[76:80], "little"), bits=head[72:76][::-1].hex(),
                version=int.from_bytes(head[:4], "little", signed=True))


def _blocks(bind):
    raw = tuple(bind["blocks"])
    ids, frames, manifest = f.assemble(raw, bind["policy"])
    c.need(ids == f.KNOWN and c.sha(manifest) == c.MANIFEST and frames == bind["frames"],
           "Checkpoint manifest or bootstrap changed before export.")
    blocks = [_record(i, ids[i], block) for i, block in enumerate(raw)]
    c.need(len({b["merkle"] for b in blocks}) == 9, "Repeated checkpoint transaction ID.")
    return blocks


def pins(path_to_write, asset_dir, bind):
    """Pin one platform's native binaries and bootstrap to its desktop app."""
    blocks = _blocks(bind)
    rows = [dict(height=b["height"], hash=b["hash"], time=b["time"], txids=[b["merkle"]])
            for b in blocks]
    asset_dir = Path(asset_dir)
    c.folder(asset_dir)
    names = {item.name for item in asset_dir.iterdir()}
    suffix = ".exe" if "virtualcoind.exe" in names else ""
    c.need(names - {"database.bin"} ==
           {"virtualcoind"+suffix, "virtualcoin-cli"+suffix, "bootstrap.dat"},
           "Unexpected desktop asset set.")
    assets = {name: c.sha(c.read(asset_dir/name, 512*c.MIB)) for name in sorted(names)}
    c.need(assets["bootstrap.dat"] == c.sha(bind["frames"]), "Wrong desktop bootstrap.")
    text = f"ASSETS = {assets!r}\nIDS = {list(f.KNOWN)!r}\nBLOCKS = {rows!r}\n"
    import features
    text+="TREASURY = "+repr(features.expected(bind,"public")["treasury_commitment"])+"\n"
    c.put(Path(path_to_write), text.encode("ascii"))


def _site(data):
    # Read only the kit's seven static files, never anything in a build or user profile.
    with zipfile.ZipFile(BytesIO(c.read(c.KIT/"site.zip", 2*c.MIB))) as z:
        members = z.infolist()
        c.need(len(members) == len(SITE) and {m.filename for m in members} == SITE and
               sum(m.file_size for m in members) <= 2*c.MIB and
               all(0 < m.file_size and m.orig_filename == m.filename and not (m.flag_bits & 1)
                   and stat.S_IFMT(m.external_attr >> 16) in (0, stat.S_IFREG) for m in members),
               "Unexpected public explorer package.")
        files = {m.filename: z.read(m) for m in members}
    files["data.js"] = b"window.VC_DATA=" + c.pack(data) + b";\n"
    # Fixed metadata, no paths or comments, identical archives on Windows and Linux.
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name in sorted(files):
            info = zipfile.ZipInfo(name, (2027, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            z.writestr(info, files[name])
    return buf.getvalue()


def publish(dest, bind):
    """Create a public snapshot locally. Never upload or connect to a node."""
    dest = Path(dest)
    c.folder(dest)
    c.need(not any(dest.iterdir()), "Explorer output folder must be empty.")
    data = dict(schema=1, mode="snapshot", blocks=_blocks(bind))
    raw = c.canonical(data)
    archive = _site(data)
    c.put(dest/"data.json", raw)
    c.put(dest/"explorer.virtualcoin.ca.zip", archive)
    return dict(archive_sha256=c.sha(archive), data_sha256=c.sha(raw))
