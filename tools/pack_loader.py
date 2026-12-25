import argparse
import hashlib
import io
import json
import os
import re
import struct
import tarfile
from pathlib import Path

def _chacha_block(st):
    x=list(st)
    def rl(v,c):
        v&=0xffffffff
        return ((v<<c)|(v>>(32-c)))&0xffffffff
    def qr(a,b,c,d):
        x[a]=(x[a]+x[b])&0xffffffff; x[d]=rl(x[d]^x[a],16)
        x[c]=(x[c]+x[d])&0xffffffff; x[b]=rl(x[b]^x[c],12)
        x[a]=(x[a]+x[b])&0xffffffff; x[d]=rl(x[d]^x[a],8)
        x[c]=(x[c]+x[d])&0xffffffff; x[b]=rl(x[b]^x[c],7)
    for _ in range(10):
        qr(0,4,8,12); qr(1,5,9,13); qr(2,6,10,14); qr(3,7,11,15)
        qr(0,5,10,15); qr(1,6,11,12); qr(2,7,8,13); qr(3,4,9,14)
    return b''.join(struct.pack('<I',(x[i]+st[i])&0xffffffff) for i in range(16))

def chacha20(key,nonce,data):
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher,algorithms
        enc=Cipher(algorithms.ChaCha20(key,struct.pack('<I',0)+nonce),mode=None).encryptor()
        return enc.update(data)+enc.finalize()
    except Exception:
        pass
    const=struct.unpack('<4I',b'expand 32-byte k')
    kw=struct.unpack('<8I',key)
    nw=struct.unpack('<3I',nonce)
    out=bytearray()
    counter=0
    off=0
    while off<len(data):
        st=list(const)+list(kw)+[counter]+list(nw)
        ks=_chacha_block(st)
        chunk=data[off:off+64]
        out+=bytes(c^k for c,k in zip(chunk,ks))
        off+=64; counter+=1
    return bytes(out)

parser=argparse.ArgumentParser()
parser.add_argument('--inputs',required=True,type=Path)
parser.add_argument('--helper',required=True,type=Path)
parser.add_argument('--output',required=True,type=Path)
parser.add_argument('--expected',type=Path)
parser.add_argument('--key',type=Path)
args=parser.parse_args()
_key=bytes.fromhex(args.key.read_text().strip()) if args.key else None
if _key is not None and len(_key)!=32:raise SystemExit('Key must be 32 bytes (64 hex)')
def seal(data):
    if _key is None:return data
    nonce=os.urandom(12)
    return b'FRZ1'+nonce+chacha20(_key,nonce,data)
rows=[]
helper=args.helper.read_bytes()
if len(helper)<64 or helper[:6]!=b'\x7fELF\x02\x01' or helper[18:20]!=b'\xb7\x00':raise SystemExit('Loader helper must be an ARM64 ELF')
files={}
metadata=[]
for p in sorted(args.inputs.rglob('profile.json')):
    profile=json.loads(p.read_text())
    ident=profile['id']
    if not re.fullmatch(r'[A-Za-z0-9_.-]+',ident):raise SystemExit('Invalid profile id')
    name=ident+'.ko'
    if name in files:raise SystemExit('Duplicate module profile')
    payload=(p.parent/'frost.ko').read_bytes()
    if len(payload)<64 or payload[:6]!=b'\x7fELF\x02\x01' or payload[18:20]!=b'\xb7\x00':raise SystemExit('Invalid ARM64 module payload')
    files[name]=payload
    row=[ident,profile['series'],str(profile['android']),str(profile['pages']),profile['mode'],profile['release'],name]
    if any(not value or re.search(r'\s',value) for value in row):raise SystemExit('Invalid profile fields')
    rows.append(' '.join(row))
    metadata.append(profile)
if not rows:raise SystemExit('No compiled profiles; refusing an empty loader')
if args.expected:
    expected={p['id'] for p in json.loads(args.expected.read_text())}
    actual={p['id'] for p in metadata}
    extra=actual-expected
    if extra:raise SystemExit('Unexpected build profiles: '+str(sorted(extra)))
    missing=expected-actual
    if missing:print('WARNING: profiles did not build and were skipped: '+str(sorted(missing)))
arch_files={}
arch_files['frost-helper']=helper
arch_files['profiles.tsv']=('\n'.join(rows)+'\n').encode()
arch_files['BUILD_PROFILES.json']=(json.dumps(metadata,indent=2)+'\n').encode()
for name,data in files.items():
    arch_files[name]=seal(data)
arch_files['CHECKSUMS']=(''.join(hashlib.sha256(data).hexdigest()+'  '+name+'\n' for name,data in sorted(arch_files.items()))).encode()
archive=io.BytesIO()
with tarfile.open(fileobj=archive,mode='w:gz',format=tarfile.USTAR_FORMAT) as tar:
    for name,data in sorted(arch_files.items()):
        info=tarfile.TarInfo(name)
        info.mode=0o600
        info.size=len(data)
        info.mtime=0
        tar.addfile(info,io.BytesIO(data))
arch_bytes=archive.getvalue()
stub=('#!/system/bin/sh\n'
      'S=%d\n'
      'W=$(mktemp -d /data/local/tmp/.frost.XXXXXX 2>/dev/null) || { W=/data/local/tmp/.frost.$$; mkdir -p "$W"; }\n'
      'trap \'rm -rf "$W" 2>/dev/null\' EXIT INT TERM HUP\n'
      'tail -c $S "$0" | tar -xzf - -C "$W" 2>/dev/null || { tail -c $S "$0" | gzip -dc 2>/dev/null | tar -xf - -C "$W" 2>/dev/null; }\n'
      'h=$W/frost-helper\n'
      'if [ ! -s "$h" ]; then printf \'Frost: payload extraction failed on this device.\\n\'; exit 1; fi\n'
      'chmod 700 "$h" 2>/dev/null\n'
      '"$h" --bundle "$W" "$@"\n'
      'exit $?\n') % len(arch_bytes)
args.output.parent.mkdir(parents=True,exist_ok=True)
args.output.write_bytes(stub.encode()+arch_bytes)
args.output.chmod(0o755)
print(f'Packed {len(rows)} compiled profiles: {args.output.name} ({args.output.stat().st_size} bytes)')
