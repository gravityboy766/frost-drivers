import argparse
import json
import time
import hashlib
import os
import re
import shutil,hashlib
import subprocess
import tarfile
import urllib.request
from pathlib import Path

parser=argparse.ArgumentParser()
parser.add_argument('id')
parser.add_argument('--kernel',type=Path,default=Path('kernel'))
parser.add_argument('--output',type=Path,default=Path('profile-output'))
args=parser.parse_args()
root=Path(__file__).resolve().parent.parent
profiles=json.loads((root/'profiles.json').read_text())
profile=next((p for p in profiles if p['id']==args.id),None)
if profile is None:raise SystemExit('Unknown profile')
legacy=bool(profile.get('legacy'))
kernel=args.kernel.resolve()
if legacy:
    wrapper=kernel/'scripts/gcc-wrapper.py'
    if wrapper.exists():
        wrapper.write_text('#!/usr/bin/env python3\nimport subprocess,sys\nsys.exit(subprocess.call(sys.argv[1:]))\n')
out=kernel/'out'
out.mkdir(exist_ok=True)
(kernel/'.scmversion').write_text('')
ENV=os.environ.copy()
_is_lto_cfi=profile.get('cfi') and profile['series'] in ('5.4','5.10','5.15')
_is_kcfi=profile.get('cfi') and not _is_lto_cfi
def _kernel_clang_version():
    cfg=profile.get('config')
    if cfg:
        cfgp=Path(cfg)
        if cfgp.is_file():
            found=re.search(r'CONFIG_CLANG_VERSION=(\d+)',cfgp.read_text(errors='ignore'))
            if found:
                raw=found.group(1)
                return raw[:-4].lstrip('0')+'.'+str(int(raw[-4:-2]))+'.'+str(int(raw[-2:]))
    constants=kernel/'build.config.constants'
    if constants.is_file():
        found=re.search(r'CLANG_VERSION=(\S+)',constants.read_text())
        if found:
            return found.group(1)
    return None
if _is_lto_cfi:
    def _tcdir():
        base=kernel/'frost-clang'
        if base.is_dir():
            if (base/'bin'/'clang').is_file():
                return str(base/'bin')
            for sub in sorted(base.iterdir()):
                if sub.is_dir() and (sub/'bin'/'clang').is_file():
                    return str(sub/'bin')
        for d in ('/usr/lib/llvm-16/bin','/usr/lib/llvm-15/bin','/usr/lib/llvm-14/bin'):
            if Path(d).is_dir():return d
        return None
    _pinned_clang=_kernel_clang_version()
    print('Frost cross-DSO CFI toolchain: device clang='+str(_pinned_clang))
    _clang_by_version={
        '11.0.1':'https://android.googlesource.com/platform/prebuilts/clang/host/linux-x86/+archive/refs/heads/android11-release/clang-r383902.tar.gz',
        '11.0.2':'https://android.googlesource.com/platform/prebuilts/clang/host/linux-x86/+archive/refs/heads/android11-release/clang-r383902b.tar.gz',
        '12.0.5':'https://android.googlesource.com/platform/prebuilts/clang/host/linux-x86/+archive/refs/heads/android12-release/clang-r416183b.tar.gz',
        '19.0.1':'https://android.googlesource.com/platform/prebuilts/clang/host/linux-x86/+archive/refs/heads/main/clang-r536225.tar.gz',
        '21.0.0':'https://android.googlesource.com/platform/prebuilts/clang/host/linux-x86/+archive/refs/heads/android17-release/clang-r563880c.tar.gz',
    }
    _clang_url=profile.get('clang_url') or _clang_by_version.get(_pinned_clang)
    if _clang_url:
        print('Frost clang match: device='+str(_pinned_clang)+' -> '+_clang_url.rsplit('/',1)[-1])
    _default_clang={
        '5.4':'https://kernel.org/pub/tools/llvm/files/llvm-11.1.0-x86_64.tar.xz',
        '5.10':'https://kernel.org/pub/tools/llvm/files/llvm-12.0.1-x86_64.tar.xz',
    }
    if not _clang_url and profile['mode']=='exact':
        _clang_url=_default_clang.get(profile['series'])
    if _clang_url:
        if not re.fullmatch(r'https://[A-Za-z0-9._~:/?#%=&+-]+',_clang_url):
            raise SystemExit('Invalid clang_url')
        if not _tcdir():
            target=kernel/'frost-clang'
            target.mkdir(parents=True,exist_ok=True)
            archive=kernel/'frost-clang.tar.xz'
            print('Fetching cross-DSO CFI clang: '+_clang_url)
            request=urllib.request.Request(_clang_url,headers={'User-Agent':'Frost-KMI-Builder/1'})
            _last=None
            for _try in range(6):
                try:
                    with urllib.request.urlopen(request,timeout=900) as response:
                        archive.write_bytes(response.read())
                    _last=None
                    break
                except urllib.error.HTTPError as e:
                    _last=e
                    if e.code not in (408,425,429,500,502,503,504):raise
                except (urllib.error.URLError,TimeoutError,ConnectionError) as e:
                    _last=e
                if _try==5:break
                _wait=min(60,5*(2**_try))
                print('clang fetch failed (%s); retry %d in %ds'%(_last,_try+1,_wait))
                time.sleep(_wait)
            if _last is not None:
                raise SystemExit('clang download failed after retries: %s'%_last)
            with tarfile.open(archive) as bundle:
                bundle.extractall(target)
    elif not _tcdir():
        subprocess.run('sudo apt-get update -qq; sudo apt-get install -y -qq clang-16 lld-16 llvm-16 || sudo apt-get install -y -qq clang-15 lld-15 llvm-15 || sudo apt-get install -y -qq clang-14 lld-14 llvm-14',shell=True)
    d=_tcdir()
    if d:
        ENV['PATH']=d+os.pathsep+ENV.get('PATH','')
        subprocess.run('sudo apt-get install -y -qq libxml2 libtinfo5 || sudo apt-get install -y -qq libxml2 || true',shell=True)
        if not os.path.exists('/usr/lib/x86_64-linux-gnu/libxml2.so.2'):
            _lx=subprocess.run("ls /usr/lib/x86_64-linux-gnu/libxml2.so.* 2>/dev/null | head -1",shell=True,capture_output=True,text=True).stdout.strip()
            if _lx:
                subprocess.run('sudo ln -sf '+_lx+' /usr/lib/x86_64-linux-gnu/libxml2.so.2',shell=True)
        try:
            _cv=subprocess.run(['clang','--version'],capture_output=True,text=True,env=ENV,timeout=120).stdout.splitlines()
            print('Frost build toolchain dir: '+d)
            print('Frost build clang: '+(_cv[0] if _cv else 'unknown'))
        except Exception as _e:
            print('Frost build clang: unavailable ('+str(_e)+')')
    else:
        print('Frost build clang: distro default (no cross-DSO CFI toolchain found)')
def run(parts):subprocess.run([str(s) for s in parts],check=True,env=ENV)

def fetch_gki_symvers(build_id,target,destination):
    if not re.fullmatch(r'[0-9]+',str(build_id)):
        raise SystemExit('Invalid GKI build id')
    if not re.fullmatch(r'[A-Za-z0-9_.-]+',str(target)):
        raise SystemExit('Invalid GKI target')
    page=('https://ci.android.com/builds/submitted/'+str(build_id)+'/'+
          str(target)+'/latest/vmlinux.symvers')
    request=urllib.request.Request(page,headers={'User-Agent':'Frost-KMI-Builder/1'})
    with urllib.request.urlopen(request,timeout=60) as response:
        document=response.read().decode('utf-8')
    match=re.search(r'"artifactUrl":"([^"]+)"',document)
    if not match:
        raise SystemExit('GKI vmlinux.symvers artifact URL was not published')
    artifact=json.loads('"'+match.group(1)+'"')
    request=urllib.request.Request(artifact,headers={'User-Agent':'Frost-KMI-Builder/1'})
    with urllib.request.urlopen(request,timeout=120) as response:
        payload=response.read()
    if len(payload)<10000 or not payload.startswith(b'0x') or b'\tmodule_layout\t' not in payload:
        raise SystemExit('Downloaded GKI vmlinux.symvers is invalid')
    temporary=destination.with_suffix('.tmp')
    temporary.write_bytes(payload)
    temporary.replace(destination)
if legacy:
    common=['make','-C',kernel,'O='+str(out),'ARCH=arm64','LLVM=1','LLVM_IAS=1','CROSS_COMPILE=aarch64-linux-gnu-','KCFLAGS=-Wno-error -ffixed-x18 -fno-pic -fno-pie','HOSTCFLAGS=-fcommon -Wno-error','HOSTLDFLAGS=','FROST_LEGACY=1']
else:
    common=['make','-C',kernel,'O='+str(out),'ARCH=arm64','LLVM=1','LLVM_IAS=1','CROSS_COMPILE=aarch64-linux-gnu-','KCFLAGS=-Wno-error -ffixed-x18 -mbranch-protection=bti -fno-pic -fno-pie','HOSTCFLAGS=-Wno-error=incompatible-pointer-types-discards-qualifiers']
config=profile.get('config')
if config:
    shutil.copy2(root/config,out/'.config')
elif profile.get('defconfig'):
    run(common+[profile['defconfig']])
else:
    run(common+['gki_defconfig'])
if legacy:
    options=['-d','LTO_CLANG','-d','LTO_CLANG_THIN','-d','LTO_CLANG_FULL','-e','LTO_NONE','-d','CFI_CLANG','-d','CFI_CLANG_SHADOW','-d','SHADOW_CALL_STACK','-d','WERROR']
elif profile.get('cfi'):
    if profile['series']=='5.4':
        options=['-e','LTO_CLANG','-e','THINLTO','-e','CFI_CLANG','-e','SHADOW_CALL_STACK']
    elif profile['series'] in ('5.10','5.15'):
        options=['-e','LTO_CLANG','-e','LTO_CLANG_THIN','-d','LTO_CLANG_FULL','-d','LTO_NONE','-e','CFI_CLANG','-e','SHADOW_CALL_STACK']
    else:
        options=['-d','LTO_CLANG','-d','LTO_CLANG_THIN','-d','LTO_CLANG_FULL','-e','LTO_NONE','-e','CFI','-e','CFI_CLANG','-e','CFI_ICALL_NORMALIZE_INTEGERS','-e','SHADOW_CALL_STACK']
else:
    options=['-d','LTO_CLANG','-d','LTO_CLANG_THIN','-d','LTO_CLANG_FULL','-e','LTO_NONE']
options+=['-d','MODULE_SIG_PROTECT','-d','TRIM_UNUSED_KSYMS','-d','WERROR','-d','LOCALVERSION_AUTO','-e','MODULES','-e','MODULE_UNLOAD','-e','MODVERSIONS','-e','KPROBES','-e','KALLSYMS','-e','PERF_EVENTS','-e','HAVE_HW_BREAKPOINT','-e','HW_BREAKPOINT','--set-str','UNUSED_KSYMS_WHITELIST','']
if profile['pages']==16384:options+=['-d','ARM64_4K_PAGES','-d','ARM64_64K_PAGES','-e','ARM64_16K_PAGES']
else:options+=['-d','ARM64_16K_PAGES','-d','ARM64_64K_PAGES','-e','ARM64_4K_PAGES']
run([kernel/'scripts/config','--file',out/'.config']+options)
run(common+['olddefconfig'])
config_text=(out/'.config').read_text()
for required in ['CONFIG_MODULES=y','CONFIG_KPROBES=y','CONFIG_PERF_EVENTS=y','CONFIG_HAVE_HW_BREAKPOINT=y']:
    if required not in config_text:raise SystemExit('Missing required facility: '+required)
if profile.get('cfi') and 'CONFIG_CFI_CLANG=y' not in config_text and 'CONFIG_CFI=y' not in config_text:
    raise SystemExit('CFI could not be enabled for series '+str(profile['series'])+'; refusing to build a non-CFI module')
page_option='CONFIG_ARM64_16K_PAGES=y' if profile['pages']==16384 else 'CONFIG_ARM64_4K_PAGES=y'
if page_option not in config_text:raise SystemExit('Kernel rejected requested page size')
base_release=subprocess.check_output([str(s) for s in common+['-s','kernelrelease']],env=ENV,text=True).strip().splitlines()[-1].strip()
pad=56-len(base_release)
lv=kernel/'localversion-frost'
if pad>0 and len(base_release)+pad<=60:
    lv.write_text(('-frostpad'+'0'*80)[:pad])
elif lv.exists():
    lv.unlink()
mode=profile.get('mode')
if mode not in ('series','kmi','exact'):
    raise SystemExit('Only series/KMI/exact profiles are accepted')
if 'CONFIG_MODVERSIONS=y' not in config_text:
    raise SystemExit('Missing required facility: CONFIG_MODVERSIONS=y')
run(common+['-j'+str(os.cpu_count() or 2),'modules_prepare'])
if mode == 'kmi':
    build_id=profile.get('symvers_build_id')
    target=profile.get('symvers_target')
    if not build_id or not target:
        raise SystemExit('Fast KMI profile is missing its pinned GKI symvers artifact')
    fetch_gki_symvers(build_id,target,out/'Module.symvers')
else:
    (out/'Module.symvers').write_text('')
run(common+['M='+str(root/'src'),'modules'])
relocations=subprocess.check_output(
    ['llvm-readelf','--relocations','--wide',str(root/'src/mz7x.ko')],
    text=True,env=ENV)
unsupported_got=sorted(set(re.findall(r'\bR_AARCH64_[A-Z0-9_]*GOT[A-Z0-9_]*\b',relocations)))
if unsupported_got:
    raise SystemExit('ARM64 module contains unsupported GOT relocations: '+
                     ', '.join(unsupported_got))
artifact=args.output.resolve()/profile['id']
artifact.mkdir(parents=True,exist_ok=True)
_ko=str(root/'src/mz7x.ko')
_nm=subprocess.check_output(['llvm-nm',_ko],text=True,env=ENV)
_undef=set();_defined=set()
for _l in _nm.splitlines():
    _p=_l.split()
    if not _p:continue
    if _p[0]=='U':_undef.add(_p[1])
    elif len(_p)>=3:_defined.add(_p[2])
_ren=sorted(n for n in _defined if n.startswith('frost_') and n not in _undef)
if _ren:
    _map=root/'src/symmap.txt'
    _map.write_text(''.join('%s s_%s\n'%(n,hashlib.sha256(n.encode()).hexdigest()[:10]) for n in _ren))
    run(['llvm-objcopy','--redefine-syms='+str(_map),_ko])
    _map.unlink()
    _after=subprocess.check_output(['llvm-nm','-u',_ko],text=True,env=ENV)
    if sorted(x.split()[-1] for x in _after.splitlines() if x.strip())!=sorted(_undef):
        raise SystemExit('Symbol rename altered undefined symbols; refusing to ship')
    print('Frost symbol rename: %d internal symbols obscured'%len(_ren))
run(['llvm-strip','--strip-debug',_ko])
shutil.copy2(root/'src/mz7x.ko',artifact/'frost.ko')
release=(out/'include/config/kernel.release').read_text().strip()
if not release.startswith(profile['series']+'.'):raise SystemExit('Built kernel series mismatch')
manifest_release=profile['match_release'] if mode=='exact' and profile.get('match_release') else release
profile=dict(profile,release=manifest_release,source_commit=subprocess.check_output(['git','-C',str(kernel),'rev-parse','HEAD'],text=True).strip(),device_tested=False)
(artifact/'profile.json').write_text(json.dumps(profile,indent=2)+'\n')
print('Built profile',profile['id'],release)
