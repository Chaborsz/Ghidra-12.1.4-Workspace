#!/usr/bin/env python3
"""Isolated arithmetic emulation plus metadata-only Mono signature candidates."""
import analyze as a
from audit_burst_slots import PE,tsv
from trace_unityplayer_icalls import DLL_SHA
import hashlib,os,re,struct,subprocess,sys,tempfile
from pathlib import Path
import unicorn as u
from unicorn.x86_const import *
import spookyhash

HASH=0xa268b0
FORMAT=0x649110
COPY=0x19e7390
SET=0x19e6fd0
RETURN=0x50000000
BUF=0x51000000
STACK=0x52000000
LIMIT=1000000
BURST_SHA="ef2af74861b16066d3123bbe66d54bc14e257501b6e4bd436d18910f2586d8fb"
def align(n):return (n+4095)&~4095
def q(x):return struct.pack("<Q",x)
def emulate(pe,entry,args,initial,reads,allow_mem):
    # Only map the image, scratch input/output, and isolated stack. No OS,
    # DLL loading, game process, filesystem or network callbacks.
    mu=u.Uc(u.UC_ARCH_X86,u.UC_MODE_64)
    size=align(max(va+max(vs,raw) for name,va,vs,raw,ptr,flags in pe.sections))
    mu.mem_map(pe.base,size,u.UC_PROT_ALL)
    for name,va,vs,raw,ptr,flags in pe.sections:
        if raw:mu.mem_write(pe.base+va,pe.b[ptr:ptr+raw])
    mu.mem_map(RETURN,4096);mu.mem_map(BUF,0x20000);mu.mem_map(STACK,0x20000)
    for addr,data in initial:mu.mem_write(addr,data)
    sp=STACK+0x1f008;mu.reg_write(UC_X86_REG_RSP,sp);mu.mem_write(sp,q(RETURN))
    for reg,v in zip((UC_X86_REG_RCX,UC_X86_REG_RDX,UC_X86_REG_R8,UC_X86_REG_R9),args):mu.reg_write(reg,v)
    # Only emulate the proven pure hash/format routines and explicit memory
    # primitive calls. Hash routines may include non-contiguous switch blocks.
    ranges={HASH:(HASH,0xa28000),FORMAT:(FORMAT,0x649300)}
    lo,hi=ranges[entry]
    def hook(m,address,size,_):
        r=address-pe.base
        if address==RETURN:return
        if allow_mem and r in (COPY,SET):
            dst=m.reg_read(UC_X86_REG_RCX);src=m.reg_read(UC_X86_REG_RDX);n=m.reg_read(UC_X86_REG_R8)
            if n>0x10000 or not (BUF<=dst and dst+n<=BUF+0x20000 or STACK<=dst and dst+n<=STACK+0x20000):
                raise RuntimeError("Memory primitive outside scratch")
            if r==COPY:
                if not (BUF<=src and src+n<=BUF+0x20000 or STACK<=src and src+n<=STACK+0x20000):raise RuntimeError("copy source outside scratch")
                data=bytes(m.mem_read(src,n))
            else:data=bytes([src&255])*n
            m.mem_write(dst,data);m.reg_write(UC_X86_REG_RAX,dst)
            rsp=m.reg_read(UC_X86_REG_RSP);ret=struct.unpack("<Q",m.mem_read(rsp,8))[0]
            m.reg_write(UC_X86_REG_RSP,rsp+8);m.reg_write(UC_X86_REG_RIP,ret)
        elif not lo<=r<hi and not (entry==HASH and 0xa26530<=r<0xa268b0):
            raise RuntimeError("Unexpected code edge "+hex(address))
    mu.hook_add(u.UC_HOOK_CODE,hook)
    mu.emu_start(pe.base+entry,RETURN,timeout=5000000,count=LIMIT)
    if mu.reg_read(UC_X86_REG_RIP)!=RETURN:raise RuntimeError("No bounded return")
    return [bytes(mu.mem_read(addr,n)) for addr,n in reads]
def native_hash(pe,data,s1=0,s2=0):
    p1,p2=BUF+0x10000,BUF+0x10008
    result=emulate(pe,HASH,[BUF,len(data),p1,p2],[(BUF,data),(p1,q(s1)),(p2,q(s2))],[(p1,8),(p2,8)],True)
    return tuple(struct.unpack("<Q",x)[0] for x in result)
def format_hash(pe,h1,h2):
    dst=BUF+0x10000
    data=emulate(pe,FORMAT,[BUF,dst],[(BUF,q(h1)+q(h2))],[(dst,32)],False)[0]
    result=data.decode("ascii")
    if not re.fullmatch("[0-9a-fA-F]{32}",result):raise RuntimeError("Formatter produced unexpected bytes "+data.hex())
    return result
def main():
    out=Path(sys.argv[1]).resolve();out.mkdir(exist_ok=True,parents=True)
    summary=[];errors=[]
    with tempfile.TemporaryDirectory(prefix="ck-verify-signatures-",dir=os.environ.get("RUNNER_TEMP")) as t:
        work=Path(t);native=work/"player";burst=work/"burst";managed=work/"managed"
        for d in ("player-input","burst-input","managed-input"):(out/d).mkdir()
        a.extract(Path(os.environ["COREKEEPER_PLAYER_ARCHIVE"]),native,out/"player-input",{"UnityPlayer.dll"},{"UnityPlayer.dll"})
        p=native/"UnityPlayer.dll";pe=PE(p)
        if a.sha(p)!=DLL_SHA:raise RuntimeError("UnityPlayer identity differs")
        a.extract(Path(os.environ["RUNNER_TEMP"])/"lib_burst_generated.7z",burst,out/"burst-input",{"lib_burst_generated.dll"},{"lib_burst_generated.dll"})
        bp=burst/"lib_burst_generated.dll"
        if a.sha(bp)!=BURST_SHA:raise RuntimeError("Burst DLL identity differs")
        exports={n:r for n,r in PE(bp).exports().items() if re.fullmatch(r"[0-9a-fA-F]{32}",n)}
        if len(exports)!=4160:raise RuntimeError("Export inventory mismatch")
        # 48 lengths including all tail sizes, block boundaries, short/long
        # threshold, nonzero seeds, and typical long assembly-qualified names.
        vectors=[]
        lengths=list(range(33))+[47,48,63,64,95,96,127,159,191,192,193,255,256,511,1024]
        for k,n in enumerate(lengths):
            data=bytes((i*73+n*11)&255 for i in range(n))
            s1,s2=(0,0) if k%2==0 else (0x1122334455667788,0xa5a5a5a5f0f0f0f0)
            try:
                actual=native_hash(pe,data,s1,s2);ref=tuple(spookyhash.hash128_pair(data,seed1=s1,seed2=s2))
                vectors.append((n,hex(s1),hex(s2),q(actual[0]).hex()+q(actual[1]).hex(),q(ref[0]).hex()+q(ref[1]).hex(),"PASS" if actual==ref else "FAIL"))
            except Exception as e:
                vectors.append((n,hex(s1),hex(s2),"","","ERROR "+str(e)))
        tsv(out/"hash-vectors.tsv",["length","seed1","seed2","native_le","reference_le","result"],vectors)
        passed=sum(x[-1]=="PASS" for x in vectors)
        summary.append(f"SpookyHash V2 native/reference comparisons={passed}/{len(vectors)}")
        # Known non-symmetric test words identify byte and word order without
        # assuming that Python's integer formatting equals Unity's formatter.
        orders={}
        h1,h2=0x0123456789abcdef,0xfedcba9876543210
        actual=format_hash(pe,h1,h2)
        variants={"le12":(q(h1)+q(h2)).hex(),"le21":(q(h2)+q(h1)).hex(),
                  "be12":f"{h1:016x}{h2:016x}","be21":f"{h2:016x}{h1:016x}"}
        for key,s in variants.items():
            if s==actual.lower():orders[key]=s
        if len(orders)!=1:raise RuntimeError("Unknown formatter byte order: "+actual)
        order=next(iter(orders));upper=actual.isupper()
        def fmt(h1,h2):
            val={"le12":(q(h1)+q(h2)).hex(),"le21":(q(h2)+q(h1)).hex(),
                 "be12":f"{h1:016x}{h2:016x}","be21":f"{h2:016x}{h1:016x}"}[order]
            return val.upper() if upper else val
        format_rows=[]
        for x,y in [(h1,h2),(0,0),(1,0),(0,1),(0x10,0xff),(0xffffffffffffffff,0x1020304050607080)]:
            a1=format_hash(pe,x,y);a2=fmt(x,y)
            format_rows.append((hex(x),hex(y),a1,a2,"PASS" if a1==a2 else "FAIL"))
        tsv(out/"formatter-vectors.tsv",["word1","word2","native","reproduced","result"],format_rows)
        fp=sum(x[-1]=="PASS" for x in format_rows);summary.append(f"Formatter order={order}; uppercase={upper}; vector matches={fp}/{len(format_rows)}")
        (out/"SUMMARY.txt").write_text("\n".join(summary)+"\n")
        if passed!=len(vectors) or fp!=len(format_rows):
            raise RuntimeError("Hash/format validation incomplete; do not compute method mappings")
        # Metadata only: exact assembly names/parameters via Mono public APIs,
        # use installed Mono as a candidate generator, not as Unity's runtime.
        # Extract only DLL entries from verified archive, with existing safe extractor.
        archive=Path(os.environ["RUNNER_TEMP"])/"CoreKeeper.7z"
        import shutil
        seven=shutil.which("7zz") or shutil.which("7z")
        listing=subprocess.check_output([seven,"l","-slt","-ba",str(archive)],timeout=180).decode(errors="replace")
        selected={Path(x.replace("\\","/")).name for x in re.findall(r"(?m)^Path = (.*\.dll)\r?$",listing)}
        required={"Pug.Other.dll","Unity.Entities.dll","Unity.Burst.dll","UnityEngine.CoreModule.dll"}
        a.extract(archive,managed,out/"managed-input",selected,required)
        helper=work/"metadata"
        flags=subprocess.check_output(["pkg-config","--cflags","--libs","mono-2"],text=True).split()
        rc=a.command(["gcc","-O2",a.ROOT/"tools/corekeeper/metadata_burst_signatures.c","-o",helper,*flags],out/"metadata-build.txt",120)
        if rc:raise RuntimeError("Metadata helper compile failed")
        matches=[];all_candidates=[];coverage=[]
        for assembly in ("Pug.Other.dll","Pug.ECS.States.Systems.dll","Unity.Entities.dll","Unity.Transforms.dll","Assembly-CSharp.dll"):
            if not (managed/assembly).is_file():continue
            for mode in ("def","spec"):
                path=out/f"metadata-{assembly}-{mode}.txt"
                rc=a.command([helper,managed,managed/assembly,mode],path,240)
                count=0
                for line in path.read_text(errors="replace").splitlines():
                    cols=line.split("\t")
                    if len(cols)!=3 or cols[0]!=mode or not re.fullmatch("[0-9a-f]{8}",cols[1]):continue
                    signature=cols[2]
                    if "<UNRESOLVED>" in signature or "::" not in signature:continue
                    count+=1;name=fmt(*spookyhash.hash128_pair(signature.encode("utf-8"),seed1=0,seed2=0))
                    all_candidates.append((assembly,mode,cols[1],signature,name))
                    if name in exports:matches.append((assembly,mode,cols[1],signature,name,hex(exports[name])))
                coverage.append((assembly,mode,rc,count))
        tsv(out/"metadata-coverage.tsv",["assembly","table","exit_code","candidates"],coverage)
        tsv(out/"signature-candidates.tsv",["assembly","table","token","signature","hash"],all_candidates)
        tsv(out/"exact-export-matches.tsv",["assembly","table","token","signature","hash","dispatcher_rva"],matches)
        # Negative control: appending a byte changes the hash and is expected not
        # to hit an actual export; no brute-force alternate signature formats.
        negatives=[]
        for assembly,mode,token,sig,h in all_candidates[:100]:
            neg=fmt(*spookyhash.hash128_pair((sig+"!").encode(),seed1=0,seed2=0))
            negatives.append((h,neg,"HIT" if neg in exports else "MISS"))
        tsv(out/"negative-controls.tsv",["candidate_hash","mutated_hash","result"],negatives)
        summary.extend([f"Managed candidates={len(all_candidates)}; exact export matches={len(matches)}; distinct matching hashes={len(set(x[4] for x in matches))}",f"Metadata subprocess success={sum(x[2]==0 for x in coverage)}/{len(coverage)}; negative controls={sum(x[-1]=='MISS' for x in negatives)}/{len(negatives)}","Host Mono metadata-only generation is version-dependent. Exact matches demonstrate signature-to-export association; nonmatches are not proof that a job was not compiled. No game methods executed."])
        if not all_candidates:errors.append("No usable metadata candidates")
        if any(x[2]!=0 for x in coverage):errors.append("Metadata scan partial; inspect per-process logs")
        if any(x[-1]=="HIT" for x in negatives):errors.append("Unexpected negative control hit")
    (out/"SUMMARY.txt").write_text("\n".join(summary+["ERROR "+e for e in errors])+"\n")
    return int(bool(errors))
if __name__=="__main__":sys.exit(main())
