#!/usr/bin/env python3
"""Static UnityPlayer icall resolver audit. Evidence-first; no game code execution."""
import analyze as a
from audit_burst_slots import PE,tsv,rizin
import bisect,collections,os,re,struct,sys,tempfile
from pathlib import Path
import capstone as cs
from capstone.x86 import X86_OP_MEM,X86_OP_IMM,X86_OP_REG,X86_REG_RIP,X86_REG_RCX,X86_REG_RDX

TERMS=(b"GetMethodSignature",b"CompileAsyncDelegateMethod",b"GetAsyncCompiledAsyncDelegateMethod",
       b"GetOrCreateSharedMemory",b"BurstCompilerService",b"burst.initialize",
       b"burst_get",b"lib_burst_generated",b"mono_add_internal_call")
MAX_STRINGS=512
MAX_FN=65536
MAX_CANDIDATES=20000
MAX_DECODE=8*1024*1024

def find_strings(pe):
    hits={}
    for sec,va,vs,raw,ptr,flags in pe.sections:
        if sec not in (".rdata",".data"):continue
        data=pe.b[ptr:ptr+raw]
        for term in TERMS:
            for enc in ("ascii","utf-16le"):
                needle=term.decode().encode(enc)
                for m in re.finditer(re.escape(needle),data):
                    step=1 if enc=="ascii" else 2
                    def printable(i):
                        return 0<=i<=len(data)-step and 32<=data[i]<=126 and (step==1 or data[i+1]==0)
                    start=m.start();end=m.end()
                    while start>=step and m.start()-start<512 and printable(start-step):start-=step
                    while end<len(data) and end-m.end()<512 and printable(end):end+=step
                    txt=data[start:end].decode(enc,errors="replace")
                    if len(txt)>512:continue
                    hits[(va+start,enc)]=(sec,va+end,txt)
    if len(hits)>MAX_STRINGS:raise RuntimeError("Relevant string count exceeds bound")
    return hits

def relocated(pe,targets):
    r,size=struct.unpack_from("<II",pe.b,pe.dd+5*8)
    end=r+size;result=[]
    if not r or not size:return result
    while r<end:
        if end-r<8:raise ValueError("Truncated relocation block")
        page,n=struct.unpack("<II",pe.read(r,8))
        if n<8 or n%2 or r+n>end:raise ValueError("Invalid relocation block")
        for (e,) in struct.iter_unpack("<H",pe.read(r+8,n-8)):
            if e>>12!=10:continue
            cell=page+(e&4095);sec=pe.section(cell)
            if not sec or sec[0] not in (".data",".rdata"):continue
            try:t=struct.unpack("<Q",pe.read(cell,8))[0]-pe.base
            except ValueError:continue
            if t in targets:result.append((cell,t))
        r+=n
    return result

def decode(pe,r,end,dis):
    """Follow local direct CFG from unwind entry, retaining decoded instruction boundaries."""
    queue=[r];seen={};unresolved=0
    while queue:
        start=queue.pop()
        if start in seen or not r<=start<end:continue
        for ins in dis.disasm(pe.read(start,end-start),pe.base+start):
            at=ins.address-pe.base;nxt=at+ins.size
            if at in seen or nxt>end:break
            seen[at]=ins
            if cs.CS_GRP_JUMP in ins.groups:
                t=next((o.imm-pe.base for o in ins.operands if o.type==X86_OP_IMM),None)
                if t is not None and r<=t<end:queue.append(t)
                if ins.mnemonic not in ("jmp","ljmp") and nxt<end:queue.append(nxt)
                if t is None:unresolved+=1
                break
            if cs.CS_GRP_RET in ins.groups or ins.mnemonic in ("int3","ud2","hlt") or nxt>=end:break
    return seen,unresolved

def rip_target(pe,ins,op):
    return ins.address-pe.base+ins.size+op.mem.disp if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP else None

def registration_candidates(pe,fn,site,seen,targets):
    # Only straight-line evidence: LEA rcx, name; LEA rdx, executable function;
    # both before a direct/indirect call, no intervening branch or register clobber.
    # This is an ABI-shaped candidate, not automatically proof of Mono registration.
    out=[]
    starts=sorted(x for x in seen if site-48<=x<=site)
    for start in starts:
        rcx=rdx=None;rcx_site=rdx_site=None;at=start
        for k in range(16):
            ins=seen.get(at)
            if ins is None:break
            if cs.CS_GRP_JUMP in ins.groups or cs.CS_GRP_RET in ins.groups:break
            if cs.CS_GRP_CALL in ins.groups:
                if rcx in targets and rdx is not None and pe.executable(rdx) and site in (rcx_site,rdx_site):
                    dest=next((o.imm-pe.base for o in ins.operands if o.type==X86_OP_IMM),None)
                    out.append((fn,rcx_site,rcx,rdx_site,rdx,at,dest,ins.mnemonic+" "+ins.op_str))
                break
            try:_,writes=ins.regs_access()
            except cs.CsError:break
            for reg in writes:
                name=ins.reg_name(reg)
                if name in ("rcx","ecx","cx","cl","ch"):rcx=rcx_site=None
                if name in ("rdx","edx","dx","dl","dh"):rdx=rdx_site=None
            if ins.mnemonic=="lea" and len(ins.operands)==2 and ins.operands[0].type==X86_OP_REG:
                v=rip_target(pe,ins,ins.operands[1])
                if ins.operands[0].reg==X86_REG_RCX:rcx=v;rcx_site=at
                if ins.operands[0].reg==X86_REG_RDX:rdx=v;rdx_site=at
            at+=ins.size
    return out

def main():
    out=Path(sys.argv[1]).resolve();out.mkdir(exist_ok=True,parents=True)
    summary=[];errors=[]
    with tempfile.TemporaryDirectory(prefix="ck-unityplayer-",dir=os.environ.get("RUNNER_TEMP")) as tmp:
        work=Path(tmp);dest=work/"native"
        a.extract(Path(os.environ["COREKEEPER_PLAYER_ARCHIVE"]),dest,out,{"UnityPlayer.dll"},{"UnityPlayer.dll"})
        p=dest/"UnityPlayer.dll";pe=PE(p);digest=a.sha(p)
        (out/"native-sha256.txt").write_text(digest+"\n")
        strings=find_strings(pe)
        tsv(out/"resolver-strings.tsv",["rva","end_rva","section","encoding","text"],((hex(r),hex(end),sec,enc,txt) for (r,enc),(sec,end,txt) in sorted(strings.items())))
        names={r:txt for (r,enc),(sec,end,txt) in strings.items()}
        rel=relocated(pe,names)
        tsv(out/"relocated-name-cells.tsv",["cell_rva","string_rva","text"],((hex(c),hex(r),names[r]) for c,r in rel))
        targets=dict(names);targets.update({c:names[r] for c,r in rel})
        # Data-table hypothesis only: neighbors of relocation-backed name cells.
        adj=[]
        for cell,r in rel:
            for delta in (-16,-8,8,16):
                try:ptr=struct.unpack("<Q",pe.read(cell+delta,8))[0]-pe.base
                except ValueError:continue
                if pe.executable(ptr):adj.append((cell,r,delta,ptr))
        tsv(out/"adjacent-code-pointer-candidates.tsv",["name_cell","string_rva","offset","code_rva","text"],((hex(c),hex(r),d,hex(t),names[r]) for c,r,d,t in adj))
        uw=pe.unwind();starts=sorted(uw);dis=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64);dis.detail=True
        # Fast exact-target prefilter of RIP-relative LEA/MOV encodings in UnityPlayer,
        # not full native analysis and not another scan of Burst. Every candidate
        # must be confirmed at a real instruction boundary from its unwind entry.
        rawhits=[];scan=0
        for sec,va,vs,raw,ptr,flags in pe.sections:
            if not flags&0x20000000:continue
            data=pe.b[ptr:ptr+raw];scan+=len(data)
            for m in re.finditer(rb"(?=([\x48-\x4f][\x8d\x8b][\x05\x0d\x15\x1d\x25\x2d\x35\x3d]....))",data,re.S):
                at=va+m.start();target=at+7+struct.unpack("<i",m.group(1)[3:])[0]
                if target not in targets:continue
                i=bisect.bisect_right(starts,at)-1
                fn=starts[i] if i>=0 and at<uw[starts[i]] else None
                rawhits.append((at,target,fn,m.group(1).hex()))
                if len(rawhits)>MAX_CANDIDATES:raise RuntimeError("Raw candidate bound exceeded")
        tsv(out/"raw-rip-candidates.tsv",["instruction_candidate","target_rva","unwind_start","raw","text"],((hex(at),hex(t),hex(fn) if fn is not None else "",raw,targets[t]) for at,t,fn,raw in rawhits))
        cache={};budget=0;skips=collections.Counter();verified=[];pairs=set()
        for at,target,fn,raw in rawhits:
            if fn is None:skips["no_unwind"]+=1;continue
            if fn not in cache:
                size=uw[fn]-fn
                if not 0<size<=MAX_FN or budget+size>MAX_DECODE:skips["decode_bound"]+=1;continue
                budget+=size;cache[fn]=decode(pe,fn,uw[fn],dis)
            seen,_=cache[fn];ins=seen.get(at)
            if ins is None or ins.bytes.hex()!=raw or not any(rip_target(pe,ins,op)==target for op in ins.operands):
                skips["not_decoded_boundary"]+=1;continue
            verified.append((fn,at,target,ins.mnemonic+" "+ins.op_str,raw))
            pairs.update(registration_candidates(pe,fn,at,seen,targets))
        tsv(out/"verified-name-xrefs.tsv",["function_rva","instruction_rva","target_rva","instruction","raw","text"],((hex(fn),hex(at),hex(t),ins,raw,targets[t]) for fn,at,t,ins,raw in verified))
        ordered=sorted(pairs,key=lambda x:(x[0],x[1],x[5],x[4]))
        tsv(out/"registration-abi-candidates.tsv",["registration_function","name_lea","name_rva","handler_lea","handler_rva","callsite","direct_callee","call","name"],((hex(fn),hex(ns),hex(n),hex(hs),hex(h),hex(c),hex(d) if d is not None else "",op,targets[n]) for fn,ns,n,hs,h,c,d,op in ordered))
        relevant=lambda t:bool(re.search(r"GetMethodSignature|CompileAsyncDelegateMethod|GetAsyncCompiledAsyncDelegateMethod",t,re.I))
        prioritized=sorted(verified,key=lambda x:(not relevant(targets[x[2]]),x[0],x[1]))
        chosen=[];checks=0
        for fn,at,t,ins,raw in prioritized[:12]:
            try:
                data=rizin(pe,at,len(bytes.fromhex(raw)),out/f"rizin-xref-{checks:02d}.txt")
                if f"{pe.base+t:x}" not in data.lower():raise RuntimeError("address not shown")
                checks+=1
            except Exception as exc:errors.append(f"Rizin {at:#x}: {exc}")
        for fn,ns,n,hs,h,c,d,op in ordered:
            if relevant(targets[n]) and h not in chosen and h in uw and uw[h]-h<=8192:chosen.append(h)
        for fn,at,t,ins,raw in prioritized:
            if fn not in chosen and uw[fn]-fn<=8192:chosen.append(fn)
        chosen=chosen[:8]
        tsv(out/"ghidra-targets.tsv",["rva","unwind_end"],((hex(r),hex(uw[r])) for r in chosen))
        if chosen:
            project=work/"project";project.mkdir()
            rc=a.command(["bash",a.GHIDRA,project,"CKPlayer","-import",p,"-noanalysis","-scriptPath",a.ROOT/"ghidra_scripts","-postScript","CoreKeeperTargeted.java",out/"ghidra-resolver.txt",",".join(hex(r) for r in chosen),"none","-log",out/"ghidra.log","-scriptlog",out/"ghidra-script.log","-deleteProject"],out/"ghidra-console.txt",1200)
            f=out/"ghidra-resolver.txt";txt=f.read_text(errors="replace") if f.exists() else ""
            n=txt.count("\nFUNCTION ")-txt.count("DECOMPILE_INCOMPLETE")
            summary.append(f"Ghidra targeted decompilation={n}/{len(chosen)}")
            if rc or "CK_GHIDRA_COMPLETE" not in txt or n!=len(chosen):errors.append("Ghidra target pass incomplete")
        if a.command([a.RZBIN,"-i",p],out/"rizin-imports.txt",180):errors.append("Rizin import inventory failed")
        if a.command([a.RZBIN,"-E",p],out/"rizin-exports.txt",180):errors.append("Rizin export inventory failed")
        summary.extend([f"UnityPlayer SHA-256={digest}",f"Relevant strings={len(strings)}; relocation-backed name cells={len(rel)}; adjacent code pointer candidates={len(adj)}",f"UnityPlayer executable bytes prefiltered={scan}; raw candidates={len(rawhits)}; decoded functions={len(cache)}; bounded bytes={budget}; skipped={dict(skips)}",f"Verified name references={len(verified)}; registration ABI candidates={len(ordered)}; relevant resolver candidates={sum(relevant(targets[x[2]]) for x in ordered)}",f"Independent Rizin checks={checks}/{min(12,len(prioritized))}","ABI-shaped registration and table adjacency remain hypotheses until the callee and exact name-to-handler association are independently validated. No managed-to-Burst mapping claimed."])
    (out/"SUMMARY.txt").write_text("\n".join(summary+["ERROR "+e for e in errors])+"\n")
    return int(bool(errors))

if __name__=="__main__":sys.exit(main())
