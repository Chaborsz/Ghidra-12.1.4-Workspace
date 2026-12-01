#!/usr/bin/env python3
"""Identify parallel icall tables and inspect exact native Burst resolver edges.
Never executes UnityPlayer; table length alone is not evidence of registration.
"""
import analyze as a
from audit_burst_slots import PE,tsv,rizin
from audit_unityplayer import decode,rip_target,find_strings
import capstone as cs
from capstone.x86 import X86_OP_IMM,X86_OP_MEM
import bisect,collections,os,re,struct,sys,tempfile
from pathlib import Path

DLL_SHA="aa5ef8a7b0c570dfe63d2e019b5feb2b32d3face4114bab6f5093ec152eaa943"
BURST_TABLE=0x1a6acb0
BURST_NAMES=12
# These are direct edges or code addresses observed in the prior Ghidra report.
SEEDS={0x2d73f0:"CompileAsync direct callee",0x2d5f10:"Burst initialize callback",
       0x2d65e0:"burst_get_dispatch_info registered handler",
       0x2d9260:"native callback dictionary helper",0x756a20:"Mono API resolver"}
MAX_FUNCTIONS=256
MAX_BYTES=4*1024*1024
MAX_FN=131072

def all_dir64(pe):
    r,size=struct.unpack_from("<II",pe.b,pe.dd+5*8)
    end=r+size;result={}
    if not r or not size: return result
    while r<end:
        if end-r<8:raise ValueError("Truncated relocations")
        page,n=struct.unpack("<II",pe.read(r,8))
        if n<8 or n%2 or r+n>end:raise ValueError("Invalid relocation block")
        for (entry,) in struct.iter_unpack("<H",pe.read(r+8,n-8)):
            if entry>>12!=10:continue
            cell=page+(entry&4095);s=pe.section(cell)
            if not s or s[0] not in (".data",".rdata"):continue
            try:target=struct.unpack("<Q",pe.read(cell,8))[0]-pe.base
            except ValueError:continue
            if pe.section(target):result[cell]=target
        r+=n
    return result

def string_at(pe,r):
    s=pe.section(r)
    if not s or s[0] not in (".data",".rdata"):return ""
    try:
        n=min(512,s[1]+s[3]-r)
        if n<=0:return ""
        b=pe.read(r,n);i=b.find(b"\0")
        if i<=0:return ""
        t=b[:i].decode("ascii")
    except (ValueError,UnicodeDecodeError):return ""
    return t if re.fullmatch(r"[ -~]+",t) else ""

def runs(items):
    run=[]
    for cell in sorted(items):
        if run and cell!=run[-1]+8:
            yield run;run=[]
        run.append(cell)
    if run:yield run

def fmt(n):return "" if n is None else hex(n)

def main():
    out=Path(sys.argv[1]).resolve();out.mkdir(exist_ok=True,parents=True)
    summary=[];errors=[]
    with tempfile.TemporaryDirectory(prefix="ck-icall-tables-",dir=os.environ.get("RUNNER_TEMP")) as t:
        work=Path(t);dest=work/"native"
        a.extract(Path(os.environ["COREKEEPER_PLAYER_ARCHIVE"]),dest,out,{"UnityPlayer.dll"},{"UnityPlayer.dll"})
        p=dest/"UnityPlayer.dll";pe=PE(p);digest=a.sha(p)
        if digest!=DLL_SHA:raise RuntimeError("UnityPlayer identity differs")
        (out/"native-sha256.txt").write_text(digest+"\n")
        reloc=all_dir64(pe);names={}
        for cell,target in reloc.items():
            txt=string_at(pe,target)
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.$+/<>\x60\[\],]*::[A-Za-z_][A-Za-z0-9_.$+/<>\x60\[\],]*",txt):
                names[cell]=txt
        burst_cells=[BURST_TABLE+8*i for i in range(BURST_NAMES)]
        if not all(names.get(c,"").startswith("Unity.Burst.LowLevel.BurstCompilerService::") for c in burst_cells):
            raise RuntimeError("Prior twelve-entry name table not reproduced")
        name_runs=list(runs(names))
        nr=next(x for x in name_runs if all(c in x for c in burst_cells))
        if len(nr)>200000:raise RuntimeError("Unexpected name table length")
        tsv(out/"name-table.tsv",["index","cell_rva","string_rva","name"],
            ((i,hex(c),hex(reloc[c]),names[c]) for i,c in enumerate(nr)))
        code={c:r for c,r in reloc.items() if pe.executable(r)}
        crs=[x for x in runs(code) if len(x)>=BURST_NAMES]
        # Preserve every plausible table boundary; do not equate adjacency or length with identity.
        tsv(out/"code-pointer-runs.tsv",["start_rva","end_rva","length","distance_to_names"],
            ((hex(x[0]),hex(x[-1]+8),len(x),x[0]-nr[0]) for x in crs))
        # Candidate paired arrays have the exact same length, or consist of a large
        # run touching the name-table boundary. A shifted subarray is unproven.
        same=[x for x in crs if len(x)==len(nr)]
        near=[x for x in crs if abs(x[0]-nr[0])<=0x20000 or abs(x[-1]-nr[-1])<=0x20000]
        table_candidates={x[0]:x for x in same+near}
        if len(table_candidates)>2048:raise RuntimeError("Too many table candidates")
        targets={nr[0]:"name run start",nr[-1]:"name run last",BURST_TABLE:"Burst name subgroup"}
        for r,x in table_candidates.items():
            targets[r]="candidate code run start"
            targets[x[-1]]="candidate code run last"
        # Also find relocated references to the bases, independently of code refs.
        table_cells=[(c,r,targets[r]) for c,r in reloc.items() if r in targets]
        tsv(out/"relocated-table-base-cells.tsv",["cell_rva","target_rva","role"],
            ((hex(c),hex(r),kind) for c,r,kind in table_cells))
        target_roles=dict(targets)
        for c,r,role in table_cells:target_roles[c]="pointer to "+role
        # Exact operand-target prefilter over UnityPlayer executable sections, not a
        # full disassembly. This differs from the preceding name-string search.
        uw=pe.unwind();starts=sorted(uw)
        rawhits=[];scanned=0
        for sec,va,vs,raw,ptr,flags in pe.sections:
            if not flags&0x20000000:continue
            b=pe.b[ptr:ptr+raw];scanned+=len(b)
            for m in re.finditer(rb"(?=([\x48-\x4f][\x8d\x8b][\x05\x0d\x15\x1d\x25\x2d\x35\x3d]....))",b,re.S):
                at=va+m.start();target=at+7+struct.unpack("<i",m.group(1)[3:])[0]
                if target not in target_roles:continue
                ix=bisect.bisect_right(starts,at)-1
                fn=starts[ix] if ix>=0 and at<uw[starts[ix]] else None
                rawhits.append((at,target,fn,m.group(1).hex()))
                if len(rawhits)>10000:raise RuntimeError("Candidate bound exceeded")
        dis=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64);dis.detail=True
        cache={};skipped=collections.Counter();budget=0
        def get(fn):
            nonlocal budget
            if fn in cache:return cache[fn]
            if fn not in uw:skipped["missing_unwind"]+=1;return None
            size=uw[fn]-fn
            if size<=0 or size>MAX_FN or len(cache)>=MAX_FUNCTIONS or budget+size>MAX_BYTES:
                skipped["decode_bound"]+=1;return None
            budget+=size;cache[fn]=decode(pe,fn,uw[fn],dis)[0]
            return cache[fn]
        verified=[]
        for at,target,fn,raw in rawhits:
            if fn is None:skipped["no_unwind"]+=1;continue
            seen=get(fn)
            if seen is None:continue
            ins=seen.get(at)
            if ins is None or ins.bytes.hex()!=raw or not any(rip_target(pe,ins,op)==target for op in ins.operands):
                skipped["not_decoded_boundary"]+=1;continue
            verified.append((fn,at,target,ins.mnemonic+" "+ins.op_str,raw))
        tsv(out/"verified-table-xrefs.tsv",["function_rva","instruction_rva","target_rva","role","instruction","raw"],
            ((hex(fn),hex(at),hex(t),target_roles[t],ins,raw) for fn,at,t,ins,raw in verified))
        # Co-reference is a candidate only, pending indexed-loop proof.
        by_fn=collections.defaultdict(set)
        for fn,at,target,ins,raw in verified:
            by_fn[fn].add(target)
            if target in reloc:by_fn[fn].add(reloc[target])
        pairs=[]
        for fn,refs in by_fn.items():
            if not refs.intersection({nr[0],nr[-1],BURST_TABLE}):continue
            for base,run in table_candidates.items():
                if base in refs or run[-1] in refs:pairs.append((fn,base,len(run),len(nr)))
        tsv(out/"paired-table-coreferences.tsv",["function_rva","code_run_start","code_run_length","name_run_length"],
            ((hex(fn),hex(base),n,m) for fn,base,n,m in pairs))
        candidates=[]
        for fn,base,n,m in pairs:
            if n!=m:continue
            for i,c in enumerate(nr):
                if c in burst_cells:candidates.append((fn,i,c,base+8*i,code[base+8*i],names[c]))
        tsv(out/"same-index-handler-candidates.tsv",["coreferencing_function","index","name_cell","code_cell","handler_rva","name"],
            ((hex(fn),i,hex(c),hex(k),hex(r),n) for fn,i,c,k,r,n in candidates))
        # Record direct calls and referenced pointer cells in proven resolver roots.
        edge_rows=[];root_rows=[]
        for fn,why in SEEDS.items():
            seen=get(fn)
            root_rows.append((hex(fn),why,"DECODED" if seen is not None else "NO_BOUNDED_DECODE"))
            if seen is None:continue
            for at,ins in sorted(seen.items()):
                if cs.CS_GRP_CALL in ins.groups or cs.CS_GRP_JUMP in ins.groups:
                    imm=next((o.imm-pe.base for o in ins.operands if o.type==X86_OP_IMM),None)
                    mem=next((rip_target(pe,ins,o) for o in ins.operands if rip_target(pe,ins,o) is not None),None)
                    if imm is not None and fn<=imm<uw[fn] and cs.CS_GRP_JUMP in ins.groups:continue
                    edge_rows.append((fn,at,imm,mem,ins.mnemonic+" "+ins.op_str))
        tsv(out/"resolver-seeds.tsv",["rva","evidence","status"],root_rows)
        tsv(out/"resolver-edges.tsv",["function_rva","instruction_rva","direct_target_rva","indirect_pointer_rva","instruction"],
            ((hex(fn),hex(at),fmt(imm),fmt(mem),op) for fn,at,imm,mem,op in edge_rows))
        # Decompile co-referencing registration functions first, then known resolver roots.
        chosen=[]
        for fn in [x[0] for x in pairs]+[x[0] for x in candidates]+list(SEEDS):
            if fn in uw and 0<uw[fn]-fn<=16384 and fn not in chosen:chosen.append(fn)
            if len(chosen)>=10:break
        tsv(out/"ghidra-targets.tsv",["rva","unwind_end"],((hex(fn),hex(uw[fn])) for fn in chosen))
        checks=0
        for fn,at,target,ins,raw in verified[:12]:
            try:
                data=rizin(pe,at,len(bytes.fromhex(raw)),out/f"rizin-table-xref-{checks:02d}.txt")
                if f"{pe.base+target:x}" not in data.lower():raise RuntimeError("target not displayed")
                checks+=1
            except Exception as e:errors.append(f"Rizin {at:#x}: {e}")
        # Bounded root entry sample independent of Ghidra.
        for fn in SEEDS:
            if fn in uw and 0<uw[fn]-fn<=MAX_FN:
                try:rizin(pe,fn,min(128,uw[fn]-fn),out/f"rizin-resolver-{fn:x}.txt")
                except Exception as e:errors.append(f"Rizin root {fn:#x}: {e}")
        if chosen:
            project=work/"project";project.mkdir()
            rc=a.command(["bash",a.GHIDRA,project,"CKIcalls","-import",p,"-noanalysis",
                "-scriptPath",a.ROOT/"ghidra_scripts","-postScript","CoreKeeperTargeted.java",
                out/"ghidra-icalls.txt",",".join(hex(r) for r in chosen),"none",
                "-log",out/"ghidra.log","-scriptlog",out/"ghidra-script.log","-deleteProject"],out/"ghidra-console.txt",1200)
            f=out/"ghidra-icalls.txt";text=f.read_text(errors="replace") if f.exists() else ""
            n=text.count("\nFUNCTION ")-text.count("DECOMPILE_INCOMPLETE")
            summary.append(f"Ghidra target decompilation={n}/{len(chosen)}")
            if rc or "CK_GHIDRA_COMPLETE" not in text or n!=len(chosen):errors.append("Ghidra incomplete")
        summary.extend([f"UnityPlayer SHA-256={digest}",f"DIR64 data cells={len(reloc)}; icall-shaped name cells={len(names)}; containing name run={nr[0]:#x}..{nr[-1]+8:#x}; entries={len(nr)}; Burst offset index={nr.index(BURST_TABLE)}",
            f"Code-pointer runs >=12={len(crs)}; same length={len(same)}; candidate runs={len(table_candidates)}",
            f"Targeted table references={len(verified)}; table co-reference candidates={len(pairs)}; same-index handler candidates={len(candidates)}; independent Rizin checks={checks}/{min(12,len(verified))}",
            f"Known resolver roots decoded={sum(x[2]=='DECODED' for x in root_rows)}/{len(SEEDS)}; direct/indirect edge records={len(edge_rows)}; decoded functions={len(cache)}; bounded bytes={budget}; skipped={dict(skipped)}",
            "No exact name-to-handler mapping claimed without indexed registration-loop proof; direct resolver edges remain distinct from hash identity."])
    (out/"SUMMARY.txt").write_text("\n".join(summary+["ERROR "+e for e in errors])+"\n",encoding="utf-8")
    return int(bool(errors))
if __name__=="__main__":sys.exit(main())
