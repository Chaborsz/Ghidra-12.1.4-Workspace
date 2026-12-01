#!/usr/bin/env python3
"""Follow exact literal references in exported Burst initializers and relocation-backed data cells."""
import analyze as a
from audit_burst_slots import PE,tsv,rizin
from trace_burst_pathfinding import literal_ranges,DLL_SHA
import capstone as cs
from capstone.x86 import X86_OP_MEM,X86_OP_IMM,X86_REG_RIP
import collections,os,re,struct,sys,tempfile
from pathlib import Path

MAX_BYTES=8*1024*1024
MAX_FN=65536
MAX_DEPTH=2
MAX_RELOCS=2000000

def data_section(pe,r):
    s=pe.section(r)
    return bool(s and s[0] in (".data",".rdata"))

def literal_hit(r,literals):
    return [(lo,term,"literal" if r>=lo else "prefix") for lo,hi,sec,term in literals if lo-4<=r<hi]

def relocated_cells(pe):
    r,size=struct.unpack_from("<II",pe.b,pe.dd+5*8)
    if not r or not size:return {}
    end=r+size;result={};seen=0
    while r<end:
        if end-r<8:raise ValueError("Truncated relocation block")
        page,n=struct.unpack("<II",pe.read(r,8))
        if n<8 or n%2 or r+n>end:raise ValueError("Invalid relocation block")
        for (entry,) in struct.iter_unpack("<H",pe.read(r+8,n-8)):
            if entry>>12!=10:continue
            seen+=1
            if seen>MAX_RELOCS:raise ValueError("Relocation bound exceeded")
            cell=page+(entry&4095)
            if not data_section(pe,cell):continue
            try:target=struct.unpack("<Q",pe.read(cell,8))[0]-pe.base
            except ValueError:continue
            if data_section(pe,target):result[cell]=target
        r+=n
    return result

def analyze_fn(pe,r,end,dis,targets):
    queue=[r];seen=set();refs=[];edges=[];count=0;gaps=0
    while queue:
        start=queue.pop()
        if start in seen or not r<=start<end:continue
        at=start
        for ins in dis.disasm(pe.read(start,end-start),pe.base+start):
            at=ins.address-pe.base
            if at in seen or at+ins.size>end:break
            seen.add(at);count+=ins.size;nxt=at+ins.size
            for op in ins.operands:
                kind=None;target=None
                if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
                    kind="rip_write" if op.access&cs.CS_AC_WRITE else "rip_read_or_address"
                    target=nxt+op.mem.disp
                elif op.type==X86_OP_IMM and not (cs.CS_GRP_JUMP in ins.groups or cs.CS_GRP_CALL in ins.groups):
                    kind="immediate_va";target=op.imm-pe.base
                if target in targets:
                    for lo,term,basis in targets[target]:
                        refs.append((at,target,lo,term,basis,kind,ins.mnemonic+" "+ins.op_str,ins.bytes.hex()))
            if cs.CS_GRP_CALL in ins.groups or cs.CS_GRP_JUMP in ins.groups:
                target=next((x.imm-pe.base for x in ins.operands if x.type==X86_OP_IMM),None)
                if target is not None and pe.executable(target):
                    if cs.CS_GRP_JUMP in ins.groups and r<=target<end:queue.append(target)
                    else:edges.append((at,target))
                if cs.CS_GRP_JUMP in ins.groups:
                    if ins.mnemonic not in ("jmp","ljmp") and nxt<end:queue.append(nxt)
                    break
            if cs.CS_GRP_RET in ins.groups or ins.mnemonic in ("ud2","int3","hlt") or nxt>=end:break
        else:gaps+=1
    return refs,edges,count,gaps

def main():
    out=Path(sys.argv[1]).resolve();out.mkdir(exist_ok=True,parents=True)
    summary=[];errors=[]
    with tempfile.TemporaryDirectory(prefix="ck-burst-statics-",dir=os.environ.get("RUNNER_TEMP")) as t:
        work=Path(t);dest=work/"native"
        a.extract(Path(os.environ["COREKEEPER_BURST_ARCHIVE"]),dest,out,{"lib_burst_generated.dll"},{"lib_burst_generated.dll"})
        p=dest/"lib_burst_generated.dll";pe=PE(p);digest=a.sha(p)
        if digest!=DLL_SHA:raise RuntimeError("Native DLL identity differs")
        (out/"native-sha256.txt").write_text(digest+"\n")
        literals=literal_ranges(pe);targets=collections.defaultdict(set)
        if len(literals)!=10:raise RuntimeError("Unexpected pathfinding literal count")
        for lo,hi,sec,term in literals:
            for r in range(lo-4,hi):targets[r].add((lo,term,"literal_or_prefix"))
        cells=relocated_cells(pe);links=[]
        # Two exact pointer hops, backed by PE DIR64 relocations. No guessed raw addresses.
        for depth in (1,2):
            additions=[]
            for cell,target in cells.items():
                if cell in targets or target not in targets:continue
                for lo,term,basis in targets[target]:
                    additions.append((cell,target,lo,term,depth))
            for cell,target,lo,term,d in additions:
                targets[cell].add((lo,term,"relocation_hop_"+str(d)))
                links.append((cell,target,lo,term,d))
        tsv(out/"relocated-literal-links.tsv",["cell_rva","target_rva","literal_rva","literal","hops"],((hex(c),hex(t),hex(l),n,d) for c,t,l,n,d in links))
        ex=pe.exports();uw=pe.unwind()
        families=collections.defaultdict(list)
        for name,r in ex.items():
            m=re.fullmatch(r"burst\.initialize\.(statics|externals)\.([0-9a-fA-F]{32})_(avx2?|x64_sse[24])",name)
            if m:families[r].append((name,*m.groups()))
        expected=sum(map(len,families.values()))
        if expected!=33280:raise RuntimeError("Unexpected initializer export count "+str(expected))
        dis=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64);dis.detail=True
        cache={};budget=0;decoded=0;gaps=0;skips=collections.Counter()
        def get(r):
            nonlocal budget,decoded,gaps
            if r in cache:return cache[r]
            if r not in uw:skips["missing_unwind"]+=1;return None
            size=uw[r]-r
            if not 0<size<=MAX_FN:skips["function_size"]+=1;return None
            if budget+size>MAX_BYTES:skips["budget"]+=1;return None
            budget+=size
            refs,edges,n,g=analyze_fn(pe,r,uw[r],dis,targets)
            decoded+=n;gaps+=g;cache[r]=(refs,edges)
            return cache[r]
        for r in sorted(families):get(r)
        front=set(families);visited=set(front)
        for depth in range(MAX_DEPTH):
            nxt=set()
            for r in front:
                q=get(r)
                if q:
                    for at,target in q[1]:
                        if target not in visited:nxt.add(target)
            front=sorted(nxt);visited.update(nxt)
        for r in front:get(r)
        refs=[];reverse=collections.defaultdict(list)
        for fn,(hits,edges) in sorted(cache.items()):
            for hit in hits:refs.append((fn,*hit))
            for at,target in edges:
                if target in cache:reverse[target].append((fn,at))
        tsv(out/"initializer-literal-xrefs.tsv",["function_rva","instruction_rva","operand_target_rva","literal_rva","literal","basis","access","instruction","raw"],((hex(fn),hex(at),hex(target),hex(lo),term,basis,kind,ins,raw) for fn,at,target,lo,term,basis,kind,ins,raw in refs))
        paths=[]
        for fn,at,target,lo,term,basis,kind,ins,raw in refs:
            queue=collections.deque([(fn,[])]);seen={fn}
            while queue:
                curr,chain=queue.popleft()
                for name,role,h,simd in families.get(curr,[]):
                    paths.append((h,role,simd,curr,fn,at,target,lo,term,basis,kind,list(reversed(chain))))
                if len(chain)>=MAX_DEPTH:continue
                for caller,site in reverse[curr]:
                    if caller not in seen:
                        seen.add(caller);queue.append((caller,chain+[(caller,site,curr)]))
        tsv(out/"initializer-to-literal-paths.tsv",["hash","initializer_kind","simd","initializer_rva","function_rva","instruction_rva","operand_target_rva","literal_rva","literal","basis","access","direct_call_chain"],((h,role,simd,hex(r),hex(fn),hex(at),hex(target),hex(lo),term,basis,kind,";".join(f"{x:#x}@{s:#x}->{y:#x}" for x,s,y in chain)) for h,role,simd,r,fn,at,target,lo,term,basis,kind,chain in paths))
        summary.extend([f"Native DLL SHA-256={digest}",f"Literal ranges={len(literals)}; data relocations={len(cells)}; exact relocation links={len(links)}",f"Initializer exports={expected}; distinct starts={len(families)}; decoded starts={sum(r in cache for r in families)}; total functions={len(cache)}; reserved bytes={budget}/{MAX_BYTES}; decoded bytes={decoded}; decode gaps={gaps}; skipped={dict(skips)}",f"Literal/relocation operand references={len(refs)}; initializer paths={len(paths)}; distinct associated hashes={len(set(x[0] for x in paths))}"])
        if any(r not in cache for r in families):errors.append("Incomplete initializer coverage")
        checked=0;seen=set();chosen=[]
        for fn,at,target,lo,term,basis,kind,ins,raw in refs:
            if at in seen:continue
            if len(seen)>=12:break
            seen.add(at)
            try:
                text=rizin(pe,at,len(bytes.fromhex(raw)),out/f"rizin-xref-{checked:02d}.txt")
                if f"{pe.base+target:x}" not in text.lower():raise RuntimeError("target address not shown")
                checked+=1
            except Exception as exc:errors.append(f"Rizin xref {at:#x}: {exc}")
            if fn not in chosen and uw[fn]-fn<=8192:chosen.append(fn)
        summary.append(f"Independent Rizin xrefs checked={checked}/{len(seen)}")
        if chosen:
            chosen=chosen[:4];project=work/"project";project.mkdir()
            rc=a.command(["bash",a.GHIDRA,project,"CKStatics","-import",p,"-noanalysis","-scriptPath",a.ROOT/"ghidra_scripts","-postScript","CoreKeeperTargeted.java",out/"ghidra-literal-initializers.txt",",".join(hex(r) for r in chosen),"none","-log",out/"ghidra.log","-scriptlog",out/"ghidra-script.log","-deleteProject"],out/"ghidra-console.txt",900)
            f=out/"ghidra-literal-initializers.txt";text=f.read_text(errors="replace") if f.exists() else ""
            n=text.count("\nFUNCTION ")-text.count("DECOMPILE_INCOMPLETE")
            summary.append(f"Ghidra matched functions decompiled={n}/{len(chosen)}")
            if rc or "CK_GHIDRA_COMPLETE" not in text or n!=len(chosen):errors.append("Ghidra targeted pass incomplete")
        summary.append("Initializer association and literal reachability are not proof of exact managed method identity. No global .text scan.")
    (out/"SUMMARY.txt").write_text("\n".join(summary+["ERROR "+e for e in errors])+"\n",encoding="utf-8")
    return int(bool(errors))
if __name__=="__main__":sys.exit(main())
