#!/usr/bin/env python3
"""Follow bounded exported native roots to pathfinding data; never sweep arbitrary .text."""
import analyze as a
from audit_burst_slots import PE,tsv,rizin
import capstone as cs
from capstone.x86 import X86_OP_MEM,X86_OP_IMM,X86_REG_RIP
import collections,csv,os,re,sys,tempfile,hashlib
from pathlib import Path

DLL_SHA="ef2af74861b16066d3123bbe66d54bc14e257501b6e4bd436d18910f2586d8fb"
BUDGET=12*1024*1024
MAX_FN=65536
MAX_DEPTH=3
MAX_FNS=35000
TERMS=(b"/github/workspace/unity/Assets/Scripts/ECS/Systems/PathFindSystem.cs",
       b"Best cost to position was not recorded",b"PathFindAStarCD",b"Unknown A* polic")

def rows(path):
    with path.open(encoding="utf-8",newline="") as f:
        return list(csv.DictReader(f,delimiter="\t"))

def literal_ranges(pe):
    result=[]
    for name,va,vs,raw,ptr,flags in pe.sections:
        if name not in (".data",".rdata"):continue
        b=pe.b[ptr:ptr+raw]
        for term in TERMS:
            for m in re.finditer(re.escape(term),b):
                result.append((va+m.start(),va+m.end(),name,term.decode()))
    return sorted(result)

def decode_function(pe,r,end,dis,literals):
    # Traverse local CFG from exact unwind start; conditional branches follow both arms.
    # Direct calls and external tail jumps are recorded, never indirect guessed edges.
    visited=set();queue=[r];edges=[];refs=[];decoded_bytes=0;gaps=0
    while queue:
        start=queue.pop()
        if start in visited or not r<=start<end:continue
        for ins in dis.disasm(pe.read(start,end-start),pe.base+start):
            at=ins.address-pe.base
            if at in visited:break
            if at<r or at+ins.size>end:break
            visited.add(at);decoded_bytes+=ins.size
            nxt=at+ins.size
            groups=ins.groups
            if any(o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP for o in ins.operands):
                for o in ins.operands:
                    if o.type!=X86_OP_MEM or o.mem.base!=X86_REG_RIP:continue
                    target=nxt+o.mem.disp
                    for lo,hi,sec,term in literals:
                        # Prefix matches are marked separately; exact address evidence is retained.
                        if lo-4<=target<hi:
                            refs.append((at,target,lo,term,sec,"literal" if target>=lo else "prefix",
                                         ins.mnemonic+" "+ins.op_str,ins.bytes.hex()))
            if cs.CS_GRP_CALL in groups or cs.CS_GRP_JUMP in groups:
                target=next((o.imm-pe.base for o in ins.operands if o.type==X86_OP_IMM),None)
                if target is not None and pe.executable(target):
                    if cs.CS_GRP_JUMP in groups and r<=target<end:queue.append(target)
                    else:edges.append((at,target,"call" if cs.CS_GRP_CALL in groups else "tail_jump"))
                if cs.CS_GRP_JUMP in groups:
                    if ins.mnemonic not in ("jmp","ljmp") and nxt<end:queue.append(nxt)
                    break
            if cs.CS_GRP_RET in groups or ins.mnemonic in ("int3","ud2","hlt"):break
            if nxt>=end:break
        else:
            gaps+=1
    return edges,refs,decoded_bytes,gaps

def main():
    out=Path(sys.argv[1]).resolve();prior=Path(sys.argv[2]).resolve()
    out.mkdir(exist_ok=True,parents=True)
    summary=[];errors=[]
    with tempfile.TemporaryDirectory(prefix="ck-pathfind-roots-",dir=os.environ.get("RUNNER_TEMP")) as t:
        work=Path(t);dest=work/"native"
        a.extract(Path(os.environ["COREKEEPER_BURST_ARCHIVE"]),dest,out,{"lib_burst_generated.dll"},{"lib_burst_generated.dll"})
        p=dest/"lib_burst_generated.dll";pe=PE(p)
        digest=a.sha(p)
        if digest!=DLL_SHA or (prior/"native-sha256.txt").read_text().strip()!=digest:
            raise RuntimeError("Previous slot report and DLL identity do not match")
        (out/"native-sha256.txt").write_text(digest+"\n")
        ex=pe.exports();uw=pe.unwind()
        dispatch=rows(prior/"dispatcher-slot-candidates.tsv")
        pairs=rows(prior/"initializer-adjacent-pairs.tsv")
        if len(dispatch)!=4160 or len(pairs)!=16637:raise RuntimeError("Unexpected previous audit coverage")
        slots={int(x["slot_rva"],16):(x["hash"],int(x["dispatcher_rva"],16)) for x in dispatch}
        if len(slots)!=4160:raise RuntimeError("Duplicate slots")
        by_hash=collections.defaultdict(list)
        # Verify prior assignment instructions against bytes from this exact PE.
        for x in pairs:
            slot=int(x["slot_rva"],16);target=int(x["native_target_rva"],16)
            lea=int(x["lea_rva"],16);store=int(x["store_rva"],16)
            h,disp=slots[slot]
            if ex[h]!=disp or h!=x["primary_hash_candidates"] or target not in uw:
                raise RuntimeError("Prior root identity mismatch")
            lb=pe.read(lea,7);sb=pe.read(store,7)
            if lb[:3]!=b"\x48\x8d\x05" or sb[:3]!=b"\x48\x89\x05" or lea+7!=store:
                raise RuntimeError("Unexpected initializer instruction encoding")
            if lea+7+int.from_bytes(lb[3:],"little",signed=True)!=target or store+7+int.from_bytes(sb[3:],"little",signed=True)!=slot:
                raise RuntimeError("Prior initializer edge mismatch")
            by_hash[h].append((target,lea,slot))
        if len(by_hash)!=4160:raise RuntimeError("Incomplete primary hash family coverage")
        literals=literal_ranges(pe)
        if not literals:raise RuntimeError("No project literals")
        tsv(out/"literal-ranges.tsv",["start_rva","end_rva","section","literal"],((hex(lo),hex(hi),sec,term) for lo,hi,sec,term in literals))
        dis=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64);dis.detail=True
        # All assigned roots are decoded; deeper traversal starts from only one
        # low-address variant per hash. No assumed SIMD labels.
        roots={r for v in by_hash.values() for r,_,_ in v}
        representative={h:min(v)[0] for h,v in by_hash.items()}
        decode_cache={};skipped=collections.Counter();budget=0;decoded=0;gaps=0
        def get(r):
            nonlocal budget,decoded,gaps
            if r in decode_cache:return decode_cache[r]
            if r not in uw:skipped["missing_unwind"]+=1;return None
            size=uw[r]-r
            if not 0<size<=MAX_FN:skipped["function_size"]+=1;return None
            if len(decode_cache)>=MAX_FNS or budget+size>BUDGET:skipped["budget"]+=1;return None
            budget+=size
            e,f,n,g=decode_function(pe,r,uw[r],dis,literals)
            decoded+=n;gaps+=g
            decode_cache[r]=(e,f)
            return e,f
        for r in sorted(roots):get(r)
        # Breadth first by depth across all hashes, with shared caching.
        # Graph relations retain individual caller instruction and branch kind.
        frontier=sorted(set(representative.values()))
        seen=set(frontier)
        for depth in range(MAX_DEPTH):
            nxt=set()
            for r in frontier:
                item=get(r)
                if item is None:continue
                for _,target,kind in item[0]:
                    if target not in seen:nxt.add(target)
            frontier=sorted(nxt);seen.update(nxt)
        # Decode final depth too; no further expansion.
        for r in frontier:get(r)
        allrefs=[]
        for fn,(edges,refs) in sorted(decode_cache.items()):
            for at,target,lo,term,sec,kind,ins,raw in refs:
                allrefs.append((fn,at,target,lo,term,sec,kind,ins,raw))
        tsv(out/"native-literal-xrefs.tsv",["function_rva","instruction_rva","target_rva","literal_start_rva","literal","section","kind","instruction","raw"],
            ((hex(fn),hex(at),hex(target),hex(lo),term,sec,kind,ins,raw) for fn,at,target,lo,term,sec,kind,ins,raw in allrefs))
        # Reverse graph on verified decoded direct edges; shortest bounded chains to matching functions.
        reverse=collections.defaultdict(list)
        for fn,(edges,refs) in decode_cache.items():
            for at,target,kind in edges:
                if target in decode_cache:reverse[target].append((fn,at,kind))
        root_hashes=collections.defaultdict(set)
        for h,v in by_hash.items():
            for r,lea,slot in v:root_hashes[r].add(h)
        paths=[]
        for ref in allrefs:
            fn,at,target,lo,term,sec,kind,ins,raw=ref
            queue=collections.deque([(fn,[])])
            visited={fn}
            while queue:
                curr,chain=queue.popleft()
                for h in sorted(root_hashes[curr]):
                    paths.append((h,curr,fn,at,term,kind,list(reversed(chain))))
                if len(chain)>=MAX_DEPTH:continue
                for caller,site,edgekind in sorted(reverse[curr]):
                    if caller not in visited:
                        visited.add(caller);queue.append((caller,chain+[(caller,site,curr,edgekind)]))
        tsv(out/"root-to-literal-paths.tsv",["hash","root_rva","literal_function_rva","literal_instruction_rva","literal","kind","direct_edge_chain"],
            ((h,hex(root),hex(fn),hex(at),term,kind,";".join(f"{x:#x}@{s:#x}->{y:#x}:{k}" for x,s,y,k in chain)) for h,root,fn,at,term,kind,chain in paths))
        tsv(out/"coverage.tsv",["metric","value"],[("decoded_functions",len(decode_cache)),("assigned_roots",len(roots)),("decoded_roots",sum(r in decode_cache for r in roots)),("reserved_bytes",budget),("decoded_bytes",decoded),("linear_end_or_gap",gaps),*sorted(skipped.items())])
        # Independent targeted Rizin checks for unique matched instruction sites.
        checked=0;sample_failures=0;ghidra_targets=[]
        for i,ref in enumerate(allrefs[:12]):
            fn,at,target,lo,term,sec,kind,ins,raw=ref
            try:
                result=rizin(pe,at,len(bytes.fromhex(raw)),out/f"rizin-xref-{i:02d}.txt")
                if f"{pe.base+target:x}" not in result.lower():
                    raise RuntimeError("Rizin literal target address not present")
                checked+=1
            except Exception as exc:
                sample_failures+=1;errors.append(f"Rizin {at:#x}: {exc}")
            if uw[fn]-fn<=8192 and fn not in ghidra_targets:ghidra_targets.append(fn)
        summary.append(f"Native DLL SHA-256={digest}; previous slot assignments reverified={len(pairs)}")
        summary.append(f"Literal ranges={len(literals)}; decoded native roots={sum(r in decode_cache for r in roots)}/{len(roots)}; functions={len(decode_cache)}; reserved bytes={budget}/{BUDGET}; decoded bytes={decoded}; depth={MAX_DEPTH}")
        summary.append(f"Direct literal references={len(allrefs)}; root-to-literal paths={len(paths)}; distinct candidate hashes={len(set(x[0] for x in paths))}")
        summary.append(f"Rizin literal xref checks={checked}; failures={sample_failures}; skipped={dict(skipped)}")
        if ghidra_targets:
            chosen=ghidra_targets[:4];project=work/"project";project.mkdir()
            rc=a.command(["bash",a.GHIDRA,project,"CKPathfind","-import",p,"-noanalysis",
                "-scriptPath",a.ROOT/"ghidra_scripts","-postScript","CoreKeeperTargeted.java",
                out/"ghidra-literal-functions.txt",",".join(hex(r) for r in chosen),"none",
                "-log",out/"ghidra.log","-scriptlog",out/"ghidra-script.log","-deleteProject"],
                out/"ghidra-console.txt",900)
            f=out/"ghidra-literal-functions.txt";text=f.read_text(errors="replace") if f.exists() else ""
            n=text.count("\nFUNCTION ")-text.count("DECOMPILE_INCOMPLETE")
            summary.append(f"Ghidra matched-function decompilation={n}/{len(chosen)}")
            if rc or "CK_GHIDRA_COMPLETE" not in text or n!=len(chosen):errors.append("Ghidra matched-function decompilation incomplete")
        else:summary.append("No bounded matched function available for Ghidra decompilation.")
        summary.append("Static literal reachability is not a proof of a specific managed ECS method identity. No global .text sweep. Unvisited functions/indirect edges remain outside coverage.")
    (out/"SUMMARY.txt").write_text("\n".join(summary+["ERROR "+e for e in errors])+"\n")
    return int(bool(errors))
if __name__=="__main__":sys.exit(main())
