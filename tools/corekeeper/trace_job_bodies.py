#!/usr/bin/env python3
"""Trace exact closed job producer exports, slot assignments and reachable native bodies."""
import analyze as a
from audit_burst_slots import PE,tsv
from audit_unityplayer import decode,rip_target
from audit_burst_hash import verified_rizin_sample
import capstone as cs
from capstone.x86 import X86_OP_IMM,X86_OP_REG
import csv,collections,os,sys,tempfile
from pathlib import Path

BURST_SHA="ef2af74861b16066d3123bbe66d54bc14e257501b6e4bd436d18910f2586d8fb"
PROOFS={"generic-export-matches.tsv":"28af0f0ddbb7f904aa0122fdf27bd847e45ae0ddca0396436f339977be63dc54",
"dispatcher-slot-candidates.tsv":"122930b5916463a48732ce6b4626c814b1018d938c2f0ba8df9455174b948dbd",
"initializer-adjacent-pairs.tsv":"cce3638923f8e0b60447f391a26f1fdd386115e239a070a20d6444ef84556357"}
def read(p):
    if a.sha(p)!=PROOFS[p.name]:raise RuntimeError("Prior report identity differs: "+p.name)
    with p.open(newline="",encoding="utf-8") as f:return list(csv.DictReader(f,delimiter="\t"))
def h(x):return int(x,16)
def main():
    out=Path(sys.argv[1]).resolve();out.mkdir(exist_ok=True,parents=True)
    matches=read(Path(sys.argv[2])/"generic-export-matches.tsv")
    slots=read(Path(sys.argv[3])/"dispatcher-slot-candidates.tsv")
    pairs=read(Path(sys.argv[3])/"initializer-adjacent-pairs.tsv")
    assert len(matches)==3 and len({x["hash"] for x in matches})==3 and len({x["job"] for x in matches})==3
    errors=[];summary=[]
    with tempfile.TemporaryDirectory(prefix="ck-job-bodies-",dir=os.environ.get("RUNNER_TEMP")) as t:
        work=Path(t);dest=work/"native"
        a.extract(Path(os.environ["COREKEEPER_BURST_ARCHIVE"]),dest,out,{"lib_burst_generated.dll"},{"lib_burst_generated.dll"})
        p=dest/"lib_burst_generated.dll"
        if a.sha(p)!=BURST_SHA:raise RuntimeError("Native identity mismatch")
        pe=PE(p);uw=pe.unwind();ex=pe.exports()
        dis=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64);dis.detail=True
        named=[];edges=[];cache={};checks=0;all_roots=[];root_labels=collections.defaultdict(set)
        skipped={};budget=[0];datarefs=[]
        def inspect(r):
            if r in cache:return cache[r]
            end=uw.get(r)
            if end is None or not 0<end-r<=262144 or budget[0]+end-r>8*1024*1024 or len(cache)>=256:
                skipped[r]='no unwind' if end is None else 'function or total budget'
                return None
            budget[0]+=end-r
            seen,unresolved=decode(pe,r,end,dis)
            cache[r]=(seen,unresolved)
            with (out/f"native-{r:x}.txt").open("w") as f:
                for at,i in sorted(seen.items()):f.write(f"{at:#x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}\n")
            return cache[r]
        for m in matches:
            key=m["hash"];r=h(m["dispatcher_rva"])
            if ex.get(key)!=r:raise RuntimeError("Named export mismatch "+key)
            s=[x for x in slots if x["hash"]==key]
            if len(s)!=1:raise RuntimeError("Expected one slot for "+key)
            s=s[0];slot=h(s["slot_rva"]);at=h(s["instruction_candidate_rva"])
            seen,_=inspect(r);i=seen.get(at)
            if i is None or i.bytes.hex()!=s["raw"] or not (cs.CS_GRP_CALL in i.groups or cs.CS_GRP_JUMP in i.groups) or not any(rip_target(pe,i,o)==slot for o in i.operands):
                raise RuntimeError("Dispatcher instruction mismatch "+key)
            roots=sorted([x for x in pairs if h(x["slot_rva"])==slot],key=lambda x:h(x["lea_rva"]))
            if len(roots)!=4:raise RuntimeError("Expected four assignments "+key)
            for idx,x in enumerate(roots):
                l=h(x["lea_rva"]);st=h(x["store_rva"]);target=h(x["native_target_rva"])
                ins=list(dis.disasm(pe.read(l,st-l+7),pe.base+l))
                if len(ins)!=2 or ins[0].mnemonic!="lea" or ins[1].mnemonic!="mov" or ins[1].address!=pe.base+st or ins[0].operands[0].type!=X86_OP_REG or ins[1].operands[1].type!=X86_OP_REG or ins[0].operands[0].reg!=ins[1].operands[1].reg or rip_target(pe,ins[0],ins[0].operands[1])!=target or rip_target(pe,ins[1],ins[1].operands[0])!=slot:
                    raise RuntimeError("Assignment mismatch "+key)
                named.append((m["job"],key,m["signature"],hex(r),hex(slot),idx,hex(l),hex(st),hex(target)))
                root_labels[target].add(key);all_roots.append(target)
            try:verified_rizin_sample(pe,r,uw[r]-r,out/f"rizin-dispatcher-{r:x}.txt",dis);checks+=1
            except Exception as e:errors.append(str(e))
        tsv(out/"job-native-assignments.tsv",["job","hash","signature","dispatcher_rva","slot_rva","initializer_order","lea_rva","store_rva","native_root"],named)
        # Follow the actual short wrapper's direct call or tail-jump. Do not guess
        # an ISA from RVA order. One additional bounded level for each direct body.
        first=set();second=set();root_count=0
        def trace(r,depth):
            val=inspect(r)
            if val is None:return False
            seen,unresolved=val
            for at,i in sorted(seen.items()):
                for o in i.operands:
                    v=rip_target(pe,i,o)
                    if v is None:continue
                    sec=pe.section(v)
                    if sec is None or sec[0] not in (".rdata",".data"):continue
                    try:raw=pe.read(v,16)
                    except ValueError:continue
                    datarefs.append((depth,hex(r),hex(at),hex(v),raw.hex(),repr(raw)))
                if not (cs.CS_GRP_CALL in i.groups or cs.CS_GRP_JUMP in i.groups):continue
                target=next((o.imm-pe.base for o in i.operands if o.type==X86_OP_IMM),None)
                if target is not None and r<=target<uw[r] and cs.CS_GRP_JUMP in i.groups:continue
                slot=next((v for o in i.operands if (v:=rip_target(pe,i,o)) is not None),None)
                edges.append((depth,hex(r),hex(at),hex(target) if target is not None else "",hex(slot) if slot is not None else "",i.mnemonic+" "+i.op_str))
                if target is not None and pe.executable(target):
                    if depth==0:first.add(target)
                    elif depth==1:second.add(target)
            return True
        for r in sorted(set(all_roots)):
            if trace(r,0):root_count+=1
        body_count=0
        for r in sorted(first)[:112]:
            if trace(r,1):body_count+=1
        child_count=0
        second-=set(all_roots)|first
        for r in sorted(second)[:192]:
            if trace(r,2):child_count+=1
        tsv(out/"job-data-references.tsv",["depth","function","site","data_rva","bytes16","repr"],datarefs)
        tsv(out/"skipped-functions.tsv",["rva","reason"],((hex(r),v) for r,v in sorted(skipped.items())))
        tsv(out/"job-native-edges.tsv",["depth","function_rva","instruction_rva","direct_target","indirect_slot","instruction"],edges)
        # Decompile all bounded root wrappers, plus a bounded representative
        # first-level body per named hash, not every function in the library.
        chosen=[r for r in sorted(set(all_roots)) if r in cache]
        body_targets=[r for r in sorted(first) if r in cache]
        # All four variants of each producer's immediate body, plus at most four
        # largest decoded direct children per job to expose inlined algorithms
        # and candidate user-body calls. Size is selection only, not identity.
        child_targets=[]
        for m in matches:
            roots={r for r,labels in root_labels.items() if m["hash"] in labels}
            bodies={h(e[3]) for e in edges if e[0]==0 and h(e[1]) in roots and e[3]}
            children={h(e[3]) for e in edges if e[0]==1 and h(e[1]) in bodies and e[3] and h(e[3]) in cache and h(e[3]) in second}
            child_targets.extend(sorted(children,key=lambda r:(-(uw[r]-r),r))[:4])
        chosen=list(dict.fromkeys(chosen+body_targets+child_targets))
        for r in body_targets:
            try:verified_rizin_sample(pe,r,uw[r]-r,out/f"rizin-body-{r:x}.txt",dis)
            except Exception as e:errors.append(str(e))
        
        tsv(out/"ghidra-targets.tsv",["rva","basis"],((hex(r),"named root" if r in root_labels else "immediate producer body" if r in first else "bounded direct child candidate") for r in chosen))
        project=work/"project";project.mkdir()
        rc=a.command(["bash",a.GHIDRA,project,"CKJobBodies","-import",p,"-noanalysis","-scriptPath",a.ROOT/"ghidra_scripts","-postScript","CoreKeeperTargeted.java",out/"ghidra-job-bodies.txt",",".join(hex(r) for r in chosen),"none","-log",out/"ghidra.log","-scriptlog",out/"ghidra-script.log","-deleteProject"],out/"ghidra-console.txt",1800)
        f=out/"ghidra-job-bodies.txt";txt=f.read_text(errors="replace") if f.exists() else ""
        n=txt.count("\nFUNCTION ")-txt.count("DECOMPILE_INCOMPLETE")
        if rc or "CK_GHIDRA_COMPLETE" not in txt or n!=len(chosen):errors.append("Ghidra target pass incomplete")
        summary.extend([f"Named exports={len(matches)}; byte-verified assignments={len(named)}; distinct roots={len(set(all_roots))}",
            f"Rizin dispatcher checks={checks}/{len(matches)}; decoded root functions={root_count}/{len(set(all_roots))}; first-level bodies decoded={body_count}/{len(first)}",
            f"Second-level decoded={child_count}/{len(second)}; reserved bytes={budget[0]}; data refs={len(datarefs)}; skipped={len(skipped)}",
            f"Native edge records={len(edges)}; Ghidra={n}/{len(chosen)}",
            "Initializer order does not identify ISA or runtime-selected implementation. Exact producer entry associations are proven. User Execute may be inlined; compare decompilation to managed contracts before labeling internal regions or claiming algorithm equivalence."])
    (out/"SUMMARY.txt").write_text("\n".join(summary+["ERROR "+e for e in errors])+"\n")
    return int(bool(errors))
if __name__=="__main__":sys.exit(main())
