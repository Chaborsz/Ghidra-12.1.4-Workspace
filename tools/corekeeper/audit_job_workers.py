#!/usr/bin/env python3
"""Audit the per-entity workers reached by the three exact job producers."""
import analyze as a
from audit_burst_slots import PE,tsv
from audit_unityplayer import decode,rip_target
from audit_burst_hash import verified_rizin_sample
import capstone as cs
from capstone.x86 import X86_OP_IMM
import collections,csv,os,re,struct,sys,tempfile
from pathlib import Path

BURST_SHA="ef2af74861b16066d3123bbe66d54bc14e257501b6e4bd436d18910f2586d8fb"
PROOFS={"job-native-assignments.tsv":"dc59cf475aa8de68218729bdbc7034815cab8367f6ec3511fdc15429ee7d1e74",
"job-native-edges.tsv":"09945ef1708f7dcae637d0f8d05412000a3101649f10d3275588cc18acfb3df2",
"cil.txt":"28ddd395dd34c1feaea66607892e03a58e40e2a8aaed07cc670453baacc013c7"}
def checked(p):
    if a.sha(p)!=PROOFS[p.name]:raise RuntimeError("Prior report identity differs: "+str(p))
    return p
def rows(p):
    with checked(p).open(newline="",encoding="utf-8") as f:return list(csv.DictReader(f,delimiter="\t"))
def h(s):return int(s,16)
def main():
    out,prior,managed=map(lambda s:Path(s).resolve(),sys.argv[1:4]);out.mkdir(exist_ok=True,parents=True)
    assignments=rows(prior/"job-native-assignments.tsv");edges=rows(prior/"job-native-edges.tsv")
    cil=checked(managed/"current/Pug.Other.dll/cil.txt").read_text(errors="replace")
    il=[]
    for section in re.split(r"(?m)(?=^METHOD )",cil):
        if re.match(r"METHOD \('(?:BfsJob|AStarJob|VisualSmoothFollowJob)', '(?:Execute|PathFindBfs|PathFindAStar)'",section):il.append(section)
    if len(il)!=8:raise RuntimeError("Expected eight managed bodies")
    (out/"managed-job-contracts.txt").write_text("\n".join(il))
    errors=[];summary=[]
    with tempfile.TemporaryDirectory(prefix="ck-job-workers-",dir=os.environ.get("RUNNER_TEMP")) as t:
        work=Path(t);dest=work/"native"
        a.extract(Path(os.environ["COREKEEPER_BURST_ARCHIVE"]),dest,out,{"lib_burst_generated.dll"},{"lib_burst_generated.dll"})
        p=dest/"lib_burst_generated.dll";pe=PE(p);uw=pe.unwind();ex=pe.exports()
        if a.sha(p)!=BURST_SHA:raise RuntimeError("Burst identity mismatch")
        dis=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64);dis.detail=True
        cache={};budget=0;skipped={}
        def inspect(r):
            nonlocal budget
            if r in cache:return cache[r]
            if r not in uw or not 0<uw[r]-r<=262144 or budget+uw[r]-r>4*1024*1024 or len(cache)>=128:
                skipped[r]="no unwind" if r not in uw else "bounded limit"
                return None
            budget+=uw[r]-r;seen,unresolved=decode(pe,r,uw[r],dis);cache[r]=(seen,unresolved)
            return cache[r]
        def verify(e):
            r=h(e["function_rva"]);site=h(e["instruction_rva"]);target=h(e["direct_target"])
            data=inspect(r)
            if data is None:raise RuntimeError("Missing prior body")
            i=data[0].get(site)
            if i is None or not (cs.CS_GRP_CALL in i.groups or cs.CS_GRP_JUMP in i.groups) or not any(o.type==X86_OP_IMM and o.imm-pe.base==target for o in i.operands):
                raise RuntimeError("Prior direct edge mismatch "+repr(e))
            return target
        chains=[];workers={}
        for x in assignments:
            r=h(x["native_root"])
            if ex.get(x["hash"])!=h(x["dispatcher_rva"]):raise RuntimeError("Export mismatch")
            e0=[e for e in edges if e["depth"]=="0" and h(e["function_rva"])==r and e["direct_target"]]
            if len(e0)!=1:raise RuntimeError("Unexpected root call count")
            wrapper=verify(e0[0])
            e1=[e for e in edges if e["depth"]=="1" and h(e["function_rva"])==wrapper and e["direct_target"]]
            if len(e1)!=1:raise RuntimeError("Unexpected wrapper jump count")
            chunk=verify(e1[0])
            e2=[e for e in edges if e["depth"]=="2" and h(e["function_rva"])==chunk and e["direct_target"] and e["instruction"].startswith("call ")]
            counts=collections.Counter(h(e["direct_target"]) for e in e2)
            repeated=[r for r,n in counts.items() if n==2]
            if len(repeated)!=1:raise RuntimeError("Expected two calls to one per-entity worker")
            worker=repeated[0];sites=[e for e in e2 if h(e["direct_target"])==worker]
            for e in sites:verify(e)
            chains.append((x["job"],x["hash"],x["initializer_order"],hex(r),hex(wrapper),hex(chunk),hex(worker),";".join(e["instruction_rva"] for e in sites)))
            if worker in workers:raise RuntimeError("Unexpected worker alias")
            workers[worker]=x["job"]
        if len(chains)!=12 or len(workers)!=12:raise RuntimeError("Worker coverage mismatch")
        tsv(out/"worker-chains.tsv",["job","hash","initializer_order","root","wrapper","chunk","worker","call_sites"],chains)
        refs=[];calls=[];checks=0;decoded=[];children=collections.defaultdict(set)
        def report(r,job,level):
            val=inspect(r)
            if val is None:return False
            seen,unresolved=val
            with (out/f"worker-{r:x}.txt").open("w") as f:
                for at,i in sorted(seen.items()):
                    f.write(f"{at:#x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}\n")
                    for o in i.operands:
                        v=rip_target(pe,i,o)
                        if v is None:continue
                        sec=pe.section(v)
                        if sec is None or sec[0] not in (".rdata",".data"):continue
                        try:raw=pe.read(v,16)
                        except ValueError:continue
                        fs=struct.unpack("<4f",raw)
                        refs.append((job,level,hex(r),hex(at),hex(v),raw.hex(),repr(fs),repr(raw)))
                    if not (cs.CS_GRP_CALL in i.groups or cs.CS_GRP_JUMP in i.groups):continue
                    target=next((o.imm-pe.base for o in i.operands if o.type==X86_OP_IMM),None)
                    if target is not None and r<=target<uw[r] and cs.CS_GRP_JUMP in i.groups:continue
                    slot=next((v for o in i.operands if (v:=rip_target(pe,i,o)) is not None),None)
                    calls.append((job,level,hex(r),hex(at),hex(target) if target is not None else "",hex(slot) if slot is not None else "",i.mnemonic+" "+i.op_str))
                    if level==0 and target is not None and pe.executable(target):children[job].add(target)
            decoded.append((job,level,hex(r),len(seen),unresolved,uw[r]-r))
            return True
        chosen=[]
        for r,job in sorted(workers.items()):
            if not report(r,job,0):
                errors.append("Worker undecoded "+hex(r));continue
            chosen.append(r)
            try:verified_rizin_sample(pe,r,uw[r]-r,out/f"rizin-worker-{r:x}.txt",dis);checks+=1
            except Exception as e:errors.append(str(e))
        # Direct callees only; prioritize distinct long bodies, not presumed identities.
        child_counts=[];child_chosen=[]
        for job,targets in sorted(children.items()):
            good=[]
            for r in sorted(targets,key=lambda r:(-(uw.get(r,r)-r),r))[:24]:
                if r not in workers and report(r,job,1):good.append(r)
            child_chosen.extend(good[:8]);child_counts.append((job,len(targets),len(good),min(8,len(good))))
        chosen=list(dict.fromkeys(chosen+child_chosen))
        tsv(out/"worker-calls.tsv",["job","depth","function","site","target","indirect_slot","instruction"],calls)
        tsv(out/"worker-data.tsv",["job","depth","function","site","data_rva","hex16","float32x4","repr"],refs)
        tsv(out/"worker-coverage.tsv",["job","depth","function","instructions","unresolved","unwind_bytes"],decoded)
        tsv(out/"child-coverage.tsv",["job","direct_targets","decoded","ghidra_selected"],child_counts)
        tsv(out/"skipped.tsv",["rva","reason"],((hex(r),v) for r,v in sorted(skipped.items())))
        tsv(out/"ghidra-targets.tsv",["rva","basis"],((hex(r),workers.get(r,"direct child candidate")) for r in chosen))
        project=work/"project";project.mkdir()
        rc=a.command(["bash",a.GHIDRA,project,"CKWorkers","-import",p,"-noanalysis","-scriptPath",a.ROOT/"ghidra_scripts","-postScript","CoreKeeperTargeted.java",out/"ghidra-workers.txt",",".join(hex(r) for r in chosen),"none","-log",out/"ghidra.log","-scriptlog",out/"ghidra-script.log","-deleteProject"],out/"ghidra-console.txt",1800)
        f=out/"ghidra-workers.txt";txt=f.read_text(errors="replace") if f.exists() else ""
        n=txt.count("\nFUNCTION ")-txt.count("DECOMPILE_INCOMPLETE")
        if rc or "CK_GHIDRA_COMPLETE" not in txt or n!=len(chosen):errors.append("Ghidra target pass incomplete")
        summary.extend([f"Verified producer-to-worker chains={len(chains)}; verified repeated call sites={2*len(chains)}; workers={len(workers)}",
            f"Worker Rizin checks={checks}/12; managed bodies={len(il)}; Ghidra={n}/{len(chosen)}",
            f"Direct child coverage={child_counts}; decoded records={len(decoded)}; reserved bytes={budget}; data references={len(refs)}; skipped={len(skipped)}",
            "Compare worker data flow and constants to managed Execute, including 144.0 linear distance and clamp(speed*dt,0,1). Repeated call evidence establishes the worker role; separate semantic evidence needed for each algorithm. No ISA selection/runtime claim."])
    (out/"SUMMARY.txt").write_text("\n".join(summary+["ERROR "+e for e in errors])+"\n")
    return int(bool(errors))
if __name__=="__main__":sys.exit(main())
