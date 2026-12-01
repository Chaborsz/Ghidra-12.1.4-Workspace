#!/usr/bin/env python3
"""Separate bounded Burst mapping probe. No game code execution, no global .text scan."""
import analyze as a
import collections
import csv
import hashlib
import os
from pathlib import Path
import re
import struct
import sys
import tempfile
import uuid

MANAGED={"Pug.Other.dll","Pug.ECS.States.Systems.dll","Pug.ECS.Components.dll",
         "Unity.Entities.dll","Unity.Burst.dll","Unity.Burst.Unsafe.dll",
         "UnityEngine.CoreModule.dll","Unity.Collections.dll","Unity.Physics.dll",
         "Unity.Jobs.dll","UnityEngine.BurstModule.dll"}
REQUIRED={"Pug.Other.dll","Unity.Burst.dll","UnityEngine.CoreModule.dll","Unity.Entities.dll"}
TERMS=("BfsJob","AStarJob","PathFindBfs","PathFindAStar","PathFindSystem",
       "VisualSmoothFollow","PetWalkState","RenderOrigo","GetMethodSignature",
       "GetFunctionPointer","CompileFunctionPointer","BurstCompilerService")
ROUTE=re.compile(r"Compile|Signature|Hash|FunctionPointer|Method|Initialize|LoadLibrary|Resolve|GetOrCreate|GetDelegate|Register",re.I)
TYPES=re.compile(r"BurstCompiler|BurstRuntime|BurstCompilerService|BurstCompilerOptions|BurstCompilerHelper|JobReflection|JobStruct|IJobChunk",re.I)

def rows(path):
    with path.open(encoding="utf-8",newline="") as f: return list(csv.DictReader(f,delimiter="\t"))

def write_tsv(path,header,data):
    with path.open("w",encoding="utf-8",newline="") as f:
        w=csv.writer(f,delimiter="\t"); w.writerow(header); w.writerows(data)

def inspect_routes(path,out):
    m=a.Metadata(path)
    out.mkdir()
    found=[]
    for _,(typ,fs,ms) in m.types.items():
        if not TYPES.search(typ): continue
        for j in ms:
            name=m.methods[j][1]
            if not ROUTE.search(name): continue
            r=m.rows[6][j-1]; body=m.body(j)
            # Include RVA-zero declarations, which can be internal calls or P/Invoke.
            found.append((j,typ,name,hex(r[1]),hex(r[2]),m.blob(r[4]).hex(),
                          hex(body[0]) if body else "",len(body[1]) if body else 0))
    write_tsv(out/"runtime-routes.tsv",["method_row","type","method","impl_flags","flags","raw_signature","il_rva","il_size"],found)
    selected=[x for x in found if x[6] and 0<x[7]<=16384]
    # Prioritize actual signature/hash/compile routes, not generic job enumeration.
    selected.sort(key=lambda x:(not bool(re.search(r"Signature|Hash|CompileFunction|GetFunctionPointer|Resolve",x[2],re.I)),x[0]))
    failures=[]
    with (out/"runtime-cil.txt").open("w",encoding="utf-8") as report:
        for j,typ,name,_,_,_,rva,size in selected[:32]:
            addr=m.base+int(rva,16); tmp=out/"tmp.txt"
            rc=a.command([a.RZ,"-q","-a","cil","-e","scr.color=0","-c","pD %d @ 0x%x"%(size,addr),path],tmp,60)
            data=tmp.read_text(errors="replace");tmp.unlink()
            report.write("\nMETHOD "+repr((typ,name,hex(addr),size))+"\n")
            for line in data.splitlines():
                t=a.TOKEN_RE.search(line)
                report.write(line+(" ; "+m.token(int(t.group(1),16)) if t else "")+"\n")
            if rc or re.search(r"(?im)^\s*(?:ERROR|FATAL)\s*:",data) or not re.search(r"(?im)^\s*(?:[|│ ]*)0x0*%x\b[^\n]*\S"%addr,data):
                failures.append(typ+"::"+name)
    return len(found),min(len(selected),32),failures

def binary_hash_hits(files,ids,out):
    keys=collections.defaultdict(set)
    for h in ids:
        for form,data in [("raw_hex_order",bytes.fromhex(h)),("guid_little_endian",uuid.UUID(hex=h).bytes_le)]:
            keys[data].add((h,form))
    prefixes={k[:4] for k in keys}
    hits=[]
    for path in files:
        data=path.read_bytes()
        for i in range(max(0,len(data)-15)):
            if data[i:i+4] in prefixes:
                for h,form in keys.get(data[i:i+16],()):
                    hits.append((path.name,hex(i),form,h,ids[h]))
    write_tsv(out,["assembly","file_offset","representation","export_id","export_rva"],hits)
    return len(hits)

def rdata_hits(path,out):
    b=path.read_bytes(); pe=a.u32(b,60); opt=pe+24
    sec=opt+a.u16(b,pe+20); hits=[]
    for i in range(a.u16(b,pe+6)):
        o=sec+i*40; name=b[o:o+8].split(b"\0")[0].decode(errors="replace")
        vs,va,raw,ptr=struct.unpack_from("<IIII",b,o+8)
        if name not in (".rdata",".data"): continue
        data=b[ptr:ptr+raw]
        for term in TERMS:
            for enc in ("ascii","utf-16le"):
                pat=term.encode(enc)
                for m in re.finditer(re.escape(pat),data):
                    hits.append((name,hex(va+m.start()),hex(ptr+m.start()),enc,term))
    write_tsv(out,["section","rva","file_offset","encoding","literal"],hits)
    return len(hits)

def main():
    report=Path(sys.argv[1]).resolve(); report.mkdir(parents=True,exist_ok=True)
    summary=[]; errors=[]
    with tempfile.TemporaryDirectory(prefix="ck-burst-probe-",dir=os.environ.get("RUNNER_TEMP")) as t:
        work=Path(t); managed=work/"managed"; native=work/"native"
        mr=report/"managed"; nr=report/"native"; mr.mkdir();nr.mkdir()
        paths=a.extract(Path(os.environ["COREKEEPER_ARCHIVE"]),managed,mr,MANAGED,REQUIRED)
        a.extract(Path(os.environ["COREKEEPER_BURST_ARCHIVE"]),native,nr,{"lib_burst_generated.dll"},{"lib_burst_generated.dll"})
        dll=native/"lib_burst_generated.dll"
        dll=dll.rename(managed/dll.name)
        (nr/"sha256.txt").write_text(a.sha(dll)+"\n")
        # Same verified PE parser as preceding run; no global code analysis.
        _,ne,nu,nm,nt=a.native_inventory(dll,nr,"none")
        ex=rows(nr/"native-exports.tsv")
        ids={r["name"]:r["rva"] for r in ex if re.fullmatch(r"[0-9a-fA-F]{32}",r["name"]) and r["kind"]=="code"}
        groups=collections.defaultdict(set)
        for r in ex:
            h=re.search(r"[0-9a-fA-F]{32}",r["name"])
            if h: groups[h.group()].add(r["name"].replace(h.group(),"HASH"))
        write_tsv(nr/"export-families.tsv",["export_id","family_members"],((h,len(s)) for h,s in sorted(groups.items())))
        summary.append(f"Native named exports={ne}; unwind={nu}; hash families={len(groups)}; complete 9-member families={sum(len(s)==9 for s in groups.values())}")
        summary.append("Managed ASCII/UTF16 hash literal hits="+str(len(rows(nr/"native-managed-literal-hits.tsv"))))
        summary.append("Managed raw binary hash literal hits="+str(binary_hash_hits([managed/n for n in paths],ids,nr/"managed-binary-hash-hits.tsv")))
        summary.append("Native .rdata/.data project literal hits="+str(rdata_hits(dll,nr/"native-project-literals.tsv")))
        for name in paths:
            p=managed/name
            out=mr/name
            try:
                n,k,failed=inspect_routes(p,out)
                (out/"sha256.txt").write_text(a.sha(p)+"\n")
                summary.append(f"{name}: {n} runtime route declarations; {k} CIL probes; {len(failed)} errors")
                errors.extend(name+"::"+x for x in failed)
            except Exception as e: errors.append(name+": "+str(e))
        # Representative dispatch stubs are NOT project-job mappings.
        # Select three first primary exports with short proven unwind ranges.
        chosen=[]
        for r in ex:
            if r["name"] not in ids or not r["unwind_end"]: continue
            start=int(r["rva"],16); size=int(r["unwind_end"],16)-start
            if 0<size<=192: chosen.append((r["name"],start,size))
            if len(chosen)==3: break
        if len(chosen)!=3: errors.append("Expected 3 representative stubs")
        write_tsv(nr/"representative-dispatchers.tsv",["export_id","rva","unwind_size"],((h,hex(r),s) for h,r,s in chosen))
        b=dll.read_bytes(); pe=a.u32(b,60); base=struct.unpack_from("<Q",b,pe+24+24)[0]
        for h,r,s in chosen:
            dest=nr/("dispatcher-"+h+".txt")
            rc=a.command([a.RZ,"-q","-e","scr.color=0","-c","pD %d @ 0x%x"%(s,base+r),dll],dest,120)
            data=dest.read_text(errors="replace")
            if rc or re.search(r"(?im)^\s*(?:ERROR|FATAL)\s*:",data) or not re.search(r"(?im)^\s*(?:[|│ ]*)0x0*%x\b[^\n]*\S"%(base+r),data):
                errors.append("Rizin representative dispatcher "+h)
        if chosen:
            project=work/"project";project.mkdir()
            rc=a.command(["bash",a.GHIDRA,project,"CKProbe","-import",dll,"-noanalysis",
                          "-scriptPath",a.ROOT/"ghidra_scripts","-postScript","CoreKeeperTargeted.java",
                          nr/"ghidra-dispatchers.txt",",".join(hex(r) for _,r,_ in chosen),"none",
                          "-log",nr/"ghidra.log","-scriptlog",nr/"ghidra-script.log","-deleteProject"],nr/"ghidra-console.txt",900)
            report_file=nr/"ghidra-dispatchers.txt"
            text=report_file.read_text(errors="replace") if report_file.exists() else ""
            complete=text.count("\nFUNCTION ")-text.count("DECOMPILE_INCOMPLETE")
            summary.append(f"Ghidra representative dispatcher decompilation={complete}/{len(chosen)}")
            if rc or "CK_GHIDRA_COMPLETE" not in text or complete!=len(chosen) or re.search(r"FUNCTION_NOT_RECOVERED|REJECTED_NON_EXECUTABLE_RVA",text):
                errors.append("Ghidra dispatcher decompilation incomplete")
        summary.append("Representative dispatchers establish architecture evidence only; no job ownership claimed.")
        summary.append("No global .text scan; no inferred mapping from hash literals or similar names.")
    (report/"SUMMARY.txt").write_text("\n".join(summary+["ERROR "+e for e in errors])+"\n",encoding="utf-8")
    return int(bool(errors))

if __name__=="__main__":
    sys.exit(main())
