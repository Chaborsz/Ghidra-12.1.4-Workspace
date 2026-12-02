#!/usr/bin/env python3
"""Reuse authenticated vector evidence; map Mono metadata signatures to Burst exports."""
import analyze as a
from audit_burst_slots import PE,tsv
import csv,os,re,struct,subprocess,sys,tempfile,shutil
from pathlib import Path
import spookyhash

BURST_SHA="ef2af74861b16066d3123bbe66d54bc14e257501b6e4bd436d18910f2586d8fb"
PROOFS={
 "hash-vectors.tsv":("0d2e89187c3895081a35ccb0ba36af2882d9db4cd10115335c4416bb6e1fd45b",48,"native_le","reference_le"),
 "formatter-vectors.tsv":("20cfcdbe8e47c9d9ca00c22bd75ba0a6d30e03e3d86d813ec79887fbc9a0e4d9",6,"native","reproduced"),
}
def fmt(h1,h2):return struct.pack("<QQ",h1,h2).hex()

def table_counts(path):
    """Read all CLI table row counts from the authenticated PE, including MethodSpec."""
    b=path.read_bytes()
    pe=a.u32(b,60);opt=pe+24
    if b[pe:pe+4]!=b"PE\0\0":raise ValueError("not PE")
    magic=a.u16(b,opt)
    if magic not in (0x10b,0x20b):raise ValueError("invalid PE")
    dd=opt+(112 if magic==0x20b else 96)
    ns=a.u16(b,pe+6);osize=a.u16(b,pe+20)
    sections=[struct.unpack_from("<IIII",b,opt+osize+i*40+8) for i in range(ns)]
    def off(r):
        for vs,va,raw,ptr in sections:
            if va<=r<va+raw:return ptr+r-va
        raise ValueError("invalid RVA "+hex(r))
    cli=off(a.u32(b,dd+14*8));m=off(a.u32(b,cli+8))
    if b[m:m+4]!=b"BSJB":raise ValueError("invalid CLI metadata")
    o=(m+16+a.u32(b,m+12)+3)&~3
    n=a.u16(b,o+2);o+=4;tables=None
    for _ in range(n):
        r,z=struct.unpack_from("<II",b,o);end=b.index(0,o+8)
        name=b[o+8:end]
        if name in (b"#~",b"#-"):tables=m+r
        o=(end+4)&~3
    if tables is None:raise ValueError("metadata tables missing")
    valid=struct.unpack_from("<Q",b,tables+8)[0];o=tables+24;counts={}
    for i in range(64):
        if valid>>i&1:counts[i]=a.u32(b,o);o+=4
    return counts

def main():
    out=Path(sys.argv[1]).resolve();prior=Path(sys.argv[2]).resolve()
    out.mkdir(exist_ok=True,parents=True)
    summary=[];errors=[]
    for name,(digest,count,left,right) in PROOFS.items():
        p=prior/name
        if a.sha(p)!=digest:raise RuntimeError("Prior proof identity differs: "+name)
        with p.open(newline="",encoding="utf-8") as f:rows=list(csv.DictReader(f,delimiter="\t"))
        if len(rows)!=count or any(x["result"]!="PASS" or x[left]!=x[right] for x in rows):raise RuntimeError("Prior proof failed: "+name)
        shutil.copyfile(p,out/name)
    # Recheck Python reference outputs against all previously recorded native
    # values; no repeated native emulation or UnityPlayer download.
    with (out/"hash-vectors.tsv").open(newline="",encoding="utf-8") as f:
        for row in csv.DictReader(f,delimiter="\t"):
            n=int(row["length"]);data=bytes((i*73+n*11)&255 for i in range(n))
            if fmt(*spookyhash.hash128_pair(data,seed1=int(row["seed1"],16),seed2=int(row["seed2"],16)))!=row["native_le"]:
                raise RuntimeError("Reference implementation changed")
    with (out/"formatter-vectors.tsv").open(newline="",encoding="utf-8") as f:
        for row in csv.DictReader(f,delimiter="\t"):
            if fmt(int(row["word1"],16),int(row["word2"],16))!=row["native"]:raise RuntimeError("Formatter mismatch")
    summary.extend(["HASH_ALGORITHM_REPRODUCED=TRUE; reused and revalidated 48/48 native hash vectors and 6/6 formatter vectors from run 46788671244",
        "SpookyHash V2; zero seeds for Burst lookup; little-endian word1 then word2, lowercase hex"])
    (out/"SUMMARY.txt").write_text("\n".join(summary)+"\n")
    with tempfile.TemporaryDirectory(prefix="ck-map-signatures-",dir=os.environ.get("RUNNER_TEMP")) as t:
        work=Path(t);burst=work/"burst";managed=work/"managed"
        for d in ("burst-input","managed-input"):(out/d).mkdir()
        a.extract(Path(os.environ["RUNNER_TEMP"])/"lib_burst_generated.7z",burst,out/"burst-input",{"lib_burst_generated.dll"},{"lib_burst_generated.dll"})
        bp=burst/"lib_burst_generated.dll"
        if a.sha(bp)!=BURST_SHA:raise RuntimeError("Burst DLL identity differs")
        exports={n:r for n,r in PE(bp).exports().items() if re.fullmatch(r"[0-9a-fA-F]{32}",n)}
        if len(exports)!=4160:raise RuntimeError("Export inventory mismatch")
        # Metadata only: exact assembly names/parameters via reflection-only public APIs,
        # use installed Mono as a candidate generator, not as Unity's runtime.
        # Extract only DLL entries from verified archive, with existing safe extractor.
        archive=Path(os.environ["RUNNER_TEMP"])/"CoreKeeper.7z"
        seven=shutil.which("7zz") or shutil.which("7z")
        listing=subprocess.check_output([seven,"l","-slt","-ba",str(archive)],timeout=180).decode(errors="replace")
        selected={Path(x.replace("\\","/")).name for x in re.findall(r"(?m)^Path = (.*\.dll)\r?$",listing)}
        required={"Pug.Other.dll","Unity.Entities.dll","Unity.Burst.dll","UnityEngine.CoreModule.dll"}
        a.extract(archive,managed,out/"managed-input",selected,required)
        helper=work/"metadata.exe"
        rc=a.command(["mcs","-optimize+","-out:"+str(helper),a.ROOT/"tools/corekeeper/metadata_burst_signatures.cs"],out/"metadata-build.txt",120)
        if rc:raise RuntimeError("Metadata reflection helper compile failed")
        rc=a.command(["mono",helper,"--selftest"],out/"metadata-selftest.txt",120)
        if rc or "SELFTEST_PASS\t" not in (out/"metadata-selftest.txt").read_text(errors="replace"):
            raise RuntimeError("Reflection-only fixture self-test failed")
        matches=[];all_candidates=[];coverage=[]
        for assembly in ("Pug.Other.dll","Pug.ECS.States.Systems.dll","Unity.Entities.dll","Unity.Transforms.dll","Assembly-CSharp.dll"):
            if not (managed/assembly).is_file():continue
            counts=table_counts(managed/assembly)
            for mode,table in (("def",6),("spec",43)):
                path=out/f"metadata-{assembly}-{mode}.txt"
                expected=counts.get(table,0)
                rc=a.command(["mono",helper,managed,managed/assembly,mode,str(expected)],path,240)
                count=0;stats=None
                for line in path.read_text(errors="replace").splitlines():
                    cols=line.split("\t")
                    if len(cols)==8 and cols[0]=="COVERAGE":
                        stats=tuple(map(int,cols[1:]))
                        continue
                    if len(cols)!=3 or cols[0]!=mode or not re.fullmatch("[0-9a-f]{8}",cols[1]):continue
                    signature=cols[2]
                    if "<UNRESOLVED>" in signature or "::" not in signature:continue
                    count+=1;name=fmt(*spookyhash.hash128_pair(signature.encode("utf-8"),seed1=0,seed2=0))
                    all_candidates.append((assembly,mode,cols[1],signature,name))
                    if name in exports:matches.append((assembly,mode,cols[1],signature,name,hex(exports[name])))
                if stats is None:
                    stats=(expected,-1,-1,-1,-1,-1,-1)
                    if rc==0:rc=99
                elif stats[0]!=expected or stats[5]!=count:
                    if rc==0:rc=98
                coverage.append((assembly,mode,rc,count,*stats))
        tsv(out/"metadata-coverage.tsv",["assembly","table","exit_code","candidates","rows","resolved","token_errors","relevant","unresolved_signatures","emitted","dependency_errors"],coverage)
        tsv(out/"signature-candidates.tsv",["assembly","table","token","signature","hash"],all_candidates)
        tsv(out/"exact-export-matches.tsv",["assembly","table","token","signature","hash","dispatcher_rva"],matches)
        # Negative control: appending a byte changes the hash and is expected not
        # to hit an actual export; no brute-force alternate signature formats.
        negatives=[]
        for assembly,mode,token,sig,h in all_candidates[:100]:
            neg=fmt(*spookyhash.hash128_pair((sig+"!").encode(),seed1=0,seed2=0))
            negatives.append((h,neg,"HIT" if neg in exports else "MISS"))
        tsv(out/"negative-controls.tsv",["candidate_hash","mutated_hash","result"],negatives)
        summary.extend([f"Managed candidates={len(all_candidates)}; exact export matches={len(matches)}; distinct matching hashes={len(set(x[4] for x in matches))}",f"Metadata subprocess success={sum(x[2]==0 for x in coverage)}/{len(coverage)}; negative controls={sum(x[-1]=='MISS' for x in negatives)}/{len(negatives)}","Host Mono reflection-only generation is version-dependent; unresolved tokens and type names are explicitly counted. Exact matches demonstrate signature-to-export association; nonmatches are not proof that a job was not compiled. No game methods executed."])
        if not all_candidates:errors.append("No usable metadata candidates")
        if any(x[2]!=0 for x in coverage):errors.append("Metadata scan partial; inspect per-process logs")
        if any(x[-1]=="HIT" for x in negatives):errors.append("Unexpected negative control hit")
    (out/"SUMMARY.txt").write_text("\n".join(summary+["ERROR "+e for e in errors])+"\n")
    return int(bool(errors))
if __name__=="__main__":sys.exit(main())
