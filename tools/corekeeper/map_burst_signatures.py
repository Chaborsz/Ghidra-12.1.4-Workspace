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
