#!/usr/bin/env python3
"""Metadata-only closure of three IJobChunk producers and exact export matching."""
import analyze as a
from audit_burst_slots import PE,tsv
from map_burst_signatures import fmt,table_counts,PROOFS,BURST_SHA
import csv,os,re,subprocess,sys,tempfile,shutil
from pathlib import Path
import spookyhash

MATCH_SHA="86fae0543c7b8f58ba896f4c485eb7ee786c4175f56273a9034c25959b2c3e70"
JOBS={"PathFindSystem+BfsJob","PathFindSystem+AStarJob","VisualSmoothFollowSystem+VisualSmoothFollowJob"}
def rows(p):
    with p.open(newline="",encoding="utf-8") as f:return list(csv.DictReader(f,delimiter="\t"))
def hash_signature(s):return fmt(*spookyhash.hash128_pair(s.encode("utf-8"),seed1=0,seed2=0))
def main():
    out=Path(sys.argv[1]).resolve();prior=Path(sys.argv[2]).resolve();out.mkdir(exist_ok=True,parents=True)
    for name,(digest,n,left,right) in PROOFS.items():
        p=prior/name
        if a.sha(p)!=digest:raise RuntimeError("Proof identity mismatch "+name)
        vals=rows(p)
        if len(vals)!=n or any(x["result"]!="PASS" or x[left]!=x[right] for x in vals):raise RuntimeError("Prior proof mismatch")
    path=prior/"exact-export-matches.tsv"
    if a.sha(path)!=MATCH_SHA:raise RuntimeError("Control report identity mismatch")
    known=rows(path)
    if len(known)!=7:raise RuntimeError("Expected seven prior controls")
    errors=[];summary=[]
    with tempfile.TemporaryDirectory(prefix="ck-generic-jobs-",dir=os.environ.get("RUNNER_TEMP")) as t:
        work=Path(t);managed=work/"managed";burst=work/"burst"
        for name in ("managed-input","burst-input"):(out/name).mkdir()
        archive=Path(os.environ["RUNNER_TEMP"])/"CoreKeeper.7z"
        seven=shutil.which("7zz") or shutil.which("7z")
        listing=subprocess.check_output([seven,"l","-slt","-ba",str(archive)],timeout=180).decode(errors="replace")
        selected={Path(x.replace("\\","/")).name for x in re.findall(r"(?m)^Path = (.*\.dll)\r?$",listing)}
        a.extract(archive,managed,out/"managed-input",selected,{"Pug.Other.dll","Unity.Entities.dll","Pug.ECS.States.Systems.dll"})
        a.extract(Path(os.environ["RUNNER_TEMP"])/"lib_burst_generated.7z",burst,out/"burst-input",{"lib_burst_generated.dll"},{"lib_burst_generated.dll"})
        bp=burst/"lib_burst_generated.dll"
        if a.sha(bp)!=BURST_SHA:raise RuntimeError("Burst identity mismatch")
        exports={n:r for n,r in PE(bp).exports().items() if re.fullmatch(r"[0-9a-fA-F]{32}",n)}
        if len(exports)!=4160:raise RuntimeError("Export count mismatch")
        targets=[]
        for name in ("Pug.Other.dll","Unity.Entities.dll"):
            path=managed/name;meta=a.Metadata(path);counts=table_counts(path)
            for i in range(1,counts.get(27,0)+1):targets.append((name,"type",f"{0x1b000000|i:08x}"))
            for i,r in enumerate(meta.rows[10],1):
                parent,nameid,sig=r;method=meta.string(nameid)
                if parent&7!=4 or method not in ("Execute","ExecuteInternal","Initialize"):continue
                blob=meta.blob(sig)
                if not blob or blob[0]==6:continue
                targets.append((name,"member",f"{0x0a000000|i:08x}"))
        tokenfile=work/"tokens.tsv"
        tokenfile.write_text("".join("\t".join(x)+"\n" for x in targets))
        controlfile=work/"controls.tsv"
        controlfile.write_text("".join(x["assembly"]+"\t"+x["token"]+"\n" for x in known))
        helper=work/"generic.exe"
        rc=a.command(["mcs","-optimize+","-out:"+str(helper),a.ROOT/"tools/corekeeper/metadata_burst_generics.cs"],out/"metadata-build.txt",120)
        if rc:raise RuntimeError("Generic helper build failed")
        rc=a.command(["mono",helper,managed,tokenfile,controlfile],out/"generic-reflection.txt",300)
        bykey={(x["assembly"],x["token"]):x for x in known}
        controls=[];candidates=[];matched=[];stats=None;seen=set();references=[]
        for line in (out/"generic-reflection.txt").read_text(errors="replace").splitlines():
            p=line.split("\t")
            if p[0]=="CONTROL" and len(p)==4:
                k=(p[1],p[2]);previous=bykey.get(k)
                digest=hash_signature(p[3]);ok=bool(previous and previous["signature"]==p[3] and previous["hash"]==digest and exports.get(digest)==int(previous["dispatcher_rva"],16))
                controls.append((*k,digest,"PASS" if ok else "FAIL"))
            elif p[0]=="CANDIDATE" and len(p)==5:
                origin,job,token,sig=p[1:]
                if job not in JOBS:raise RuntimeError("Unexpected candidate job")
                digest=hash_signature(sig);candidates.append((origin,job,token,sig,digest))
                if digest in exports:matched.append((origin,job,token,sig,digest,hex(exports[digest])))
            elif p[0] in ("TYPESPEC","MEMBERREF","PRODUCER_ATTRIBUTE","JOB","CLOSED_TYPE"):references.append(line)
            elif p[0]=="COVERAGE" and len(p)==8:stats=tuple(map(int,p[1:]))
        tsv(out/"positive-controls.tsv",["assembly","token","hash","result"],controls)
        tsv(out/"generic-signature-candidates.tsv",["origin","job","token","signature","hash"],candidates)
        tsv(out/"generic-export-matches.tsv",["origin","job","token","signature","hash","dispatcher_rva"],matched)
        (out/"generic-metadata-evidence.txt").write_text("\n".join(references)+"\n")
        negatives=[]
        for origin,job,token,sig,digest in candidates:
            if digest in seen:continue
            seen.add(digest);neg=hash_signature(sig+"!")
            negatives.append((job,digest,neg,"HIT" if neg in exports else "MISS"))
        tsv(out/"negative-controls.tsv",["job","hash","mutated","result"],negatives)
        pc=sum(x[-1]=="PASS" for x in controls)
        summary.extend([f"Prior named controls={pc}/7; generic helper exit={rc}",
            f"Closed generic signatures={len(candidates)}; distinct signatures={len(seen)}; exact matches={len(matched)}; distinct matching hashes={len({x[4] for x in matched})}",
            f"Matched jobs={len({x[1] for x in matched})}/3; negative controls={sum(x[-1]=='MISS' for x in negatives)}/{len(negatives)}",
            f"Targeted TypeSpec/MemberRef tokens={len(targets)}; coverage={stats}",
            "Closed producer instantiation is metadata-derived. An exact export match identifies the producer entry, not automatically a separately exported user Execute body. Missing matches do not establish absence."])
        if rc or stats is None:errors.append("Generic metadata reader incomplete")
        if len(controls)!=7 or pc!=7:errors.append("Known positive control gate failed")
        if not candidates:errors.append("No closed candidates")
        if any(x[-1]=="HIT" for x in negatives):errors.append("Negative control hit")
        if len({x[1] for x in candidates})!=3:errors.append("Target job coverage incomplete")
    (out/"SUMMARY.txt").write_text("\n".join(summary+["ERROR "+e for e in errors])+"\n")
    return int(bool(errors))
if __name__=="__main__":sys.exit(main())
