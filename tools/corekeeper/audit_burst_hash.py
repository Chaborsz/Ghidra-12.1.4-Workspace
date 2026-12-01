#!/usr/bin/env python3
"""Inspect exact signature-to-export-name chain identified in Ghidra. Static only."""
import analyze as a
from audit_burst_slots import PE,tsv
from audit_unityplayer import decode,rip_target
from trace_unityplayer_icalls import DLL_SHA
import capstone as cs
from capstone.x86 import X86_OP_IMM
import bisect,collections,os,re,sys,tempfile
from pathlib import Path

HASH=0xa268b0
FORMAT=0x649030
SIG=0x2d5bc0
LOOKUP=0x2d73f0
TYPE_NAME=0x75c450
ROOTS={HASH:"128-bit signature hash",0xa26530:"short hash path",FORMAT:"export name formatting",SIG:"method signature construction",TYPE_NAME:"type name conversion"}
MAX_CHILDREN=12
MAX_BYTES=512*1024


def verified_rizin_sample(pe,r,n,path,dis):
    # Capstone determines a whole-instruction sample length. Rizin independently
    # verifies all instruction starts; accept decorative Unicode branch glyphs,
    # not arbitrary text, warnings, or an invalid mnemonic.
    seq=[]
    for i in dis.disasm(pe.read(r,min(n,128)),pe.base+r):
        if i.address!=pe.base+r+sum(x.size for x in seq):break
        seq.append(i)
        if sum(x.size for x in seq)>=64:break
    if not seq or seq[0].address!=pe.base+r:raise RuntimeError("No complete sample")
    length=sum(x.size for x in seq)
    rc=a.command([a.RZ,"-q","-e","scr.color=0","-c",f"pD {length} @ 0x{pe.base+r:x}",pe.path],path,120)
    txt=path.read_text(errors="replace")
    if rc or re.search(r"(?im)^\s*(?:ERROR|FATAL)\s*:",txt):
        raise RuntimeError("Rizin process error at "+hex(r))
    rows={}
    for line in txt.splitlines():
        m=re.match(r"^[\s\u2500-\u257f|<>]*0x([0-9a-fA-F]+)\s+([a-zA-Z][a-zA-Z0-9_.]*)\b",line)
        if m:rows[int(m.group(1),16)]=m.group(2).lower()
    missing=[hex(i.address) for i in seq if rows.get(i.address,"invalid") in ("invalid","illegal","unaligned")]
    if missing:raise RuntimeError("Rizin instruction boundary mismatch at "+hex(r)+": "+",".join(missing))
    return len(seq)

def main():
    out=Path(sys.argv[1]).resolve();out.mkdir(exist_ok=True,parents=True)
    summary=[];errors=[]
    with tempfile.TemporaryDirectory(prefix="ck-burst-hash-",dir=os.environ.get("RUNNER_TEMP")) as t:
        work=Path(t);dest=work/"native"
        a.extract(Path(os.environ["COREKEEPER_PLAYER_ARCHIVE"]),dest,out,{"UnityPlayer.dll"},{"UnityPlayer.dll"})
        p=dest/"UnityPlayer.dll";pe=PE(p);digest=a.sha(p)
        if digest!=DLL_SHA:raise RuntimeError("UnityPlayer identity differs")
        (out/"native-sha256.txt").write_text(digest+"\n")
        uw=pe.unwind();starts=sorted(uw);dis=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64);dis.detail=True
        # Verify the exact direct calls in the bounded lookup neighborhood.
        # Exception regions can split this routine, so decode candidate starts
        # independently rather than truncate the known function to one unwind range.
        lookup_hits=[]
        for r in starts[bisect.bisect_left(starts,LOOKUP):bisect.bisect_left(starts,0x2d7ad0)]:
            if uw[r]-r>65536:continue
            seen,_=decode(pe,r,uw[r],dis)
            for at,ins in sorted(seen.items()):
                if cs.CS_GRP_CALL not in ins.groups:continue
                tgt=next((o.imm-pe.base for o in ins.operands if o.type==X86_OP_IMM),None)
                if tgt in (SIG,HASH,FORMAT):lookup_hits.append((at,tgt,ins.bytes.hex()))
        # If an exceptional fragment lacks a standalone unwind record, report
        # the candidate bytes separately, never treat those bytes as decoded CFG.
        rawhits=[]
        for at in range(LOOKUP,0x2d7ad0-4):
            b=pe.read(at,5)
            if b[0]!=0xe8:continue
            target=at+5+int.from_bytes(b[1:],"little",signed=True)
            if target in (SIG,HASH,FORMAT):rawhits.append((at,target,b.hex()))
        tsv(out/"lookup-decoded-calls.tsv",["instruction_rva","target_rva","raw"],((hex(at),hex(t),b) for at,t,b in lookup_hits))
        tsv(out/"lookup-raw-candidates.tsv",["instruction_rva","target_rva","raw"],((hex(at),hex(t),b) for at,t,b in rawhits))
        for r,label in [(0x1b2fe9c,"signature delimiter 1"),(0x1b2cd00,"signature delimiter 2")]:
            raw=pe.read(r,16)
            tsv(out/f"literal-{r:x}.tsv",["rva","basis","raw","ascii"],[(hex(r),label,raw.hex(),repr(raw.split(b"\0")[0]))])
        chosen=[];edges=[];constants=[];children=[];budget=0;checks=0
        for r,basis in ROOTS.items():
            if not pe.executable(r):raise RuntimeError("Invalid root "+hex(r))
            if r not in uw:
                # A leaf may lack unwind metadata; inspect only entry window.
                try:verified_rizin_sample(pe,r,128,out/f"rizin-entry-{r:x}.txt",dis);checks+=1
                except Exception as e:errors.append(str(e))
                chosen.append(r);continue
            n=uw[r]-r
            if not 0<n<=MAX_BYTES:raise RuntimeError("Root range invalid")
            budget+=n
            seen,_=decode(pe,r,uw[r],dis)
            with (out/f"native-{r:x}.txt").open("w") as f:
                for at,i in sorted(seen.items()):
                    f.write(f"{at:#x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}\n")
                    for o in i.operands:
                        v=rip_target(pe,i,o)
                        if v is not None and (s:=pe.section(v)) and s[0] in (".rdata",".data"):
                            try:b=pe.read(v,32)
                            except ValueError:continue
                            constants.append((r,at,v,b.hex(),repr(b)))
                    if cs.CS_GRP_CALL in i.groups or cs.CS_GRP_JUMP in i.groups:
                        direct=next((o.imm-pe.base for o in i.operands if o.type==X86_OP_IMM),None)
                        if direct is not None and r<=direct<uw[r] and cs.CS_GRP_JUMP in i.groups:continue
                        edges.append((r,at,direct,i.mnemonic+" "+i.op_str))
                        if r in (HASH,FORMAT,0xa26530) and direct is not None and pe.executable(direct) and direct not in ROOTS and direct not in children:
                            children.append(direct)
            try:verified_rizin_sample(pe,r,min(n,128),out/f"rizin-entry-{r:x}.txt",dis);checks+=1
            except Exception as e:errors.append(str(e))
            chosen.append(r)
        for r in children[:MAX_CHILDREN]:
            if r not in uw or not 0<uw[r]-r<=65536 or budget+uw[r]-r>MAX_BYTES:continue
            budget+=uw[r]-r;seen,_=decode(pe,r,uw[r],dis)
            with (out/f"native-child-{r:x}.txt").open("w") as f:
                for at,i in sorted(seen.items()):
                    f.write(f"{at:#x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}\n")
                    for o in i.operands:
                        v=rip_target(pe,i,o)
                        if v is not None and (s:=pe.section(v)) and s[0] in (".rdata",".data"):
                            try:b=pe.read(v,32)
                            except ValueError:continue
                            constants.append((r,at,v,b.hex(),repr(b)))
            chosen.append(r)
        tsv(out/"hash-edges.tsv",["function","site","direct_target","instruction"],((hex(r),hex(at),hex(t) if t is not None else "",i) for r,at,t,i in edges))
        tsv(out/"hash-data-operands.tsv",["function","site","target","raw_32_bytes","repr"],((hex(r),hex(at),hex(t),b,s) for r,at,t,b,s in constants))
        # Ghidra independently recovers functions, including leaf functions.
        project=work/"project";project.mkdir()
        rc=a.command(["bash",a.GHIDRA,project,"CKHash","-import",p,"-noanalysis","-scriptPath",a.ROOT/"ghidra_scripts","-postScript","CoreKeeperTargeted.java",out/"ghidra-hash.txt",",".join(hex(r) for r in chosen),"none","-log",out/"ghidra.log","-scriptlog",out/"ghidra-script.log","-deleteProject"],out/"ghidra-console.txt",1800)
        f=out/"ghidra-hash.txt";text=f.read_text(errors="replace") if f.exists() else ""
        n=text.count("\nFUNCTION ")-text.count("DECOMPILE_INCOMPLETE")
        if rc or "CK_GHIDRA_COMPLETE" not in text or n!=len(chosen):errors.append("Ghidra targeted pass incomplete")
        summary.extend([f"UnityPlayer SHA-256={digest}",f"Signature/hash/formatter raw call candidates={len(rawhits)}; decoded direct edges={len(lookup_hits)}",f"Root Rizin samples={checks}/{len(ROOTS)}; bounded bytes={budget}; direct hash/formatter children selected={len(chosen)-len(ROOTS)}",f"Ghidra={n}/{len(chosen)}; data operands={len(constants)}","Inspect exact hash operations, seeds, type-name serialization, delimiters and byte-to-hex ordering. No algorithm or export mapping claimed until reproduced independently against actual exports."])
    (out/"SUMMARY.txt").write_text("\n".join(summary+["ERROR "+e for e in errors])+"\n")
    return int(bool(errors))
if __name__=="__main__":sys.exit(main())
