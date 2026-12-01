#!/usr/bin/env python3
"""Reverify adjacent name/function arrays and seek registration using resolved Mono API slot."""
import analyze as a
from audit_burst_slots import PE,tsv,rizin
from audit_unityplayer import decode,rip_target
from trace_unityplayer_icalls import all_dir64,string_at,DLL_SHA
import capstone as cs
from capstone.x86 import X86_OP_REG,X86_OP_MEM,X86_OP_IMM,X86_REG_RAX,X86_REG_RDX
import bisect,collections,os,re,sys,tempfile
from pathlib import Path

NAMES=0x1a6a420
HANDLERS=0x1a71920
COUNT=3744
BURST_FIRST=274
RESOLVER=0x756a20
NAME_SITE=0x756c01
MONO_NAME=0x1b6f0b8
MAX_BYTES=4*1024*1024

def main():
    out=Path(sys.argv[1]).resolve();out.mkdir(exist_ok=True,parents=True)
    summary=[];errors=[]
    with tempfile.TemporaryDirectory(prefix="ck-icall-proof-",dir=os.environ.get("RUNNER_TEMP")) as t:
        work=Path(t);dest=work/"native"
        a.extract(Path(os.environ["COREKEEPER_PLAYER_ARCHIVE"]),dest,out,{"UnityPlayer.dll"},{"UnityPlayer.dll"})
        p=dest/"UnityPlayer.dll";pe=PE(p);digest=a.sha(p)
        if digest!=DLL_SHA:raise RuntimeError("UnityPlayer identity differs")
        (out/"native-sha256.txt").write_text(digest+"\n")
        rel=all_dir64(pe);uw=pe.unwind();starts=sorted(uw)
        assert NAMES+8*COUNT==HANDLERS
        rows=[]
        for i in range(COUNT):
            n=NAMES+8*i;k=HANDLERS+8*i
            name=string_at(pe,rel[n]);handler=rel[k]
            if "::" not in name or not pe.executable(handler):raise RuntimeError("Array identity failure")
            if BURST_FIRST<=i<BURST_FIRST+12:
                if not name.startswith("Unity.Burst.LowLevel.BurstCompilerService::"):raise RuntimeError("Burst name identity failure")
                rows.append((i,n,k,handler,name))
        tsv(out/"same-index-burst-candidates.tsv",["index","name_cell","handler_cell","handler_rva","name"],
            ((i,hex(n),hex(k),hex(h),name) for i,n,k,h,name in rows))
        dis=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64);dis.detail=True
        # Previously independently verified name LEA; verify immediately following
        # call to API resolver and actual return-value store in this exact binary.
        seq=list(dis.disasm(pe.read(NAME_SITE,64),pe.base+NAME_SITE))
        if not seq or seq[0].mnemonic!="lea" or len(seq[0].operands)!=2 or seq[0].operands[0].reg!=X86_REG_RDX or rip_target(pe,seq[0],seq[0].operands[1])!=MONO_NAME or string_at(pe,MONO_NAME)!="mono_add_internal_call":
            raise RuntimeError("Prior Mono API name reference differs")
        slot=None;call=None;store=None
        for ins in seq[1:]:
            if call is None and cs.CS_GRP_CALL in ins.groups:
                imm=next((o.imm-pe.base for o in ins.operands if o.type==X86_OP_IMM),None)
                if imm!=0x6703e0:raise RuntimeError("Unexpected API resolver callee")
                call=ins.address-pe.base
                continue
            if call is not None and ins.mnemonic=="mov" and len(ins.operands)==2 and ins.operands[1].type==X86_OP_REG and ins.operands[1].reg==X86_REG_RAX:
                cell=rip_target(pe,ins,ins.operands[0])
                if cell is not None:
                    slot=cell;store=ins.address-pe.base;break
            if call is not None and (cs.CS_GRP_CALL in ins.groups or cs.CS_GRP_JUMP in ins.groups):break
        if slot is None:raise RuntimeError("Could not prove Mono API result slot")
        tsv(out/"mono-api-slot.tsv",["name","name_lea_rva","resolver_call_rva","store_rva","slot_rva"],
            [("mono_add_internal_call",hex(NAME_SITE),hex(call),hex(store),hex(slot))])
        rizin(pe,NAME_SITE,store-NAME_SITE+7,out/"rizin-api-slot.txt")
        # Exact prefilter for indirect call/jump and RIP-relative register loads
        # of the proven API slot. Verify candidate boundaries independently.
        candidates=[]
        for sec,va,vs,raw,ptr,flags in pe.sections:
            if not flags&0x20000000:continue
            data=pe.b[ptr:ptr+raw]
            for regex in (rb"(?=(\xff[\x15\x25]....))",rb"(?=([\x48-\x4f]\x8b[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]....))"):
                for m in re.finditer(regex,data,re.S):
                    rawb=m.group(1);at=va+m.start()
                    if at+len(rawb)+int.from_bytes(rawb[-4:],"little",signed=True)!=slot:continue
                    j=bisect.bisect_right(starts,at)-1
                    fn=starts[j] if j>=0 and at<uw[starts[j]] else None
                    candidates.append((at,fn,rawb))
        if len(candidates)>2000:raise RuntimeError("Mono API xref bound exceeded")
        tsv(out/"mono-api-raw-candidates.tsv",["site_rva","unwind_start","raw"],
            ((hex(at),hex(fn) if fn is not None else "",b.hex()) for at,fn,b in candidates))
        cache={};budget=0;verified=[];skips=collections.Counter()
        for at,fn,b in candidates:
            if fn is None:skips["no_unwind"]+=1;continue
            if fn not in cache:
                n=uw[fn]-fn
                if not 0<n<=131072 or budget+n>MAX_BYTES:skips["bounded_decode"]+=1;continue
                budget+=n;cache[fn]=decode(pe,fn,uw[fn],dis)[0]
            ins=cache[fn].get(at)
            if ins is None or ins.bytes!=b or not any(rip_target(pe,ins,o)==slot for o in ins.operands):
                skips["not_decoded_boundary"]+=1;continue
            verified.append((fn,at,ins.mnemonic+" "+ins.op_str))
        tsv(out/"mono-api-verified-xrefs.tsv",["function_rva","instruction_rva","instruction"],
            ((hex(fn),hex(at),op) for fn,at,op in verified))
        # Keep complete bounded registration disassembly, including addressing
        # modes that compute both array bases from an image-base register.
        for fn in sorted({x[0] for x in verified}):
            with (out/f"registration-{fn:x}.txt").open("w") as f:
                for at,ins in sorted(cache[fn].items()):
                    f.write(f"{at:#x}\t{ins.bytes.hex()}\t{ins.mnemonic} {ins.op_str}\n")
        # Independent targeted decompilation of array candidates and verified
        # registration callers. Candidate status is retained in the report.
        chosen=list(dict.fromkeys([x[3] for x in rows]+[x[0] for x in verified]))[:16]
        tsv(out/"ghidra-targets.tsv",["rva","basis"],((hex(r),"same-index candidate" if r in {x[3] for x in rows} else "verified Mono API caller") for r in chosen))
        project=work/"project";project.mkdir()
        rc=a.command(["bash",a.GHIDRA,project,"CKIcallProof","-import",p,"-noanalysis",
            "-scriptPath",a.ROOT/"ghidra_scripts","-postScript","CoreKeeperTargeted.java",
            out/"ghidra-icall-proof.txt",",".join(hex(r) for r in chosen),"none",
            "-log",out/"ghidra.log","-scriptlog",out/"ghidra-script.log","-deleteProject"],out/"ghidra-console.txt",1800)
        f=out/"ghidra-icall-proof.txt";txt=f.read_text(errors="replace") if f.exists() else ""
        count=txt.count("\nFUNCTION ")-txt.count("DECOMPILE_INCOMPLETE")
        if rc or "CK_GHIDRA_COMPLETE" not in txt or count!=len(chosen):errors.append("Ghidra targeted pass incomplete")
        checks=0
        for fn,at,op in verified[:12]:
            try:
                ins=cache[fn][at];data=rizin(pe,at,ins.size,out/f"rizin-registration-{at:x}.txt")
                if f"{pe.base+slot:x}" not in data.lower():raise RuntimeError("API slot not displayed")
                checks+=1
            except Exception as e:errors.append(f"Rizin {at:#x}: {e}")
        summary.extend([f"UnityPlayer SHA-256={digest}",f"Adjacent arrays independently reverified: {COUNT} name cells and {COUNT} executable pointers; Burst candidates={len(rows)}",f"Mono API result slot={slot:#x}; raw xrefs={len(candidates)}; verified={len(verified)}; skipped={dict(skips)}",f"Rizin verified API xrefs={checks}/{min(12,len(verified))}",f"Ghidra candidate and registration decompilation={count}/{len(chosen)}","Same-index candidates require review of actual indexed registration or independent semantic confirmation; no automatic proof of exact mapping or Burst hash identity."])
    (out/"SUMMARY.txt").write_text("\n".join(summary+["ERROR "+e for e in errors])+"\n")
    return int(bool(errors))
if __name__=="__main__":sys.exit(main())
