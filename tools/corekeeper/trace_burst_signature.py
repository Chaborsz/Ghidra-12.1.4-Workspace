#!/usr/bin/env python3
"""Follow proven Burst icalls through exact Mono resolver slots and native compilation boundaries."""
import analyze as a
from audit_burst_slots import PE,tsv,rizin
from audit_unityplayer import decode,rip_target
from trace_unityplayer_icalls import all_dir64,string_at,DLL_SHA
import capstone as cs
from capstone.x86 import X86_OP_REG,X86_OP_IMM,X86_REG_RDX,X86_REG_RAX
import os,sys,re,tempfile
from pathlib import Path

ROOTS={0x10db740:"proven parallel registration loop",0x59700:"GetMethodSignature_Injected",
0x59280:"CompileAsyncDelegateMethod_Injected",0x59670:"GetAsyncCompiledAsyncDelegateMethod",
0x59ca0:"LoadBurstLibrary_Injected",0x2d5bc0:"signature conversion callee",
0x2d59a0:"async compilation callee",0x2d7ad0:"observed completion callback",
0x6703e0:"Mono symbol resolver",0x2d73f0:"previous compilation route"}
SLOTS={0x1f4e988,0x1f4e5a0,0x1f4ee28}
def main():
    out=Path(sys.argv[1]).resolve();out.mkdir(exist_ok=True,parents=True)
    summary=[];errors=[]
    with tempfile.TemporaryDirectory(prefix="ck-burst-signature-",dir=os.environ.get("RUNNER_TEMP")) as t:
        work=Path(t);dest=work/"native"
        a.extract(Path(os.environ["COREKEEPER_PLAYER_ARCHIVE"]),dest,out,{"UnityPlayer.dll"},{"UnityPlayer.dll"})
        p=dest/"UnityPlayer.dll";pe=PE(p);digest=a.sha(p)
        if digest!=DLL_SHA:raise RuntimeError("UnityPlayer identity differs")
        (out/"native-sha256.txt").write_text(digest+"\n")
        # Reverify exact instruction bytes that establish shared array indexing.
        proof={0x10db761:"4c8d259848f2fe",0x10db768:"4533f6",0x10db770:"4b8bb4262019a701",
        0x10db781:"4b8bac2620a4a601",0x10db7b2:"488bd6",0x10db7b5:"488bcd",
        0x10db7b8:"ff156a36e700",0x10db7be:"41ffc7",0x10db7c1:"4983c608",
        0x10db7c5:"4181ffa00e0000",0x10db7cc:"72a2"}
        for r,b in proof.items():
            if pe.read(r,len(bytes.fromhex(b))).hex()!=b:raise RuntimeError("Registration proof byte mismatch")
        rel=all_dir64(pe)
        rows=[]
        for i in range(274,286):
            n=0x1a6a420+8*i;k=0x1a71920+8*i
            name=string_at(pe,rel[n]);handler=rel[k]
            if not name.startswith("Unity.Burst.LowLevel.BurstCompilerService::") or not pe.executable(handler):raise RuntimeError("Handler identity mismatch")
            rows.append((i,name,hex(handler)))
        tsv(out/"proven-burst-icalls.tsv",["index","name","handler_rva"],rows)
        uw=pe.unwind();dis=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64);dis.detail=True
        resolver=0x756a20
        # Recognize adjacent LEA RDX,string / call resolver / MOV [RIP+slot],RAX.
        # Require exact decoded instructions, no guessed API names.
        seen,_=decode(pe,resolver,uw[resolver],dis)
        mapping=[]
        for at,ins in sorted(seen.items()):
            if ins.mnemonic!="lea" or len(ins.operands)!=2 or ins.operands[0].type!=X86_OP_REG or ins.operands[0].reg!=X86_REG_RDX:continue
            n=rip_target(pe,ins,ins.operands[1])
            if n is None:continue
            name=string_at(pe,n)
            if not re.fullmatch(r"mono_[A-Za-z0-9_]+",name):continue
            c=seen.get(at+ins.size)
            if c is None or cs.CS_GRP_CALL not in c.groups or not any(o.type==X86_OP_IMM and o.imm-pe.base==0x6703e0 for o in c.operands):continue
            m=seen.get(c.address-pe.base+c.size)
            if m is None or m.mnemonic!="mov" or len(m.operands)!=2 or m.operands[1].type!=X86_OP_REG or m.operands[1].reg!=X86_REG_RAX:continue
            slot=rip_target(pe,m,m.operands[0])
            if slot is not None:mapping.append((slot,name,at,c.address-pe.base,m.address-pe.base))
        tsv(out/"mono-api-mappings.tsv",["slot_rva","name","lea_rva","call_rva","store_rva"],((hex(s),n,hex(l),hex(c),hex(m)) for s,n,l,c,m in sorted(mapping)))
        api={s:n for s,n,_,_,_ in mapping}
        checks=0
        for s,n,l,c,m in mapping:
            if s not in SLOTS:continue
            try:rizin(pe,l,m-l+7,out/f"rizin-mono-{s:x}.txt");checks+=1
            except Exception as e:errors.append(str(e))
        if api.get(0x1f4ee28)!="mono_add_internal_call":errors.append("Known Mono registration control missing")
        edges=[];chosen=[]
        for r,basis in ROOTS.items():
            if r not in uw or not 0<uw[r]-r<=131072:continue
            ins,_=decode(pe,r,uw[r],dis)
            with (out/f"native-{r:x}.txt").open("w") as f:
                for at,i in sorted(ins.items()):
                    f.write(f"{at:#x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}\n")
                    if cs.CS_GRP_CALL not in i.groups and cs.CS_GRP_JUMP not in i.groups:continue
                    direct=next((o.imm-pe.base for o in i.operands if o.type==X86_OP_IMM),None)
                    if direct is not None and r<=direct<uw[r] and cs.CS_GRP_JUMP in i.groups:continue
                    indirect=next((v for o in i.operands if (v:=rip_target(pe,i,o)) is not None),None)
                    edges.append((hex(r),basis,hex(at),hex(direct) if direct is not None else "",hex(indirect) if indirect is not None else "",api.get(indirect,""),i.mnemonic+" "+i.op_str))
            if uw[r]-r<=16384:chosen.append(r)
        tsv(out/"native-resolver-edges.tsv",["root","basis","site","direct_rva","indirect_slot","resolved_mono_api","instruction"],edges)
        project=work/"project";project.mkdir()
        rc=a.command(["bash",a.GHIDRA,project,"CKSignature","-import",p,"-noanalysis","-scriptPath",a.ROOT/"ghidra_scripts","-postScript","CoreKeeperTargeted.java",out/"ghidra-signature.txt",",".join(hex(r) for r in chosen),"none","-log",out/"ghidra.log","-scriptlog",out/"ghidra-script.log","-deleteProject"],out/"ghidra-console.txt",1800)
        f=out/"ghidra-signature.txt";text=f.read_text(errors="replace") if f.exists() else ""
        n=text.count("\nFUNCTION ")-text.count("DECOMPILE_INCOMPLETE")
        if rc or "CK_GHIDRA_COMPLETE" not in text or n!=len(chosen):errors.append("Ghidra target decompilation incomplete")
        summary.extend(["ICALL_REGISTRATION_PROVEN=TRUE (exact bytes; common index 0..3743; call slot 0x1f4ee28)",
            f"Burst handlers={len(rows)}; adjacent Mono API mappings={len(mapping)}; Rizin slot samples={checks}",
            f"Signature Mono API slot 0x1f4e988={api.get(0x1f4e988,'UNRESOLVED')}",f"Compile Mono API slot 0x1f4e5a0={api.get(0x1f4e5a0,'UNRESOLVED')}",
            f"Native edge records={len(edges)}; Ghidra={n}/{len(chosen)}",
            "A resolved Mono API or native wrapper alone does not establish the 128-bit Burst export ID. Report the next external boundary or proven hash routine, not a guessed mapping."])
    (out/"SUMMARY.txt").write_text("\n".join(summary+["ERROR "+e for e in errors])+"\n")
    return int(bool(errors))
if __name__=="__main__":sys.exit(main())
