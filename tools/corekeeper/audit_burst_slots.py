#!/usr/bin/env python3
"""Audit bounded Burst dispatcher and initializer ranges, without sweeping .text."""
import analyze as a
import collections
import csv
import os
from pathlib import Path
import re
import struct
import sys
import tempfile

class PE:
    def __init__(self,path):
        self.path=path;self.b=b=path.read_bytes()
        pe=a.u32(b,60);self.opt=pe+24
        if b[pe:pe+4]!=b"PE\0\0" or a.u16(b,pe+4)!=0x8664 or a.u16(b,self.opt)!=0x20b:
            raise ValueError("Not AMD64 PE32+")
        self.base=struct.unpack_from("<Q",b,self.opt+24)[0]; self.dd=self.opt+112
        self.sections=[]
        sec=self.opt+a.u16(b,pe+20)
        for i in range(a.u16(b,pe+6)):
            o=sec+i*40
            name=b[o:o+8].split(b"\0")[0].decode(errors="replace")
            vs,va,raw,ptr=struct.unpack_from("<IIII",b,o+8)
            self.sections.append((name,va,vs,raw,ptr,a.u32(b,o+36)))
    def section(self,r):
        return next((s for s in self.sections if s[1]<=r<s[1]+max(s[2],s[3])),None)
    def off(self,r,n=1):
        s=self.section(r)
        if not s or r+n>s[1]+s[3] or s[4]+r-s[1]+n>len(self.b): raise ValueError("Unmapped RVA "+hex(r))
        return s[4]+r-s[1]
    def read(self,r,n):
        o=self.off(r,n);return self.b[o:o+n]
    def executable(self,r):
        s=self.section(r);return bool(s and s[5]&0x20000000)
    def cstring(self,r):
        o=self.off(r);e=self.b.index(0,o,min(o+4096,len(self.b)));return self.b[o:e].decode("ascii",errors="replace")
    def exports(self):
        er,es=struct.unpack_from("<II",self.b,self.dd)
        eo=self.off(er,40);ord,nf,nn,fr,nr,orr=struct.unpack_from("<IIIIII",self.b,eo+16)
        if nf>1000000 or nn>1000000:raise ValueError("Excess exports")
        fo,no,oo=self.off(fr,nf*4),self.off(nr,nn*4),self.off(orr,nn*2)
        result={}
        for i in range(nn):
            ix=a.u16(self.b,oo+2*i)
            if ix>=nf:raise ValueError("Bad ordinal")
            r=a.u32(self.b,fo+4*ix)
            if self.executable(r):result[self.cstring(a.u32(self.b,no+4*i))]=r
        return result
    def unwind(self):
        r,n=struct.unpack_from("<II",self.b,self.dd+24)
        if n%12:raise ValueError("Bad unwind directory")
        o=self.off(r,n);result={}
        for i in range(0,n,12):
            start,end,info=struct.unpack_from("<III",self.b,o+i)
            if end>start and self.executable(start):result[start]=end
        return result

def tsv(path,header,rows):
    with path.open("w",encoding="utf-8",newline="") as f:
        w=csv.writer(f,delimiter="\t");w.writerow(header);w.writerows(rows)

def raw_dispatch_slots(pe,r,end):
    # Byte candidates, not instruction-boundary proof; cross-check representative entries below.
    b=pe.read(r,min(end-r,512));result=[]
    for m in re.finditer(rb"\xff[\x15\x25](....)",b,re.S):
        at=r+m.start();target=at+6+struct.unpack("<i",m.group(1))[0]
        s=pe.section(target)
        if s and s[0]==".data" and target%8==0:
            result.append((at,target,m.group().hex()))
    return result

def objdump(pe,start,end,path):
    rc=a.command(["objdump","-d","-M","intel","--insn-width=16",
                  "--start-address="+hex(pe.base+start),"--stop-address="+hex(pe.base+end),pe.path],path,180)
    if rc:raise RuntimeError("objdump failed")
    result=[]
    for line in path.read_text(errors="replace").splitlines():
        m=re.match(r"^\s*([0-9a-fA-F]+):\s*((?:[0-9a-fA-F]{2}\s+)+)\s*(.*?)\s*$",line)
        if not m:continue
        r=int(m.group(1),16)-pe.base;raw=bytes.fromhex(m.group(2));ins=m.group(3)
        if not start<=r<end or raw!=pe.read(r,len(raw)):raise RuntimeError("objdump byte mismatch")
        x=re.search(r"#\s*(?:0x)?([0-9a-fA-F]+)",ins)
        target=int(x.group(1),16)-pe.base if x else None
        result.append((r,raw,ins.split("#")[0].strip(),target))
    if not result or result[0][0]!=start:raise RuntimeError("No verified disassembly at requested RVA")
    return result

def rizin(pe,start,size,path):
    rc=a.command([a.RZ,"-q","-e","scr.color=0","-c","pD %d @ 0x%x"%(size,pe.base+start),pe.path],path,120)
    text=path.read_text(errors="replace")
    if rc or re.search(r"(?im)^\s*(?:ERROR|FATAL)\s*:",text) or not re.search(r"(?im)^\s*(?:[|│ ]*)0x0*%x\b[^\n]*\S"%(pe.base+start),text):
        raise RuntimeError("Rizin disassembly failed at "+hex(start))
    return text

def main():
    out=Path(sys.argv[1]).resolve();out.mkdir(exist_ok=True,parents=True)
    summary=[];errors=[]
    with tempfile.TemporaryDirectory(prefix="ck-burst-slots-",dir=os.environ.get("RUNNER_TEMP")) as t:
        work=Path(t);dest=work/"native"
        a.extract(Path(os.environ["COREKEEPER_BURST_ARCHIVE"]),dest,out,{"lib_burst_generated.dll"},{"lib_burst_generated.dll"})
        p=dest/"lib_burst_generated.dll";pe=PE(p);ex=pe.exports();uw=pe.unwind()
        (out/"native-sha256.txt").write_text(a.sha(p)+"\n")
        prim=sorted((n,r) for n,r in ex.items() if re.fullmatch(r"[0-9a-fA-F]{32}",n))
        # Only known export ranges. Functions without a trustworthy boundary are skipped.
        slots=collections.defaultdict(list);candidates=[];covered=0;scanned=0
        for h,r in prim:
            if r not in uw or not 0<uw[r]-r<=512:continue
            covered+=1;scanned+=uw[r]-r
            for at,slot,raw in raw_dispatch_slots(pe,r,uw[r]):
                candidates.append((h,r,at,slot,raw));slots[slot].append((h,r,at,raw))
        tsv(out/"dispatcher-slot-candidates.tsv",["hash","dispatcher_rva","instruction_candidate_rva","slot_rva","raw"],((h,hex(r),hex(at),hex(s),b) for h,r,at,s,b in candidates))
        summary.append(f"Primary exports={len(prim)}; bounded dispatchers={covered}; bytes scanned={scanned}; raw slot candidates={len(candidates)}; distinct slots={len(slots)}")
        if not slots:errors.append("No dispatcher slot candidates")
        # The global initializer is the only large code range decoded by this audit.
        init=ex.get("burst.initialize")
        if init is None or init not in uw or not 0<uw[init]-init<=524288:
            raise RuntimeError("No bounded global initializer: "+repr((init,uw.get(init))))
        ins=objdump(pe,init,uw[init],out/"global-initializer-objdump.txt")
        summary.append(f"Global initializer RVA={init:#x}; unwind end={uw[init]:#x}; instructions={len(ins)}")
        stores=[];pairs=[];refs=[]
        for i,(r,raw,op,target) in enumerate(ins):
            if target not in slots:continue
            refs.append((hex(r),hex(target),op,raw.hex()))
            # Conservative recognition: exact adjacent LEA reg,[RIP+code] then MOV [RIP+slot],reg.
            s=re.match(r"^mov\s+(?:QWORD PTR )?\[rip[^\]]*\]\s*,\s*(r[a-z0-9]+)$",op,re.I)
            if not s:continue
            stores.append((r,target,s.group(1).lower()))
            if not i:continue
            pr,pb,po,pt=ins[i-1]
            l=re.match(r"^lea\s+(r[a-z0-9]+)\s*,\s*\[rip[^\]]*\]$",po,re.I)
            if l and l.group(1).lower()==s.group(1).lower() and pt is not None and pe.executable(pt) and pr+len(pb)==r:
                pairs.append((target,pt,pr,r))
        tsv(out/"initializer-slot-references.tsv",["instruction_rva","slot_rva","instruction","raw"],refs)
        tsv(out/"initializer-slot-stores.tsv",["instruction_rva","slot_rva","register"],((hex(r),hex(s),reg) for r,s,reg in stores))
        tsv(out/"initializer-adjacent-pairs.tsv",["slot_rva","native_target_rva","lea_rva","store_rva","unwind_end","primary_hash_candidates"],((hex(s),hex(t),hex(l),hex(m),hex(uw[t]) if t in uw else "",";".join(sorted({x[0] for x in slots[s]}))) for s,t,l,m in pairs))
        summary.append(f"Global initializer references to candidate slots={len(refs)}; direct stores={len(stores)}; adjacent code-to-slot pairs={len(pairs)}")
        # Cross-check three representative raw dispatcher candidates by real decoded instructions and Ghidra.
        verified=[];chosen=[];seen=set()
        for h,r,at,s,raw in candidates:
            if r in seen:continue
            seen.add(r)
            if len(chosen)>=3:break
            decoded=objdump(pe,r,uw[r],out/("dispatcher-"+h+"-objdump.txt"))
            match=next((x for x in decoded if x[0]==at and x[3]==s and re.match(r"^(call|jmp)\s",x[2])),None)
            if match is None:continue
            data=rizin(pe,r,uw[r]-r,out/("dispatcher-"+h+"-rizin.txt"))
            if hex(pe.base+s)[2:] not in data.lower():
                errors.append("Rizin slot cross-check failed "+h);continue
            verified.append((h,hex(r),hex(s)));chosen.append(r)
        tsv(out/"verified-dispatcher-samples.tsv",["hash","dispatcher_rva","slot_rva"],verified)
        if len(chosen)!=3:errors.append("Expected three verified dispatcher samples")
        if chosen:
            project=work/"project";project.mkdir()
            rc=a.command(["bash",a.GHIDRA,project,"CKSlots","-import",p,"-noanalysis",
                "-scriptPath",a.ROOT/"ghidra_scripts","-postScript","CoreKeeperTargeted.java",
                out/"ghidra-dispatchers.txt",",".join(hex(r) for r in chosen),"none",
                "-log",out/"ghidra.log","-scriptlog",out/"ghidra-script.log","-deleteProject"],out/"ghidra-console.txt",900)
            f=out/"ghidra-dispatchers.txt";text=f.read_text(errors="replace") if f.exists() else ""
            count=sum(("Ram%016x"%(pe.base+int(s,16))) in text for _,_,s in verified)
            summary.append(f"Ghidra dispatcher slot address matches={count}/{len(chosen)}")
            if rc or "CK_GHIDRA_COMPLETE" not in text or count!=len(chosen):errors.append("Ghidra slot cross-check incomplete")
        # Trace literal neighborhoods in data sections; no arbitrary code scanning.
        literals=[]
        for name,va,vs,raw,ptr,flags in pe.sections:
            if name not in (".rdata",".data"):continue
            data=pe.b[ptr:ptr+raw]
            for term in (b"PathFindAStar",b"PathFindSystem",b"BurstCompilerService"):
                for m in re.finditer(re.escape(term),data):
                    lo=max(0,m.start()-64);hi=min(len(data),m.end()+64)
                    context="".join(chr(c) if 32<=c<127 else "." for c in data[lo:hi])
                    literals.append((name,hex(va+m.start()),term.decode(),hex(va+lo),context))
        tsv(out/"literal-context.tsv",["section","literal_rva","literal","context_start_rva","bounded_ascii_context"],literals)
        summary.append(f"Relevant data literal neighborhoods={len(literals)}")
        # Decode only samples of exact observed LEA/store pairs. No project attribution from slot linkage.
        for i,(s,t,l,m) in enumerate(pairs[:3]):
            end=next(x[0]+len(x[1]) for x in ins if x[0]==m)
            data=rizin(pe,l,end-l,out/("initializer-pair-%d-rizin.txt"%i))
            if any(hex(pe.base+x)[2:] not in data.lower() for x in (s,t)):
                errors.append("Rizin initializer pair target mismatch")
        summary.append("Adjacent pairs are static assignments, not proof of chosen runtime SIMD or managed method ownership.")
        summary.append("No global .text scan; only known primary export ranges, global initializer and selected samples.")
    (out/"SUMMARY.txt").write_text("\n".join(summary+["ERROR "+e for e in errors])+"\n")
    return int(bool(errors))

if __name__=="__main__":sys.exit(main())
