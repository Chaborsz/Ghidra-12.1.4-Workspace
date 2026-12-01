#!/usr/bin/env python3
"""Bounded, static Core Keeper analysis. Never executes game code."""
import csv
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
GHIDRA = ROOT / "ghidra_12.1.4_PUBLIC/support/analyzeHeadless"
RZ = ROOT / "tools/rizin/rizin"
RZBIN = ROOT / "tools/rizin/rz-bin"
SELECT = {
    "Pug.Other.dll", "Pug.Core.dll", "Pug.Base.dll", "Pug.ECS.Components.dll",
    "Pug.ECS.States.Components.dll", "Pug.ECS.States.Systems.dll",
    "Pug.ECS.SystemGroups.dll", "Pug.ECS.Conversion.dll", "Pug.ECS.States.Conversion.dll",
    "PugMod.dll", "Pug.Mod.dll", "Assembly-CSharp.dll", "Unity.Entities.dll",
    "Unity.Transforms.dll", "Unity.Physics.dll", "Unity.NetCode.dll",
    "FixedTick.dll", "MotionSmoothing.dll", "lib_burst_generated.dll",
}
REQUIRED = {"Pug.Other.dll", "Pug.ECS.Components.dll", "Pug.ECS.States.Systems.dll",
            "Pug.ECS.SystemGroups.dll", "Unity.Entities.dll", "Unity.Physics.dll"}
GHIDRA_TARGETS = {"Pug.Other.dll", "Pug.ECS.Components.dll", "Pug.ECS.States.Systems.dll",
                  "Pug.ECS.SystemGroups.dll", "Pug.ECS.States.Components.dll", "lib_burst_generated.dll"}
EXACT = {"EntityMonoBehaviour", "CameraManager", "RoundToPixelPerfectPosition", "PathFindUtility",
         "PathFindSystem", "BfsJob", "AStarJob", "VisualSmoothFollowSystem", "VisualSmoothFollowJob",
         "PetWalkStateSystem", "PetWalkStateUtility", "PetConverter", "PugSimulationSystemBase",
         "RunSimulationSystemGroup", "PugNoInterpolationLocalTransformDefaultVariant",
         "PugHighQuantizationLocalTransformDefaultVariant", "IMod", "PhysicsLayerID",
         "PlayerController", "PathFindCD", "PathFindBfsCD", "PathFindNodeBuffer", "HealthCD",
         "EnemyCD", "MovementSpeedCD", "EffectiveVelocityCD", "GrapplingHookIgnoreCD",
         "PetWalkStateCD", "VisualSmoothFollowEntityCD", "VisualSmoothFollowSpeedCD",
         "DontSerializeCD", "LocalTransform", "LocalToWorld", "PhysicsCollider",
         "PhysicsVelocity", "WorldSystemFilterFlags"}
METHODS = re.compile(r"^(ToRenderFromWorld|UpdateRenderOrigo|RoundPosition|RoundFloat|GetDirection|"
                     r"PathFindBfs|PathFindAStar|Execute|OriginalLambdaBody|CalculateMovementSpeed|"
                     r"CalculateSpeedMultiplier|OnCreate|OnUpdate|UpdatesInRunGroup|Convert|Bake|"
                     r"get_RenderOrigo|GetTarget|FindTarget|ApplyDamage|OnDestroy|GetPosition)$")
EXTRA = re.compile(r"PetWalkStateSystem.*Job|VisualSmoothFollow.*Job|PathFindSystem.*Job|"
                   r"(Damage|Combat|Target|Attack).*(System|Utility)$")
TOKEN_RE = re.compile(r"\b(?:call(?:virt)?|newobj|ldfld|ldflda|stfld|ldsfld|ldsflda|stsfld|"
                      r"ldtoken|ldftn|ldvirtftn|castclass|isinst|box|unbox(?:\.any)?)\s+0x([0-9a-fA-F]+)")
def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def command(args, output, seconds=180):
    with output.open("w", encoding="utf-8") as f:
        try:
            return subprocess.run([str(a) for a in args], stdout=f, stderr=subprocess.STDOUT,
                                  timeout=seconds, check=False).returncode
        except subprocess.TimeoutExpired:
            f.write("\nTIMEOUT\n")
            return 124

def extract(archive, dest, report, selection=SELECT, required=REQUIRED):
    seven = shutil.which("7zz") or shutil.which("7z")
    if not seven:
        raise RuntimeError("7zz/7z is required")
    raw = subprocess.check_output([seven, "l", "-slt", "-ba", str(archive)], timeout=180)
    report.joinpath("archive-inventory.txt").write_bytes(raw)
    entries = {}
    for block in re.split(r"\r?\n\r?\n", raw.decode("utf-8", errors="replace")):
        info = dict(line.split(" = ", 1) for line in block.splitlines() if " = " in line)
        if "Path" not in info or "CRC" not in info or not info["CRC"]:
            continue
        name = PurePosixPath(info["Path"].replace("\\", "/")).name
        if name not in selection:
            continue
        path = PurePosixPath(info["Path"].replace("\\", "/"))
        if path.is_absolute() or ".." in path.parts or "\n" in info["Path"]:
            raise RuntimeError("Unsafe archive entry")
        if name in entries:
            raise RuntimeError("Ambiguous archive member: " + name)
        entries[name] = info["Path"]
    if not required.issubset(entries):
        raise RuntimeError("Missing critical DLLs: " + ", ".join(sorted(required - entries.keys())))
    dest.mkdir()
    listfile = dest.parent / (dest.name + ".members")
    listfile.write_text("\n".join(entries.values()) + "\n", encoding="utf-8")
    rc = command([seven, "e", "-y", "-spd", "-scsUTF-8", str(archive),
                  "-i@" + str(listfile), "-o" + str(dest)], report / "extract.log", 600)
    if rc or any(not (dest / n).is_file() for n in entries):
        raise RuntimeError("Selected-member extraction failed")
    return sorted(entries)

def u16(b, o): return struct.unpack_from("<H", b, o)[0]
def u32(b, o): return struct.unpack_from("<I", b, o)[0]

class Metadata:
    """PE CLI metadata tables 0..10; enough for TypeDef/Field/MethodDef/MemberRef."""
    def __init__(self, path):
        self.b = b = path.read_bytes()
        pe = u32(b, 60)
        if b[pe:pe+4] != b"PE\0\0":
            raise ValueError("not PE")
        opt = pe+24
        ns, osize = u16(b, pe+6), u16(b, pe+20)
        magic = u16(b, opt)
        if magic not in (0x10b, 0x20b):
            raise ValueError("unknown PE optional header")
        dd = opt + (112 if magic == 0x20b else 96)
        self.base = struct.unpack_from("<Q" if magic == 0x20b else "<I", b,
                                       opt+(24 if magic == 0x20b else 28))[0]
        self.sections = [struct.unpack_from("<IIII", b, opt+osize+i*40+8) for i in range(ns)]
        cr = u32(b, dd+14*8)
        if not cr: raise ValueError("native PE")
        m = self.off(u32(b, self.off(cr)+8))
        if b[m:m+4] != b"BSJB": raise ValueError("bad CLI metadata")
        o = (m+16+u32(b,m+12)+3)&~3
        n = u16(b,o+2); o+=4
        streams={}
        for _ in range(n):
            r,z=struct.unpack_from("<II",b,o); e=b.index(0,o+8)
            streams[b[o+8:e].decode()] = (m+r,z); o=(e+4)&~3
        self.st=streams["#Strings"][0]; self.bl=streams["#Blob"][0]
        t=streams.get("#~",streams.get("#-"))[0]; h=b[t+6]
        valid=struct.unpack_from("<Q",b,t+8)[0]; o=t+24; counts={}
        for i in range(64):
            if valid>>i&1: counts[i]=u32(b,o); o+=4
        idx=lambda i:4 if counts.get(i,0)>=65536 else 2
        coded=lambda bits,ids:4 if max(counts.get(i,0) for i in ids)>=1<<(16-bits) else 2
        S,G,B=(4 if h&k else 2 for k in (1,2,4))
        T=coded(2,[2,1,27]); R=coded(2,[0,26,35,1]); M=coded(3,[2,1,26,6,27])
        layouts=[[2,S,G,G,G],[R,S,S],[4,S,S,T,idx(4),idx(6)],[idx(4)],
                 [2,S,B],[idx(6)],[4,2,2,S,B,idx(8)],[idx(8)],[2,2,S],[idx(2),T],[M,S,B]]
        if counts.get(3) or counts.get(5): raise ValueError("unoptimized pointer tables unsupported")
        self.rows={}
        for i,cols in enumerate(layouts):
            cnt=counts.get(i,0); sz=sum(cols); fmt="<"+"".join("H" if j==2 else "I" for j in cols)
            self.rows[i]=[struct.unpack_from(fmt,b,o+j*sz) for j in range(cnt)]
            o+=cnt*sz
        self.types={}; self.methods={}; self.fields={}
        for i,row in enumerate(self.rows[2]):
            name=self.string(row[1]); ns=self.string(row[2]); full=(ns+"." if ns else "")+name
            end=self.rows[2][i+1] if i+1<len(self.rows[2]) else [0,0,0,0,len(self.rows[4])+1,len(self.rows[6])+1]
            fs=range(row[4],end[4]); ms=range(row[5],end[5])
            self.types[i+1]=(full,fs,ms)
            for j in fs: self.fields[j]=(full,self.string(self.rows[4][j-1][1]))
            for j in ms: self.methods[j]=(full,self.string(self.rows[6][j-1][3]))
    def off(self,rva):
        for vs,va,raw,ptr in self.sections:
            if va<=rva<va+raw: return ptr+rva-va
        raise ValueError("unmapped RVA "+hex(rva))
    def string(self,n): return self.b[self.st+n:self.b.index(0,self.st+n)].decode(errors="replace")
    def blob(self,n):
        p=self.bl+n; x=self.b[p]
        if x&0x80==0: z,k=x,1
        elif x&0xc0==0x80: z,k=((x&0x3f)<<8)|self.b[p+1],2
        else: z,k=((x&0x1f)<<24)|int.from_bytes(self.b[p+1:p+4],"big"),4
        return self.b[p+k:p+k+z]
    def token(self,t):
        tab,n=t>>24,t&0xffffff
        try:
            if tab==6: return "::".join(self.methods[n])
            if tab==4: return "::".join(self.fields[n])
            if tab==2: return self.types[n][0]
            if tab==1:
                r=self.rows[1][n-1]; return self.string(r[2])+"."+self.string(r[1])
            if tab==10:
                r=self.rows[10][n-1]; tag=r[0]&7; ix=r[0]>>3
                return self.token(([2,1,26,6,27][tag]<<24)|ix)+"::"+self.string(r[1])
        except (IndexError,KeyError): pass
        return hex(t)
    def body(self,j):
        r=self.rows[6][j-1][0]
        if not r: return None
        o=self.off(r); b=self.b
        if b[o]&3==2: h,z=1,b[o]>>2
        elif b[o]&3==3: h,z=(u16(b,o)>>12)*4,u32(b,o+4)
        else: raise ValueError("bad method header")
        if h+z>len(b)-o: raise ValueError("truncated method")
        return r+h,b[o+h:o+h+z]

def inspect_managed(path, out, disasm):
    m=Metadata(path); records=[]; commands=[]; labels=[]
    for i,(n,fs,ms) in m.types.items():
        simple=n.rsplit(".",1)[-1]
        if simple not in EXACT and not EXTRA.search(simple): continue
        for j in fs:
            name=m.fields[j][1]; sig=m.blob(m.rows[4][j-1][2]).hex()
            records.append(("field",n,name,sig,"","",""))
        for j in ms:
            name=m.methods[j][1]; row=m.rows[6][j-1]; sig=m.blob(row[4]).hex()
            body=m.body(j) if METHODS.search(name) else None
            if body:
                r,code=body; digest=hashlib.sha256(code).hexdigest()
                records.append(("method",n,name,sig,hex(r),len(code),digest))
                if disasm and len(code)<=65536 and len(commands)<250:
                    labels.append((n,name,hex(m.base+r),len(code)))
                    commands.append("pD %d @ 0x%x"%(len(code),m.base+r))
            else: records.append(("method",n,name,sig,"","",""))
    with (out/"contracts.tsv").open("w",newline="",encoding="utf-8") as f:
        w=csv.writer(f,delimiter="\t"); w.writerow(["kind","type","member","raw_signature","il_rva","il_bytes","raw_il_sha256"]); w.writerows(records)
    if disasm and commands:
        # One Rizin command per invocation; do not accept echoed commands as instructions.
        with (out/"cil.txt").open("w",encoding="utf-8") as result:
            for k,c in enumerate(commands):
                tmp=out/"rizin-method.tmp"
                rc=command([RZ,"-q","-a","cil","-e","scr.color=0","-c",c,path],tmp,60)
                data=tmp.read_text(errors="replace"); tmp.unlink()
                result.write("\nMETHOD "+repr(labels[k])+"\n")
                for line in data.splitlines():
                    tok=TOKEN_RE.search(line)
                    result.write(line+(" ; "+m.token(int(tok.group(1),16)) if tok else "")+"\n")
                addr=int(labels[k][2],16)
                # Rizin must return at least one actual disassembly row at the method start.
                if rc or re.search(r"(?im)^\s*(?:ERROR|FATAL)\s*:",data) or not re.search(r"(?im)^\s*(?:[|│ ]*)0x0*%x\b[^\n]*\S"%addr,data):
                    raise RuntimeError("Rizin CIL disassembly not verified: "+repr(labels[k]))
    return records, len(commands)

def native_inventory(path, out, requested):
    """Use PE export and x64 unwind metadata, not a global speculative .text scan."""
    b=path.read_bytes(); pe=u32(b,60)
    if b[pe:pe+4]!=b"PE\0\0" or u16(b,pe+4)!=0x8664 or u16(b,pe+24)!=0x20b:
        raise ValueError("Expected native AMD64 PE32+")
    opt=pe+24; base=struct.unpack_from("<Q",b,opt+24)[0]; dd=opt+112
    ns=u16(b,pe+6); sec=opt+u16(b,pe+20)
    sections=[]
    for i in range(ns):
        o=sec+40*i
        name=b[o:o+8].split(b"\0")[0].decode(errors="replace")
        vs,va,raw,ptr=struct.unpack_from("<IIII",b,o+8)
        flags=u32(b,o+36)
        sections.append((name,va,vs,raw,ptr,flags))
    def off(rva,n=1):
        for _,va,vs,raw,ptr,_ in sections:
            if va<=rva and rva+n<=va+raw and ptr+rva-va+n<=len(b):
                return ptr+rva-va
        raise ValueError("Unmapped native RVA "+hex(rva))
    def executable(rva):
        return any(va<=rva<va+min(vs or raw,raw) and flags&0x20000000
                   for _,va,vs,raw,ptr,flags in sections)
    def string(rva):
        o=off(rva); end=b.find(b"\0",o,min(o+4096,len(b)))
        if end<0: raise ValueError("Unterminated export name")
        return b[o:end].decode("ascii",errors="replace")
    er,esz=struct.unpack_from("<II",b,dd)
    pr,psz=struct.unpack_from("<II",b,dd+24)
    unwind={}
    if pr and psz:
        if psz%12: raise ValueError("Invalid x64 exception directory size")
        o=off(pr,psz)
        for i in range(0,psz,12):
            start,end,info=struct.unpack_from("<III",b,o+i)
            if start and end>start and executable(start):
                unwind[start]=(end,info)
    with (out/"native-unwind.tsv").open("w",encoding="utf-8") as f:
        f.write("begin_rva\tend_rva\tunwind_rva\n")
        for start,(end,info) in sorted(unwind.items()):
            f.write(f"{start:08x}\t{end:08x}\t{info:08x}\n")
    exports=[]
    if er and esz:
        eo=off(er,40)
        ordinal,nfunc,nname,func,names,ords=struct.unpack_from("<IIIIII",b,eo+16)
        if nfunc>1000000 or nname>1000000: raise ValueError("Excessive export count")
        fo,no,oo=off(func,nfunc*4),off(names,nname*4),off(ords,nname*2)
        for i in range(nname):
            ix=u16(b,oo+2*i)
            if ix>=nfunc: raise ValueError("Bad export ordinal")
            name=string(u32(b,no+4*i)); rva=u32(b,fo+4*ix)
            kind="forwarder" if er<=rva<er+esz else "code" if executable(rva) else "noncode"
            exports.append((name,ordinal+ix,rva,kind))
    with (out/"native-exports.tsv").open("w",encoding="utf-8",newline="") as f:
        writer=csv.writer(f,delimiter="\t"); writer.writerow(["name","ordinal","rva","kind","unwind_end"])
        for name,ordinal,rva,kind in exports:
            writer.writerow([name,ordinal,hex(rva),kind,hex(unwind[rva][0]) if rva in unwind else ""])
    needles=re.compile(r"pathfind|bfsjob|astarjob|visualsmooth|petwalk|renderorigo|roundposition|localtransform|physicscollider",re.I)
    runtime=re.compile(r"^(?:_?burst[._](?:initialize|shutdown|get|set|abort|log|register|resolve|compile))$",re.I)
    relevant=[(name,rva) for name,_,rva,kind in exports if kind=="code" and needles.search(name)]
    support=[(name,rva) for name,_,rva,kind in exports if kind=="code" and runtime.search(name)]
    selected={}
    for name,rva in relevant+support:
        if len(selected)>=12: break
        # Do not attempt giant initialization functions without a proven project-specific edge.
        if unwind.get(rva,(rva+128,0))[0]-rva<=4096:
            selected.setdefault(rva,name)
    # Search the managed binaries for exact ASCII or UTF-16 export IDs.
    # Hits are evidence of a literal association only, never of a particular method.
    ids={name.lower():rva for name,_,rva,kind in exports if kind=="code" and re.fullmatch(r"[0-9a-fA-F]{32}",name)}
    hits=[]
    for dll in sorted(path.parent.glob("*.dll")):
        if dll==path: continue
        data=dll.read_bytes()
        for pattern,encoding in [(rb"(?<![0-9a-fA-F])[0-9a-fA-F]{32}(?![0-9a-fA-F])","ascii"),(rb"(?:[0-9a-fA-F]\x00){32}","utf-16le")]:
            for match in re.finditer(pattern,data):
                key=match.group().decode(encoding).lower()
                if key in ids: hits.append((dll.name,hex(match.start()),encoding,key,hex(ids[key])))
    with (out/"native-managed-literal-hits.tsv").open("w",encoding="utf-8",newline="") as f:
        writer=csv.writer(f,delimiter="\t"); writer.writerow(["assembly","file_offset","encoding","export_id","native_rva"]); writer.writerows(hits)
    # Do not equate literal matches with job ownership; report them for subsequent xref validation.
    if requested!="none":
        selected={int(x,16):"explicit_rva" for x in requested.split(",")}
        if any(not executable(r) for r in selected): raise ValueError("Requested native RVA is not executable")
    for option,filename in [("-E","rizin-native-exports.txt"),("-S","rizin-native-sections.txt")]:
        if command([RZBIN,option,path],out/filename,180):
            raise RuntimeError("Rizin native inventory failed: "+option)
    with (out/"native-targets.tsv").open("w",encoding="utf-8") as f:
        f.write("rva\tname\tbasis\n")
        for rva,name in selected.items():
            f.write(f"{rva:08x}\t{name}\t{'explicit' if name=='explicit_rva' else 'named export'}\n")
    for rva,name in selected.items():
        # A bounded independently disassembled window; not a full function boundary claim.
        size=min(128,unwind.get(rva,(rva+128,0))[0]-rva)
        if command([RZ,"-q","-e","scr.color=0","-c",
                    "pD %d @ 0x%x; q"%(size,base+rva),path],
                   out/("rizin-native-%08x.txt"%rva),90):
            raise RuntimeError("Rizin native disassembly failed")
    (out/"native-summary.txt").write_text(
        f"image_base={base:#x}\nnamed_exports={len(exports)}\nunwind_entries={len(unwind)}\n"
        f"project_named_exports={len(relevant)}\nruntime_named_exports={len(support)}\n"
        f"selected_targets={len(selected)}\n"
        f"managed_export_literal_hits={len(hits)}\n"
        "Hashed exports are not assigned to managed jobs without independent mapping evidence.\n",
        encoding="utf-8")
    return ",".join(hex(r) for r in selected) or "none",len(exports),len(unwind),len(relevant),len(selected)

def main():
    report=Path(sys.argv[1]).resolve()
    archive=Path(os.environ["COREKEEPER_ARCHIVE"]).expanduser().resolve(strict=True)
    burst_archive=os.environ.get("COREKEEPER_BURST_ARCHIVE","").strip()
    baseline=os.environ.get("COREKEEPER_BASELINE","").strip()
    rvas=os.environ.get("COREKEEPER_NATIVE_RVAS","").strip() or "none"
    if rvas!="none" and (not re.fullmatch(r"(?:0[xX])?[0-9a-fA-F]{1,16}(?:,(?:0[xX])?[0-9a-fA-F]{1,16}){0,15}",rvas)):
        raise ValueError("Native RVAs must be 1..16 comma-separated hexadecimal values")
    errors=[]; summary=[]; current_hashes={}; baseline_hashes={}
    with tempfile.TemporaryDirectory(prefix="ck-analysis-",dir=os.environ.get("RUNNER_TEMP")) as work:
        work=Path(work)
        for tag,src in [("current",archive)]+([("baseline",Path(baseline).expanduser().resolve(strict=True))] if baseline else []):
            dest=work/tag; rep=report/tag; rep.mkdir()
            (rep/"archive.sha256").write_text(sha(src)+"\n")
            names=extract(src,dest,rep)
            if tag=="current" and burst_archive:
                burst_src=Path(burst_archive).expanduser().resolve(strict=True)
                burst_rep=report/"burst-archive"; burst_rep.mkdir()
                (burst_rep/"archive.sha256").write_text(sha(burst_src)+"\n")
                burst_dest=work/"burst"
                name="lib_burst_generated.dll"
                extract(burst_src,burst_dest,burst_rep,{name},{name})
                if name in names:
                    if sha(dest/name)!=sha(burst_dest/name): raise ValueError("Conflicting Burst DLL copies")
                else:
                    shutil.move(str(burst_dest/name),str(dest/name)); names=sorted(names+[name])
            hashes=current_hashes if tag=="current" else baseline_hashes
            for name in names:
                p=dest/name; out=rep/name; out.mkdir(); hashes[name]=sha(p)
                (out/"sha256.txt").write_text(hashes[name]+"\n")
                native=name=="lib_burst_generated.dll"
                if not native:
                    try:
                        records,num=inspect_managed(p,out,tag=="current")
                        summary.append(f"{tag} {name}: {len(records)} metadata rows; {num} CIL requests")
                    except Exception as e: errors.append(f"{tag} {name}: {e}")
                if tag!="current": continue
                if command([RZBIN,"-I",p],out/"rizin-info.txt",90):
                    errors.append(name+": rz-bin info failed")
                native_rvas=rvas
                if native:
                    try:
                        native_rvas,ne,nu,nm,nt=native_inventory(p,out,rvas)
                        summary.append(f"Native Burst: {ne} named exports, {nu} unwind entries, {nm} project-name matches, {nt} targets")
                    except Exception as e:
                        errors.append(name+": native inventory failed: "+str(e)); native_rvas="none"
                if name in GHIDRA_TARGETS:
                    project=work/"project"; project.mkdir(exist_ok=True)
                    rc=command(["bash",GHIDRA,project,"CK","-import",p,"-noanalysis",
                                "-scriptPath",ROOT/"ghidra_scripts","-postScript","CoreKeeperTargeted.java",
                                out/"ghidra.txt",native_rvas if native else "none",
                                "none" if native else out/"contracts.tsv",
                                "-log",out/"ghidra.log","-scriptlog",out/"ghidra-script.log",
                                "-deleteProject"],out/"ghidra-console.txt",1200 if native else 300)
                    if rc or not (out/"ghidra.txt").is_file() or "CK_GHIDRA_COMPLETE" not in (out/"ghidra.txt").read_text(errors="replace"):
                        errors.append(name+": Ghidra targeted pass failed or incomplete")
                    else:
                        summary.append(name+": Ghidra PE inventory and IL-byte cross-check completed" if not native else name+": Ghidra native PE/targeted pass completed")
                        if native:
                            body=(out/"ghidra.txt").read_text(errors="replace")
                            failed=sum(body.count(s) for s in ("DECOMPILE_INCOMPLETE","FUNCTION_NOT_RECOVERED","REJECTED_NON_EXECUTABLE_RVA"))
                            summary.append(f"Native Ghidra: {body.count(chr(10)+'FUNCTION ')} recovered target entries; {failed} incomplete or rejected")
                            if failed: errors.append("Native Ghidra target decompilation incomplete")
            if tag=="current" and "lib_burst_generated.dll" not in names:
                summary.append("Native Burst DLL absent: native decompilation not performed.")
    if baseline:
        for n in sorted(current_hashes.keys()|baseline_hashes.keys()):
            state="SAME" if current_hashes.get(n)==baseline_hashes.get(n) else "CHANGED"
            if n not in baseline_hashes: state="ADDED"
            if n not in current_hashes: state="REMOVED"
            summary.append(f"binary {n}: {state}")
    else: summary.append("No baseline archive supplied; no exact binary comparison.")
    summary.append("Raw CIL hashes/signatures may change due to metadata token remapping; not semantic proof.")
    summary.append("Ghidra stock PE import is not a managed CIL decompiler. Runtime and compile validation remain separate.")
    (report/"SUMMARY.txt").write_text("\n".join(summary+["ERROR "+e for e in errors])+"\n",encoding="utf-8")
    return int(bool(errors))
if __name__=="__main__":
    sys.exit(main())
