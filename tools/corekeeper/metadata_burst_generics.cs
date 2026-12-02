// Reflection-only metadata reader. Never load a game assembly for execution.
using System;
using System.IO;
using System.Reflection;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;

public static class MetadataBurstGenerics {
    static string root;
    static int dependencyFailures;
    static readonly Dictionary<string,Assembly> deps = new Dictionary<string,Assembly>(StringComparer.OrdinalIgnoreCase);
    static Assembly Resolve(object sender, ResolveEventArgs e) {
        AssemblyName requested = new AssemblyName(e.Name);
        Assembly found;
        if(deps.TryGetValue(e.Name,out found))return found;
        foreach(Assembly existing in AppDomain.CurrentDomain.ReflectionOnlyGetAssemblies()) {
            if(String.Equals(existing.FullName,e.Name,StringComparison.OrdinalIgnoreCase)){
                deps[e.Name]=existing;return existing;
            }
        }
        if(requested.Name.IndexOfAny(new[]{'/', '\\'})>=0)return null;
        string path=Path.Combine(root,requested.Name+".dll");
        try {
            if(File.Exists(path)) {
                AssemblyName actual=AssemblyName.GetAssemblyName(path);
                if(!String.Equals(actual.FullName,requested.FullName,StringComparison.OrdinalIgnoreCase)) {
                    dependencyFailures++;
                    if(dependencyFailures<=40) Console.Error.WriteLine("DEPENDENCY_IDENTITY_MISMATCH\t"+e.Name+"\t"+actual.FullName);
                    return null;
                }
                found=Assembly.ReflectionOnlyLoadFrom(path);
            } else {
                found=Assembly.ReflectionOnlyLoad(e.Name);
            }
            if(found!=null && found.ReflectionOnly){deps[e.Name]=found;return found;}
        } catch(Exception ex) {
            dependencyFailures++;
            if(dependencyFailures<=40) Console.Error.WriteLine("DEPENDENCY_ERROR\t"+e.Name+"\t"+ex.GetType().Name);
        }
        return null;
    }
    static bool Relevant(string s) {
        if(s==null)return false;
        foreach(string key in new[]{"BfsJob","AStarJob","VisualSmoothFollow","PathFind","PetWalk","JobChunkProducer"})
            if(s.IndexOf(key,StringComparison.Ordinal)>=0)return true;
        return false;
    }
    static string Signature(MethodBase m) {
        if(m==null||m.DeclaringType==null)return null;
        string owner=m.DeclaringType.AssemblyQualifiedName;
        if(String.IsNullOrEmpty(owner))return null;
        var pars=new List<string>();
        foreach(ParameterInfo pi in m.GetParameters()) {
            string n=pi.ParameterType.AssemblyQualifiedName;
            if(String.IsNullOrEmpty(n))return null;
            pars.Add(n);
        }
        return owner+"::"+m.Name+"("+String.Join("|",pars.ToArray())+")";
    }

    static readonly string ProducerName="Unity.Entities.JobChunkExtensions+JobChunkProducer"+(char)96+"1";
    static readonly string[] Jobs={"PathFindSystem+BfsJob","PathFindSystem+AStarJob","VisualSmoothFollowSystem+VisualSmoothFollowJob"};
    static readonly BindingFlags Declared=BindingFlags.Public|BindingFlags.NonPublic|BindingFlags.Static|BindingFlags.Instance|BindingFlags.DeclaredOnly;
    static int targetErrors,refErrors,emitted;
    static bool IsTargetProducer(Type t) {
        return t!=null && !t.ContainsGenericParameters && t.IsGenericType && t.GetGenericTypeDefinition().FullName==ProducerName &&
            t.GetGenericArguments().Length==1 && Jobs.Contains(t.GetGenericArguments()[0].FullName);
    }
    static void Emit(string origin, MethodBase m, string job, string token) {
        if(m==null || m.ContainsGenericParameters || m.DeclaringType==null || m.DeclaringType.ContainsGenericParameters)return;
        string sig=Signature(m);
        if(sig==null)throw new InvalidOperationException("Unresolved closed signature");
        Console.WriteLine("CANDIDATE\t"+origin+"\t"+job+"\t"+token+"\t"+sig);emitted++;
    }
    static void Error(string kind,string context,Exception ex) {
        Console.Error.WriteLine(kind+"\t"+context+"\t"+ex.GetType().Name+"\t"+ex.Message.Replace('\n',' ').Replace('\r',' '));
    }
    static Assembly Load(string name){
        var a=Assembly.ReflectionOnlyLoadFrom(Path.Combine(root,name));
        if(!a.ReflectionOnly)throw new InvalidOperationException("Not reflection-only");
        return a;
    }
    static void EmitMethods(string origin,Type t,string token) {
        foreach(MethodInfo m in t.GetMethods(Declared)){
            if(m.Name!="Execute"&&m.Name!="ExecuteInternal"&&m.Name!="Initialize")continue;
            Emit(origin,m,t.GetGenericArguments()[0].FullName,token??m.MetadataToken.ToString("x8"));
        }
    }
    public static int Main(string[] args) {
        if(args.Length!=3)return 2;
        root=Path.GetFullPath(args[0]);
        AppDomain.CurrentDomain.ReflectionOnlyAssemblyResolve+=Resolve;
        var pug=Load("Pug.Other.dll");var ecs=Load("Unity.Entities.dll");
        var producer=ecs.GetType(ProducerName,true);
        if(!producer.IsGenericTypeDefinition||producer.GetGenericArguments().Length!=1)return 3;
        Console.WriteLine("PRODUCER\t"+producer.AssemblyQualifiedName);
        foreach(string name in Jobs) {
            try {
                Type job=pug.GetType(name,true);
                if(!job.IsValueType||job.ContainsGenericParameters)throw new InvalidOperationException("Expected closed struct");
                Type iface=job.GetInterfaces().FirstOrDefault(x=>x.FullName=="Unity.Entities.IJobChunk");
                if(iface==null)throw new InvalidOperationException("IJobChunk not implemented");
                Console.WriteLine("JOB\t"+name+"\t"+job.AssemblyQualifiedName+"\t"+iface.AssemblyQualifiedName);
                try {
                    foreach(var attr in CustomAttributeData.GetCustomAttributes(iface))
                        if(attr.Constructor.DeclaringType.Name=="JobProducerTypeAttribute")
                            foreach(var val in attr.ConstructorArguments)Console.WriteLine("PRODUCER_ATTRIBUTE\t"+name+"\t"+val.Value);
                } catch(Exception ex){Error("ATTRIBUTE_ERROR",name,ex);}
                Type closed=producer.MakeGenericType(job);
                if(!IsTargetProducer(closed))throw new InvalidOperationException("Generic closure failed");
                Console.WriteLine("CLOSED_TYPE\t"+name+"\t"+closed.AssemblyQualifiedName);
                EmitMethods("closed-producer",closed,null);
            }catch(Exception ex){targetErrors++;Error("TARGET_ERROR",name,ex);}
        }
        int refSeen=0,refRelevant=0;
        foreach(string line in File.ReadLines(args[1])){
            string[] p=line.Split('\t');if(p.Length!=3)continue;
            Assembly a=p[0]=="Pug.Other.dll"?pug:ecs;
            int token=Int32.Parse(p[2],NumberStyles.HexNumber,CultureInfo.InvariantCulture);
            refSeen++;
            try {
                if(p[1]=="type"){
                    Type t=a.ManifestModule.ResolveType(token);
                    if(!IsTargetProducer(t))continue;
                    refRelevant++;
                    Console.WriteLine("TYPESPEC\t"+p[0]+"\t"+p[2]+"\t"+t.AssemblyQualifiedName);
                    EmitMethods("typespec",t,p[2]);
                }else{
                    MethodBase m=a.ManifestModule.ResolveMethod(token);
                    if(m==null||!IsTargetProducer(m.DeclaringType))continue;
                    refRelevant++;
                    Console.WriteLine("MEMBERREF\t"+p[0]+"\t"+p[2]+"\t"+m.DeclaringType.AssemblyQualifiedName+"\t"+m.Name);
                    Emit("memberref",m,m.DeclaringType.GetGenericArguments()[0].FullName,p[2]);
                }
            }catch(Exception ex){refErrors++;if(refErrors<=80)Error("REF_ERROR",p[0]+":"+p[2],ex);}
        }
        int controls=0;
        foreach(string line in File.ReadLines(args[2])){
            var p=line.Split('\t');if(p.Length!=2)continue;
            Assembly a=p[0]=="Pug.Other.dll"?pug:Load(p[0]);
            int token=Int32.Parse(p[1],NumberStyles.HexNumber,CultureInfo.InvariantCulture);
            try{
                string sig=Signature(a.ManifestModule.ResolveMethod(token));
                if(sig==null)throw new InvalidOperationException("Missing positive control signature");
                Console.WriteLine("CONTROL\t"+p[0]+"\t"+p[1]+"\t"+sig);controls++;
            }catch(Exception ex){Error("CONTROL_ERROR",p[0]+":"+p[1],ex);}
        }
        Console.WriteLine("COVERAGE\t"+targetErrors+"\t"+refSeen+"\t"+refRelevant+"\t"+refErrors+"\t"+emitted+"\t"+controls+"\t"+dependencyFailures);
        return targetErrors==0?0:1;
    }
}
