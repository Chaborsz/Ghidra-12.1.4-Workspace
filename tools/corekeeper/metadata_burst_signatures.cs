// Reflection-only metadata reader. Never load a game assembly for execution.
using System;
using System.IO;
using System.Reflection;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;

public static class MetadataBurstSignatures {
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
    public static class Probe {
        public static void Target(ref int value, List<string> names) {}
    }
    static int SelfTest() {
        var expected=typeof(Probe).GetMethod("Target");
        root=Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location);
        AppDomain.CurrentDomain.ReflectionOnlyAssemblyResolve+=Resolve;
        Assembly a=Assembly.ReflectionOnlyLoadFrom(Assembly.GetExecutingAssembly().Location);
        if(!a.ReflectionOnly)return 5;
        MethodBase m=a.ManifestModule.ResolveMethod(expected.MetadataToken);
        string sig=Signature(m);
        if(sig==null||sig!=Signature(expected)||!sig.Contains("System.Int32&")||!sig.Contains("System.Collections.Generic.List"))return 6;
        Console.WriteLine("SELFTEST_PASS\t"+sig);
        return 0;
    }
    public static int Main(string[] args) {
        if(args.Length==1&&args[0]=="--selftest")return SelfTest();
        if(args.Length!=4)return 2;
        root=Path.GetFullPath(args[0]);
        int rows;
        if(!Int32.TryParse(args[3],NumberStyles.None,CultureInfo.InvariantCulture,out rows)||rows<0||rows>200000)return 3;
        bool spec=args[2]=="spec";
        if(!spec&&args[2]!="def")return 3;
        AppDomain.CurrentDomain.ReflectionOnlyAssemblyResolve+=Resolve;
        Assembly a=Assembly.ReflectionOnlyLoadFrom(Path.GetFullPath(args[1]));
        if(!a.ReflectionOnly)return 4;
        Module module=a.ManifestModule;
        int prefix=spec?0x2b000000:0x06000000;
        int resolved=0,failed=0,relevant=0,unresolvedSignature=0,emitted=0;
        for(int i=1;i<=rows;i++){
            int token=prefix|i;
            try {
                MethodBase m=module.ResolveMethod(token);
                if(m==null){failed++;continue;}
                resolved++;
                if(m.DeclaringType==null||!Relevant(m.DeclaringType.ToString()))continue;
                relevant++;
                string sig=Signature(m);
                if(sig==null){
                    unresolvedSignature++;
                    if(unresolvedSignature<=40)Console.Error.WriteLine("SIGNATURE_UNRESOLVED\t"+token.ToString("x8")+"\t"+m.DeclaringType+"::"+m.Name);
                    continue;
                }
                Console.WriteLine(args[2]+"\t"+token.ToString("x8")+"\t"+sig);emitted++;
            }catch(Exception ex) {
                failed++;
                if(failed<=80)Console.Error.WriteLine("TOKEN_ERROR\t"+token.ToString("x8")+"\t"+ex.GetType().Name+"\t"+ex.Message.Replace('\r',' ').Replace('\n',' '));
            }
        }
        Console.WriteLine("COVERAGE\t"+rows+"\t"+resolved+"\t"+failed+"\t"+relevant+"\t"+unresolvedSignature+"\t"+emitted+"\t"+dependencyFailures);
        return 0;
    }
}
