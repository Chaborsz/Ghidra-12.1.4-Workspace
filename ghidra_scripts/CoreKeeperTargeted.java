// Core Keeper targeted PE inventory / native decompilation.
// Managed DLLs are deliberately not disassembled as x86. CIL is handled by Rizin.
// @category CoreKeeper
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;

public class CoreKeeperTargeted extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 2) throw new IllegalArgumentException("report path and native RVAs required");
        try (PrintWriter out = new PrintWriter(args[0], StandardCharsets.UTF_8)) {
            out.println("program=" + currentProgram.getName());
            out.println("format=" + currentProgram.getExecutableFormat());
            out.println("language=" + currentProgram.getLanguageID());
            out.println("imageBase=" + currentProgram.getImageBase());
            for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
                out.printf("block\t%s\t%s\t%d\t%s%s%s%n", b.getName(), b.getStart(), b.getSize(),
                    b.isRead() ? "r" : "-", b.isWrite() ? "w" : "-", b.isExecute() ? "x" : "-");
            }
            SymbolIterator syms = currentProgram.getSymbolTable().getAllSymbols(true);
            int count = 0;
            while (syms.hasNext() && count < 500 && !monitor.isCancelled()) {
                Symbol s = syms.next();
                String n = s.getName(true).toLowerCase(java.util.Locale.ROOT);
                if (n.contains("pathfind") || n.contains("renderorigo") || n.contains("visualsmooth") ||
                    n.contains("petwalk") || n.contains("roundposition") || n.contains("damage") ||
                    n.contains("collider") || n.contains("simulationgroup") || n.contains("metadata") ||
                    n.contains("cliheader") || n.contains("cor20") || n.contains("t ometadata".replace(" ", ""))) {
                    out.println("symbol\t" + s.getAddress() + "\t" + s.getName(true));
                    count++;
                }
            }
            if ("none".equals(args[1])) {
                out.println("No native RVAs requested: PE inventory only; no CIL decompilation claimed.");
            } else {
                DecompInterface d = new DecompInterface();
                try {
                    if (!d.openProgram(currentProgram)) throw new IllegalStateException("Decompiler open failed");
                    for (String item : args[1].split(",")) {
                        monitor.checkCancelled();
                        long rva = Long.parseUnsignedLong(item.replaceFirst("^(0x|0X)", ""), 16);
                        Address a = currentProgram.getImageBase().add(rva);
                        MemoryBlock b = currentProgram.getMemory().getBlock(a);
                        if (b == null || !b.isExecute()) {
                            out.println("REJECTED_NON_EXECUTABLE_RVA " + item);
                            continue;
                        }
                        Function f = getFunctionAt(a);
                        if (f == null) {
                            disassemble(a);
                            f = createFunction(a, null);
                        }
                        if (f == null) {
                            out.println("FUNCTION_NOT_RECOVERED " + item);
                            continue;
                        }
                        out.println("FUNCTION " + item + " " + f.getName());
                        DecompileResults result = d.decompileFunction(f, 45, monitor);
                        if (result.decompileCompleted() && result.getDecompiledFunction() != null)
                            out.println(result.getDecompiledFunction().getC());
                        else out.println("DECOMPILE_INCOMPLETE " + result.getErrorMessage());
                    }
                } finally { d.dispose(); }
            }
            if (out.checkError()) throw new java.io.IOException("Report write failed");
        }
    }
}
