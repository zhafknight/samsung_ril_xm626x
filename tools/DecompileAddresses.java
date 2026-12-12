// Headless Ghidra helper used to inspect the original vendor RIL.
// Usage: -postScript DecompileAddresses.java 0x2a810 0x4a4bc ...

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;

public class DecompileAddresses extends GhidraScript {
    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length == 0) {
            printerr("DecompileAddresses: at least one address is required");
            return;
        }

        DecompInterface decompiler = new DecompInterface();
        decompiler.toggleCCode(true);
        decompiler.toggleSyntaxTree(true);
        if (!decompiler.openProgram(currentProgram)) {
            printerr("DecompileAddresses: cannot open program in decompiler");
            return;
        }

        FunctionManager functions = currentProgram.getFunctionManager();
        try {
            for (String selector : args) {
                long raw = Long.decode(selector);
                // ELF function symbols encode Thumb state in bit zero, while
                // Ghidra's address is the even instruction address.
                Address address = toAddr(raw);
                Function function = functions.getFunctionContaining(address);
                if (function == null && (raw & 1L) != 0)
                    function = functions.getFunctionContaining(toAddr(raw & ~1L));
                if (function == null && (raw & 1L) == 0)
                    function = functions.getFunctionContaining(toAddr(raw | 1L));
                println("===== GHIDRA " + selector + " =====");
                if (function == null) {
                    println("NO_FUNCTION " + address);
                    FunctionIterator all = functions.getFunctions(true);
                    while (all.hasNext()) {
                        Function candidate = all.next();
                        long delta = candidate.getEntryPoint().getOffset() - raw;
                        if (delta >= -256 && delta <= 256)
                            println("NEARBY " + candidate.getName() + " " +
                                    candidate.getEntryPoint() + " " + candidate.getBody());
                    }
                    continue;
                }
                println("FUNCTION " + function.getName() + " " +
                        function.getEntryPoint() + " " + function.getBody());
                DecompileResults result =
                        decompiler.decompileFunction(function, 120, monitor);
                if (!result.decompileCompleted()) {
                    println("DECOMPILE_FAILED " + result.getErrorMessage());
                    continue;
                }
                println(result.getDecompiledFunction().getC());
            }
        } finally {
            decompiler.dispose();
        }
    }
}
