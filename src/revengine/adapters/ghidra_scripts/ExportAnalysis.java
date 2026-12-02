// Revengine helper: runs INSIDE Ghidra headless after auto-analysis.
// Environment variables:
//   REVENGINE_OUT         folder where the result files are written
//   REVENGINE_SUSPICIOUS  text file with one suspicious API name per line
// Writes: functions.tsv, pseudocode.c, summary.txt (summary last = "finished" marker).

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Data;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.symbol.ExternalReference;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.Symbol;

public class ExportAnalysis extends GhidraScript {

    private static final int MAX_DECOMPILE = 40;
    private static final int DECOMPILE_TIMEOUT_SECONDS = 30;
    private static final int MAX_LISTED = 20000;

    @Override
    protected void run() throws Exception {
        String outEnv = System.getenv("REVENGINE_OUT");
        String suspiciousEnv = System.getenv("REVENGINE_SUSPICIOUS");
        if (outEnv == null || suspiciousEnv == null) {
            throw new IllegalStateException("REVENGINE_OUT / REVENGINE_SUSPICIOUS not set");
        }
        Path outDir = Paths.get(outEnv);
        Files.createDirectories(outDir);
        Set<String> suspicious =
            new HashSet<>(Files.readAllLines(Paths.get(suspiciousEnv), StandardCharsets.UTF_8));

        List<String> rows = new ArrayList<>();
        rows.add("address\tname\tsize\tcallers\tapis");
        List<Function> interesting = new ArrayList<>();
        Map<Function, Set<String>> hitsByFunction = new LinkedHashMap<>();
        int total = 0;
        int named = 0;

        FunctionIterator functions = currentProgram.getFunctionManager().getFunctions(true);
        while (functions.hasNext() && !monitor.isCancelled()) {
            Function f = functions.next();
            total++;
            if (!f.getName().startsWith("FUN_")) {
                named++;
            }
            Set<String> hits = f.isThunk() ? new TreeSet<String>() : findSuspiciousCalls(f, suspicious);
            if (total <= MAX_LISTED) {
                rows.add(String.format("%s\t%s\t%d\t%d\t%s", f.getEntryPoint(), f.getName(),
                    f.getBody().getNumAddresses(), f.getSymbol().getReferenceCount(),
                    String.join(",", hits)));
            }
            if (!hits.isEmpty()) {
                interesting.add(f);
                hitsByFunction.put(f, hits);
            }
        }

        interesting.sort((a, b) -> hitsByFunction.get(b).size() - hitsByFunction.get(a).size());

        StringBuilder code = new StringBuilder();
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);
        List<Function> order = new ArrayList<>();
        AddressIterator exported = currentProgram.getSymbolTable().getExternalEntryPointIterator();
        while (exported.hasNext() && order.size() < 20) {
            Function e = getFunctionAt(exported.next());
            if (e != null && !e.getName().equals("entry") && !order.contains(e)) {
                order.add(e);
                hitsByFunction.putIfAbsent(e, new TreeSet<String>());
            }
        }
        for (Function f : interesting) {
            if (!order.contains(f)) {
                order.add(f);
            }
        }
        int decompiled = 0;
        for (Function f : order) {
            if (decompiled >= MAX_DECOMPILE || monitor.isCancelled()) {
                break;
            }
            DecompileResults result = decomp.decompileFunction(f, DECOMPILE_TIMEOUT_SECONDS, monitor);
            code.append("// ").append(f.getName()).append(" @ ").append(f.getEntryPoint())
                .append(" -> ").append(String.join(", ", hitsByFunction.get(f))).append("\n");
            if (result != null && result.decompileCompleted()) {
                code.append(result.getDecompiledFunction().getC());
            } else {
                code.append("// gagal didekompilasi\n");
            }
            code.append("\n\n");
            decompiled++;
        }
        decomp.dispose();

        String summary = "language=" + currentProgram.getLanguageID() + "\n"
            + "image_base=" + currentProgram.getImageBase() + "\n"
            + "functions=" + total + "\n"
            + "named=" + named + "\n"
            + "interesting=" + interesting.size() + "\n"
            + "decompiled=" + decompiled + "\n"
            + "entry=" + entryPoint() + "\n";

        writeCallMap(outDir);
        Files.write(outDir.resolve("functions.tsv"), rows, StandardCharsets.UTF_8);
        Files.write(outDir.resolve("pseudocode.c"), code.toString().getBytes(StandardCharsets.UTF_8));
        Files.write(outDir.resolve("summary.txt"), summary.getBytes(StandardCharsets.UTF_8));
    }

    private String entryPoint() {
        AddressIterator it = currentProgram.getSymbolTable().getExternalEntryPointIterator();
        return it.hasNext() ? it.next().toString() : "";
    }

    private void writeCallMap(Path outDir) throws Exception {
        List<String> rows = new ArrayList<>();
        rows.add("address\tname\tcallees\tstrings");
        int count = 0;
        FunctionIterator all = currentProgram.getFunctionManager().getFunctions(true);
        while (all.hasNext() && !monitor.isCancelled() && count < MAX_LISTED) {
            Function f = all.next();
            count++;
            if (f.isThunk()) {
                continue;
            }
            List<String> callees = new ArrayList<>();
            for (Function c : f.getCalledFunctions(monitor)) {
                if (callees.size() < 15) {
                    callees.add(c.getName() + "@" + c.getEntryPoint());
                }
            }
            Set<String> texts = new LinkedHashSet<>();
            InstructionIterator instructions = currentProgram.getListing().getInstructions(f.getBody(), true);
            while (instructions.hasNext() && texts.size() < 5) {
                for (Reference ref : instructions.next().getReferencesFrom()) {
                    Data d = currentProgram.getListing().getDataAt(ref.getToAddress());
                    if (d != null && d.hasStringValue() && d.getValue() != null) {
                        String s = d.getValue().toString().replaceAll("[\\t\\r\\n|;]+", " ").trim();
                        if (s.length() >= 4) {
                            texts.add(s.length() > 60 ? s.substring(0, 60) : s);
                        }
                    }
                }
            }
            rows.add(f.getEntryPoint() + "\t" + f.getName() + "\t" + String.join("|", callees) + "\t" + String.join(";;", texts));
        }
        Files.write(outDir.resolve("callmap.tsv"), rows, StandardCharsets.UTF_8);
    }
    private Set<String> findSuspiciousCalls(Function f, Set<String> suspicious) {
        Set<String> hits = new TreeSet<>();
        InstructionIterator instructions = currentProgram.getListing().getInstructions(f.getBody(), true);
        while (instructions.hasNext()) {
            Instruction instruction = instructions.next();
            for (Reference ref : instruction.getReferencesFrom()) {
                String name = referenceName(ref);
                if (name != null && suspicious.contains(name)) {
                    hits.add(name);
                }
            }
        }
        return hits;
    }

    private String referenceName(Reference ref) {
        if (ref instanceof ExternalReference) {
            return normalize(((ExternalReference) ref).getLabel());
        }
        Symbol symbol = currentProgram.getSymbolTable().getPrimarySymbol(ref.getToAddress());
        return symbol == null ? null : normalize(symbol.getName());
    }

    // "PTR_ReadProcessMemory_140001234" and "thunk_ReadProcessMemory" -> "ReadProcessMemory"
    private static String normalize(String name) {
        if (name == null) {
            return null;
        }
        String s = name;
        int sep = s.lastIndexOf("::");
        if (sep >= 0) {
            s = s.substring(sep + 2);
        }
        if (s.startsWith("PTR_")) {
            s = s.substring(4);
        }
        if (s.startsWith("thunk_")) {
            s = s.substring(6);
        }
        return s.replaceAll("_[0-9a-fA-F]{6,}$", "");
    }
}