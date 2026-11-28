// Revengine helper: answers ONE question about an already analyzed program. Runs INSIDE Ghidra headless.
// Environment variables:
//   REVENGINE_CMD     functions | decompile | disasm | callers | callees | strings
//   REVENGINE_ARG     function name, address, or search text
//   REVENGINE_ANSWER  file where the answer is written

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.symbol.ExternalReference;
import ghidra.program.model.symbol.Reference;
import ghidra.program.util.DefinedDataIterator;

public class Query extends GhidraScript {

    private static final int MAX_ROWS = 200;
    private static final int MAX_INSTRUCTIONS = 400;
    private static final int RAW_INSTRUCTIONS = 60;
    private final List<String> out = new ArrayList<>();

    @Override
    protected void run() throws Exception {
        String answerPath = System.getenv("REVENGINE_ANSWER");
        if (answerPath == null) {
            throw new IllegalStateException("REVENGINE_ANSWER not set");
        }
        String cmd = env("REVENGINE_CMD");
        String arg = env("REVENGINE_ARG").trim();
        try {
            switch (cmd) {
                case "functions":
                    listFunctions(arg);
                    break;
                case "decompile":
                    decompile(arg);
                    break;
                case "disasm":
                    disasm(arg);
                    break;
                case "callers":
                    callers(arg);
                    break;
                case "callees":
                    callees(arg);
                    break;
                case "strings":
                    findStrings(arg);
                    break;
                default:
                    out.add("Perintah tidak dikenal: " + cmd);
            }
        } catch (Exception e) {
            out.add("ERROR: " + e);
        }
        Files.write(Paths.get(answerPath), out, StandardCharsets.UTF_8);
    }

    private static String env(String name) {
        String value = System.getenv(name);
        return value == null ? "" : value;
    }

    private Address resolveAddress(String text) {
        try {
            String t = text.startsWith("0x") || text.startsWith("0X") ? text.substring(2) : text;
            return currentProgram.getAddressFactory().getAddress(t);
        } catch (Exception e) {
            return null;
        }
    }

    // Name first (exact, then ignoring case), then address.
    private Function resolve(String text) {
        if (text.isEmpty()) {
            return null;
        }
        Function ignoreCase = null;
        FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
        while (it.hasNext()) {
            Function f = it.next();
            if (f.getName().equals(text)) {
                return f;
            }
            if (ignoreCase == null && f.getName().equalsIgnoreCase(text)) {
                ignoreCase = f;
            }
        }
        if (ignoreCase != null) {
            return ignoreCase;
        }
        Address a = resolveAddress(text);
        return a == null ? null : getFunctionContaining(a);
    }

    private Function need(String arg) {
        Function f = resolve(arg);
        if (f == null) {
            out.add("Fungsi tidak ketemu: '" + arg + "'. Beri nama fungsi atau alamat (contoh 0x401000).");
        }
        return f;
    }

    private void listFunctions(String filter) {
        String key = filter.toLowerCase();
        int matched = 0;
        List<String> rows = new ArrayList<>();
        FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
        while (it.hasNext()) {
            Function f = it.next();
            if (!key.isEmpty() && !f.getName().toLowerCase().contains(key)) {
                continue;
            }
            matched++;
            if (rows.size() < MAX_ROWS) {
                rows.add(f.getEntryPoint() + "\t" + f.getName() + "\t" + f.getBody().getNumAddresses() + " alamat");
            }
        }
        out.add("# " + matched + " fungsi cocok" + (matched > rows.size() ? ", " + rows.size() + " pertama ditampilkan" : ""));
        out.addAll(rows);
    }

    private void decompile(String arg) {
        Function f = need(arg);
        if (f == null) {
            return;
        }
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);
        DecompileResults result = decomp.decompileFunction(f, 60, monitor);
        out.add("// " + f.getName() + " @ " + f.getEntryPoint());
        if (result != null && result.decompileCompleted()) {
            out.add(result.getDecompiledFunction().getC());
        } else {
            out.add("// gagal didekompilasi");
        }
        decomp.dispose();
    }

    private void disasm(String arg) {
        Function f = resolve(arg);
        InstructionIterator it;
        int limit;
        if (f != null) {
            out.add("# " + f.getName() + " @ " + f.getEntryPoint());
            it = currentProgram.getListing().getInstructions(f.getBody(), true);
            limit = MAX_INSTRUCTIONS;
        } else {
            Address a = resolveAddress(arg);
            if (a == null) {
                out.add("Tidak ketemu: '" + arg + "'. Beri nama fungsi atau alamat (contoh 0x401000).");
                return;
            }
            out.add("# instruksi mulai dari " + a + " (bukan di dalam fungsi yang dikenal)");
            it = currentProgram.getListing().getInstructions(a, true);
            limit = RAW_INSTRUCTIONS;
        }
        int n = 0;
        while (it.hasNext() && n < limit) {
            Instruction ins = it.next();
            out.add(ins.getAddress() + "  " + ins);
            n++;
        }
        if (it.hasNext()) {
            out.add("# dipotong di " + limit + " instruksi");
        }
    }

    private void callers(String arg) {
        Function f = need(arg);
        if (f == null) {
            return;
        }
        out.add("# pemanggil " + f.getName() + " @ " + f.getEntryPoint() + " (alamat panggilan, lalu fungsi pemanggil)");
        int n = 0;
        for (Reference ref : getReferencesTo(f.getEntryPoint())) {
            if (!ref.getReferenceType().isCall()) {
                continue;
            }
            if (n++ >= MAX_ROWS) {
                out.add("# dipotong di " + MAX_ROWS + " baris");
                break;
            }
            Function caller = getFunctionContaining(ref.getFromAddress());
            out.add(ref.getFromAddress() + "\t"
                + (caller == null ? "(di luar fungsi yang dikenal)" : caller.getName() + " @ " + caller.getEntryPoint()));
        }
        if (n == 0) {
            out.add("Tidak ada panggilan langsung yang ditemukan (bisa saja dipanggil tidak langsung atau lewat thunk).");
        }
    }

    private void callees(String arg) {
        Function f = need(arg);
        if (f == null) {
            return;
        }
        out.add("# " + f.getName() + " @ " + f.getEntryPoint() + " memanggil (alamat panggilan, lalu target)");
        InstructionIterator it = currentProgram.getListing().getInstructions(f.getBody(), true);
        int n = 0;
        while (it.hasNext()) {
            Instruction ins = it.next();
            for (Reference ref : ins.getReferencesFrom()) {
                if (!ref.getReferenceType().isCall()) {
                    continue;
                }
                if (n++ >= MAX_ROWS) {
                    out.add("# dipotong di " + MAX_ROWS + " baris");
                    return;
                }
                Address to = ref.getToAddress();
                Function target = getFunctionAt(to);
                String name;
                if (target != null) {
                    name = target.getName() + " @ " + to;
                } else if (ref.isExternalReference()) {
                    name = "(luar) " + ((ExternalReference) ref).getLabel();
                } else {
                    name = "alamat " + to;
                }
                out.add(ins.getAddress() + "\t" + name);
            }
        }
        if (n == 0) {
            out.add("Tidak ada panggilan langsung di dalam fungsi ini.");
        }
    }

    private void findStrings(String filter) {
        String key = filter.toLowerCase();
        int matched = 0;
        List<String> rows = new ArrayList<>();
        for (Data d : currentProgram.getListing().getDefinedData(true)) { if (!d.hasStringValue()) continue;
            Object value = d.getValue();
            String s = value == null ? "" : value.toString();
            if (!key.isEmpty() && !s.toLowerCase().contains(key)) {
                continue;
            }
            matched++;
            if (rows.size() >= MAX_ROWS) {
                continue;
            }
            Set<String> users = new TreeSet<>();
            for (Reference ref : getReferencesTo(d.getAddress())) {
                Function user = getFunctionContaining(ref.getFromAddress());
                if (user != null) {
                    users.add(user.getName() + " @ " + user.getEntryPoint());
                }
                if (users.size() >= 3) {
                    break;
                }
            }
            s = s.replace("\r", " ").replace("\n", " ");
            if (s.length() > 100) {
                s = s.substring(0, 100);
            }
            rows.add(d.getAddress() + "\t\"" + s + "\"\t" + (users.isEmpty() ? "(tanpa referensi)" : String.join("; ", users)));
        }
        out.add("# " + matched + " string cocok" + (matched > rows.size() ? ", " + rows.size() + " pertama ditampilkan" : ""));
        out.addAll(rows);
    }
}