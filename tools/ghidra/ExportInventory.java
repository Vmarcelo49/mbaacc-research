// Ghidra headless post-script: export a normalized, deterministic function inventory.
//
// This script is intentionally read-only with respect to the analyzed program: it only
// reads the listing and writes two files (the inventory JSON and a status sidecar).
// It never edits the Ghidra database.
//
// Arguments (passed via analyzeHeadless -postScript ExportInventory.java ...):
//   0  output JSON path
//   1  status JSON path
//   2  expected executable SHA-256 (hex)
//   3  target id
//   4  image base (decimal integer)
//   5  expected reference counts as "internal_in_text,thunks,external,total"
//   6  run mode: "import", "reuse" or "external"
//   7  exporter version (integer string)
//
// Identity checks performed here (in addition to the Python-side preflight):
//   * program.getExecutableSHA256() must equal the expected hash;
//   * program image base must equal the expected image base;
//   * analysis timeout must not have been reported by the headless analyzer.
// Any mismatch writes an error status file and aborts, so a stale inventory is never
// silently accepted.

import ghidra.app.util.headless.HeadlessScript;
import ghidra.framework.Application;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressRangeIterator;
import ghidra.program.model.lang.CompilerSpecID;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.ExternalLocation;
import ghidra.program.model.symbol.Reference;

import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;

public class ExportInventory extends HeadlessScript {
    private static final int SCHEMA_VERSION = 1;
    private static final String TEXT_SECTION = ".text";

    // ------------------------------------------------------------------
    // Small value holders. All are emitted in explicitly sorted order.
    // ------------------------------------------------------------------

    private static final class BodyRange {
        final long start;
        final long endExclusive;

        BodyRange(long start, long endExclusive) {
            this.start = start;
            this.endExclusive = endExclusive;
        }
    }

    private static final class CallRef {
        final String key;
        final String kind;     // internal | external | address
        final Long va;         // internal/address targets
        final String name;     // internal/external targets
        final String library;  // external targets
        int sites;

        CallRef(String key, String kind, Long va, String name, String library) {
            this.key = key;
            this.kind = kind;
            this.va = va;
            this.name = name;
            this.library = library;
            this.sites = 0;
        }
    }

    private static final class ThunkHop {
        final long va;
        final String name;
        final boolean external;

        ThunkHop(long va, String name, boolean external) {
            this.va = va;
            this.name = name;
            this.external = external;
        }
    }

    private static final class InternalFunction {
        final long entryVa;
        final long rva;
        final String name;
        final boolean thunk;
        final String section;
        final List<BodyRange> bodyRanges;
        final List<CallRef> calls;
        final List<ThunkHop> thunkTargets;

        InternalFunction(long entryVa, long rva, String name, boolean thunk, String section,
                List<BodyRange> bodyRanges, List<CallRef> calls, List<ThunkHop> thunkTargets) {
            this.entryVa = entryVa;
            this.rva = rva;
            this.name = name;
            this.thunk = thunk;
            this.section = section;
            this.bodyRanges = bodyRanges;
            this.calls = calls;
            this.thunkTargets = thunkTargets;
        }
    }

    private static final class ExternalFunction {
        final String name;
        final String library;
        final String address;
        final List<String> callers;

        ExternalFunction(String name, String library, String address, List<String> callers) {
            this.name = name;
            this.library = library;
            this.address = address;
            this.callers = callers;
        }
    }

    // ------------------------------------------------------------------
    // Entry point
    // ------------------------------------------------------------------

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 8) {
            fail("expected 8 script arguments, got " + args.length, false, null, null);
            return;
        }

        String outputPath = args[0];
        String statusPath = args[1];
        String expectedSha = args[2].trim().toLowerCase();
        String targetId = args[3];
        long expectedImageBase;
        int[] expectedCounts;
        try {
            expectedImageBase = Long.parseLong(args[4]);
            String[] parts = args[5].split(",");
            if (parts.length != 4) {
                throw new NumberFormatException("need four counts");
            }
            expectedCounts = new int[] {
                Integer.parseInt(parts[0].trim()), Integer.parseInt(parts[1].trim()),
                Integer.parseInt(parts[2].trim()), Integer.parseInt(parts[3].trim())
            };
        } catch (NumberFormatException e) {
            fail("malformed numeric argument: " + e.getMessage(), false, statusPath, null);
            return;
        }
        String runMode = args[6];
        int exporterVersion;
        try {
            exporterVersion = Integer.parseInt(args[7].trim());
        } catch (NumberFormatException e) {
            fail("malformed exporter version: " + e.getMessage(), false, statusPath, null);
            return;
        }

        // Status path is required to report failures even before the inventory is built.
        if (statusPath == null || statusPath.isEmpty()) {
            println("FATAL: empty status path");
            throw new RuntimeException("empty status path");
        }

        boolean timedOut = false;
        try {
            timedOut = analysisTimeoutOccurred();
        } catch (Exception e) {
            println("NOTE: analysisTimeoutOccurred() unavailable: " + e.getClass().getSimpleName());
        }
        if (timedOut) {
            fail("analysis timed out before the export script ran", true, statusPath, null);
            return;
        }

        // Identity: archive/project must describe the exact pinned executable.
        String actualSha = currentProgram.getExecutableSHA256();
        if (actualSha == null || !actualSha.toLowerCase().equals(expectedSha)) {
            fail("SHA-256 mismatch: program='" + actualSha + "' expected='" + expectedSha + "'",
                    false, statusPath, null);
            return;
        }
        long imageBase = currentProgram.getImageBase().getOffset();
        if (imageBase != expectedImageBase) {
            fail("image base mismatch: program=" + imageBase + " expected=" + expectedImageBase,
                    false, statusPath, null);
            return;
        }
        String languageId = currentProgram.getLanguageID().getIdAsString();
        if (!"x86:LE:32:default".equals(languageId)) {
            fail("language mismatch: program='" + languageId + "'", false, statusPath, null);
            return;
        }

        String compilerSpecId;
        try {
            CompilerSpecID csid = currentProgram.getCompilerSpec().getCompilerSpecID();
            compilerSpecId = csid == null ? "" : csid.getIdAsString();
        } catch (Exception e) {
            compilerSpecId = "";
        }

        try {
            buildAndWrite(outputPath, statusPath, expectedSha, targetId, imageBase, languageId,
                    compilerSpecId, expectedCounts, runMode, exporterVersion);
        } catch (IOException e) {
            fail("I/O error while writing inventory: " + e, false, statusPath, null);
        } catch (RuntimeException e) {
            fail("export error: " + e, false, statusPath, null);
        }
    }

    private void buildAndWrite(String outputPath, String statusPath, String expectedSha,
            String targetId, long imageBase, String languageId, String compilerSpecId,
            int[] expectedCounts, String runMode, int exporterVersion) throws IOException {
        FunctionManager fm = currentProgram.getFunctionManager();
        Listing listing = currentProgram.getListing();

        List<Function> internalFuncs = new ArrayList<>();
        FunctionIterator it = fm.getFunctions(true);
        while (it.hasNext()) {
            Function f = it.next();
            if (f != null && !f.isExternal()) {
                internalFuncs.add(f);
            }
        }
        internalFuncs.sort(Comparator
                .comparingLong((Function f) -> f.getEntryPoint().getOffset())
                .thenComparing((Function f) -> f.getName()));

        // Accumulate external call sites by function while collecting internal functions.
        Map<String, TreeSet<String>> externalCallers = new TreeMap<>();

        List<InternalFunction> functions = new ArrayList<>();
        TreeMap<String, Integer> bySection = new TreeMap<>();
        int thunkCount = 0;
        int inTextCount = 0;

        for (Function f : internalFuncs) {
            long entryVa = f.getEntryPoint().getOffset();
            Address entry = f.getEntryPoint();
            MemoryBlock block = currentProgram.getMemory().getBlock(entry);
            String section = block == null ? "" : block.getName();
            if (TEXT_SECTION.equals(section)) {
                inTextCount++;
            }
            if (f.isThunk()) {
                thunkCount++;
            }
            bySection.merge(section.isEmpty() ? "(unmapped)" : section, 1, Integer::sum);

            List<BodyRange> ranges = new ArrayList<>();
            AddressRangeIterator ari = f.getBody().getAddressRanges();
            while (ari.hasNext()) {
                AddressRange r = ari.next();
                long start = r.getMinAddress().getOffset();
                long end = r.getMaxAddress().getOffset() + 1L;
                if (end < start) {
                    end = start; // defensive: never emit an inverted range
                }
                ranges.add(new BodyRange(start, end));
            }
            ranges.sort(Comparator.comparingLong(r -> r.start));

            // Calls: deduplicated and sorted targets, with occurrence counts.
            TreeMap<String, CallRef> callMap = new TreeMap<>();
            for (BodyRange br : ranges) {
                Address startAddr = currentProgram.getAddressFactory().getDefaultAddressSpace()
                        .getAddress(br.start);
                Address endAddr = currentProgram.getAddressFactory().getDefaultAddressSpace()
                        .getAddress(br.endExclusive - 1L);
                InstructionIterator ii = listing.getInstructions(startAddr, true);
                while (ii.hasNext()) {
                    Instruction insn = ii.next();
                    Address ia = insn.getMinAddress();
                    // getInstructions(start, true) is a program-wide iterator. Stop
                    // as soon as we pass this range; scanning to the end for every
                    // body would be quadratic over the whole listing.
                    if (ia.compareTo(endAddr) > 0) {
                        break;
                    }
                    if (ia.compareTo(startAddr) < 0) {
                        continue;
                    }
                    boolean call = insn.getFlowType().isCall()
                            || insn.getMnemonicString().toUpperCase().startsWith("CALL");
                    if (!call) {
                        continue;
                    }
                    for (Reference ref : insn.getReferencesFrom()) {
                        Address to = ref.getToAddress();
                        if (to == null) {
                            continue;
                        }
                        Function callee = fm.getFunctionAt(to);
                        if (callee == null) {
                            callee = fm.getFunctionContaining(to);
                        }
                        if (callee == null) {
                            if (to.isExternalAddress() || to.isLoadedMemoryAddress()) {
                                long target = to.getOffset();
                                String key = "A:" + target;
                                CallRef cr = callMap.get(key);
                                if (cr == null) {
                                    cr = new CallRef(key, "address", target, null, null);
                                    callMap.put(key, cr);
                                }
                                cr.sites++;
                            }
                            continue;
                        }
                        if (callee.isExternal()) {
                            String lib = "";
                            String label = callee.getName();
                            ExternalLocation ext = callee.getExternalLocation();
                            if (ext != null) {
                                lib = ext.getExternalLibraryPath() == null ? "" : ext.getExternalLibraryPath();
                                label = ext.getLabel() == null ? label : ext.getLabel();
                            }
                            String key = "E:" + lib + ":" + label;
                            CallRef cr = callMap.get(key);
                            if (cr == null) {
                                cr = new CallRef(key, "external", null, label, lib);
                                callMap.put(key, cr);
                            }
                            cr.sites++;
                            externalCallers.computeIfAbsent(key, k -> new TreeSet<>())
                                    .add(Long.toHexString(entryVa));
                        } else {
                            long target = callee.getEntryPoint().getOffset();
                            String key = "I:" + target;
                            CallRef cr = callMap.get(key);
                            if (cr == null) {
                                cr = new CallRef(key, "internal", target, callee.getName(), null);
                                callMap.put(key, cr);
                            }
                            cr.sites++;
                        }
                    }
                }
            }
            List<CallRef> calls = new ArrayList<>(callMap.values());
            calls.sort(Comparator.comparing(c -> c.key));

            // Thunk target chain (ultimately no more than 64 hops; guards malformed cycles).
            List<ThunkHop> thunkTargets = new ArrayList<>();
            TreeSet<Long> seen = new TreeSet<>();
            Function hop = f;
            for (int guard = 0; hop != null && hop.isThunk() && guard < 64; guard++) {
                Function next = hop.getThunkedFunction(false);
                if (next == null) {
                    break;
                }
                long hv = next.getEntryPoint().getOffset();
                if (!seen.add(hv)) {
                    break;
                }
                thunkTargets.add(new ThunkHop(hv, next.getName(), next.isExternal()));
                hop = next;
            }

            functions.add(new InternalFunction(entryVa, entryVa - imageBase, f.getName(),
                    f.isThunk(), section, ranges, calls, thunkTargets));
        }

        // External functions: sorted by library then label then address string.
        List<ExternalFunction> externals = new ArrayList<>();
        FunctionIterator eit = fm.getExternalFunctions();
        while (eit.hasNext()) {
            Function f = eit.next();
            ExternalLocation ext = f.getExternalLocation();
            String lib = ext == null || ext.getExternalLibraryPath() == null ? "" : ext.getExternalLibraryPath();
            String label = ext != null && ext.getLabel() != null ? ext.getLabel() : f.getName();
            String addr = ext == null || ext.getAddress() == null ? "" : ext.getAddress().toString();
            String key = "E:" + lib + ":" + label;
            TreeSet<String> callers = externalCallers.get(key);
            externals.add(new ExternalFunction(label, lib, addr,
                    callers == null ? new ArrayList<>() : new ArrayList<>(callers)));
        }
        externals.sort(Comparator.comparing((ExternalFunction e) -> e.library)
                .thenComparing(e -> e.name)
                .thenComparing(e -> e.address));

        int externalCount = externals.size();
        int totalCount = functions.size() + externalCount;
        int[] observed = { inTextCount, thunkCount, externalCount, totalCount };
        boolean[] match = new boolean[4];
        for (int i = 0; i < 4; i++) {
            match[i] = expectedCounts[i] == observed[i];
        }

        StringBuilder sb = new StringBuilder(1 << 20);
        sb.append("{\n");
        sb.append("  \"schema_version\": ").append(SCHEMA_VERSION).append(",\n");
        sb.append("  \"target_id\": ").append(q(targetId)).append(",\n");
        sb.append("  \"executable_sha256\": ").append(q(expectedSha)).append(",\n");
        sb.append("  \"image_base\": ").append(imageBase).append(",\n");
        sb.append("  \"image_base_hex\": ").append(q("0x" + String.format("%08x", imageBase))).append(",\n");
        sb.append("  \"language_id\": ").append(q(languageId)).append(",\n");
        sb.append("  \"compiler_spec_id\": ").append(q(compilerSpecId)).append(",\n");
        sb.append("  \"tool\": {\n");
        sb.append("    \"name\": \"Ghidra\",\n");
        sb.append("    \"version\": ").append(q(Application.getApplicationVersion())).append(",\n");
        sb.append("    \"exporter\": \"ExportInventory.java\",\n");
        sb.append("    \"exporter_version\": ").append(exporterVersion).append("\n");
        sb.append("  },\n");
        // The canonical inventory must be byte-identical for a fresh import and a
        // read-only repeat. Run-specific mode/timing flags therefore live only in
        // the status sidecar, never here.
        sb.append("  \"analysis\": {\n");
        sb.append("    \"analysis_timed_out\": false,\n");
        sb.append("    \"warnings\": []\n");
        sb.append("  },\n");
        sb.append("  \"counts\": {\n");
        sb.append("    \"internal_functions\": ").append(functions.size()).append(",\n");
        sb.append("    \"internal_functions_in_text\": ").append(inTextCount).append(",\n");
        sb.append("    \"internal_thunks\": ").append(thunkCount).append(",\n");
        sb.append("    \"external_functions\": ").append(externalCount).append(",\n");
        sb.append("    \"total_functions\": ").append(totalCount).append(",\n");
        sb.append("    \"by_section\": {\n");
        int si = 0;
        for (Map.Entry<String, Integer> e : bySection.entrySet()) {
            sb.append("      ").append(q(e.getKey())).append(": ").append(e.getValue());
            if (++si < bySection.size()) {
                sb.append(',');
            }
            sb.append('\n');
        }
        sb.append("    }\n");
        sb.append("  },\n");
        sb.append("  \"reference_comparison\": {\n");
        sb.append("    \"source\": \"targets/mbaacc-107-rev140.json\",\n");
        sb.append("    \"expected\": {\n");
        sb.append("      \"internal_functions_in_text\": ").append(expectedCounts[0]).append(",\n");
        sb.append("      \"internal_thunks\": ").append(expectedCounts[1]).append(",\n");
        sb.append("      \"external_functions\": ").append(expectedCounts[2]).append(",\n");
        sb.append("      \"total_functions\": ").append(expectedCounts[3]).append("\n");
        sb.append("    },\n");
        sb.append("    \"observed\": {\n");
        sb.append("      \"internal_functions_in_text\": ").append(observed[0]).append(",\n");
        sb.append("      \"internal_thunks\": ").append(observed[1]).append(",\n");
        sb.append("      \"external_functions\": ").append(observed[2]).append(",\n");
        sb.append("      \"total_functions\": ").append(observed[3]).append("\n");
        sb.append("    },\n");
        sb.append("    \"matches\": {\n");
        sb.append("      \"internal_functions_in_text\": ").append(match[0]).append(",\n");
        sb.append("      \"internal_thunks\": ").append(match[1]).append(",\n");
        sb.append("      \"external_functions\": ").append(match[2]).append(",\n");
        sb.append("      \"total_functions\": ").append(match[3]).append("\n");
        sb.append("    }\n");
        sb.append("  },\n");
        sb.append("  \"functions\": [\n");
        for (int i = 0; i < functions.size(); i++) {
            InternalFunction f = functions.get(i);
            sb.append("    {\n");
            sb.append("      \"entry_va\": ").append(f.entryVa).append(",\n");
            sb.append("      \"rva\": ").append(f.rva).append(",\n");
            sb.append("      \"name\": ").append(q(f.name)).append(",\n");
            sb.append("      \"is_thunk\": ").append(f.thunk).append(",\n");
            sb.append("      \"section\": ").append(q(f.section)).append(",\n");
            sb.append("      \"body_ranges\": [\n");
            for (int j = 0; j < f.bodyRanges.size(); j++) {
                BodyRange r = f.bodyRanges.get(j);
                sb.append("        [").append(r.start).append(", ").append(r.endExclusive).append(']');
                if (j + 1 < f.bodyRanges.size()) sb.append(',');
                sb.append('\n');
            }
            sb.append("      ],\n");
            sb.append("      \"body_bytes\": ").append(bodyBytes(f.bodyRanges)).append(",\n");
            sb.append("      \"calls\": [\n");
            for (int j = 0; j < f.calls.size(); j++) {
                CallRef c = f.calls.get(j);
                sb.append("        {\"kind\": ").append(q(c.kind));
                if (c.va != null) {
                    sb.append(", \"va\": ").append(c.va.longValue());
                }
                if (c.name != null) {
                    sb.append(", \"name\": ").append(q(c.name));
                }
                if (c.library != null && !c.library.isEmpty()) {
                    sb.append(", \"library\": ").append(q(c.library));
                }
                sb.append(", \"sites\": ").append(c.sites).append('}');
                if (j + 1 < f.calls.size()) sb.append(',');
                sb.append('\n');
            }
            sb.append("      ],\n");
            sb.append("      \"thunk_targets\": [\n");
            for (int j = 0; j < f.thunkTargets.size(); j++) {
                ThunkHop h = f.thunkTargets.get(j);
                sb.append("        {\"va\": ").append(h.va).append(", \"name\": ")
                        .append(q(h.name)).append(", \"external\": ").append(h.external).append('}');
                if (j + 1 < f.thunkTargets.size()) sb.append(',');
                sb.append('\n');
            }
            sb.append("      ]\n");
            sb.append("    }");
            if (i + 1 < functions.size()) sb.append(',');
            sb.append('\n');
        }
        sb.append("  ],\n");
        sb.append("  \"external_functions\": [\n");
        for (int i = 0; i < externals.size(); i++) {
            ExternalFunction e = externals.get(i);
            sb.append("    {\"name\": ").append(q(e.name)).append(", \"library\": ")
                    .append(q(e.library)).append(", \"address\": ").append(q(e.address))
                    .append(", \"callers\": [");
            for (int j = 0; j < e.callers.size(); j++) {
                if (j > 0) sb.append(", ");
                sb.append(q(e.callers.get(j)));
            }
            sb.append("]}");
            if (i + 1 < externals.size()) sb.append(',');
            sb.append('\n');
        }
        sb.append("  ]\n");
        sb.append("}\n");

        writeFile(outputPath, sb.toString());

        // Status sidecar: canonical single-line JSON, used by the Python driver to
        // distinguish a completed export from a crashed/timed-out headless run.
        StringBuilder st = new StringBuilder();
        st.append("{\"ok\":true,\"status_version\":1,\"output\":").append(q(outputPath));
        st.append(",\"executable_sha256\":").append(q(expectedSha));
        st.append(",\"mode\":").append(q(runMode));
        st.append(",\"analysis_performed\":").append("import".equals(runMode));
        st.append(",\"analysis_timed_out\":false");
        st.append(",\"counts\":{\"internal_functions\":").append(functions.size());
        st.append(",\"internal_functions_in_text\":").append(inTextCount);
        st.append(",\"internal_thunks\":").append(thunkCount);
        st.append(",\"external_functions\":").append(externalCount);
        st.append(",\"total_functions\":").append(totalCount).append("}");
        st.append(",\"reference_match\":").append(all(match));
        st.append(",\"errors\":[]}\n");
        writeFile(statusPath, st.toString());

        println("EXPORT_OK functions=" + functions.size() + " thunks=" + thunkCount
                + " external=" + externalCount + " sha=" + expectedSha
                + " output=" + outputPath);
    }

    private static long bodyBytes(List<BodyRange> ranges) {
        long total = 0;
        for (BodyRange r : ranges) {
            total += r.endExclusive - r.start;
        }
        return total;
    }

    private static boolean all(boolean[] values) {
        for (boolean v : values) {
            if (!v) return false;
        }
        return true;
    }

    private static void writeFile(String path, String content) throws IOException {
        Path p = Paths.get(path);
        Path parent = p.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        try (BufferedWriter w = Files.newBufferedWriter(p, StandardCharsets.UTF_8)) {
            w.write(content);
        }
    }

    private static String q(String s) {
        if (s == null) {
            return "null";
        }
        StringBuilder b = new StringBuilder(s.length() + 2);
        b.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': b.append("\\\""); break;
                case '\\': b.append("\\\\"); break;
                case '\n': b.append("\\n"); break;
                case '\r': b.append("\\r"); break;
                case '\t': b.append("\\t"); break;
                case '\b': b.append("\\b"); break;
                case '\f': b.append("\\f"); break;
                default:
                    if (c < 0x20) {
                        b.append(String.format("\\u%04x", (int) c));
                    } else {
                        b.append(c);
                    }
            }
        }
        b.append('"');
        return b.toString();
    }

    private void fail(String message, boolean timedOut, String statusPath, String unused) {
        println("EXPORT_FAIL " + message);
        if (statusPath != null && !statusPath.isEmpty()) {
            StringBuilder st = new StringBuilder();
            st.append("{\"ok\":false,\"status_version\":1");
            st.append(",\"analysis_timed_out\":").append(timedOut);
            st.append(",\"errors\":[").append(q(message)).append("]}\n");
            try {
                writeFile(statusPath, st.toString());
            } catch (IOException e) {
                println("FATAL: could not write status file: " + e);
            }
        }
        throw new RuntimeException("ExportInventory: " + message);
    }
}
