// Export cached Ghidra decompilation hypotheses from this repository's project.
// The project is opened read-only with -noanalysis; this script never saves it.
//
// Arguments:
//   0 output directory for per-function .c files and manifest.json
//   1 status sidecar path
//   2 expected executable SHA-256
//   3 target id
//   4 expected image base (decimal)
//   5 inventory SHA-256
//   6 expected Ghidra version
//   7 function-list TSV: entry, expected name, comma-separated start:end body ranges
//   8 exporter version
//   9 data-item JSON output path

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.util.headless.HeadlessScript;
import ghidra.framework.Application;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressRangeIterator;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Symbol;

import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

public class ExportDecompilation extends HeadlessScript {
    private static final int SCHEMA_VERSION = 1;
    private static final int EXPORTER_VERSION = 1;

    private static final class Request {
        long entry;
        String name;
        String ranges;
        Request(long entry, String name, String ranges) {
            this.entry = entry;
            this.name = name;
            this.ranges = ranges;
        }
    }

    private static final class DataItem {
        long start;
        long end;
        String section;
        String name;
        DataItem(long start, long end, String section, String name) {
            this.start = start;
            this.end = end;
            this.section = section;
            this.name = name;
        }
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 10) {
            fail("expected 10 script arguments, got " + args.length, null);
            return;
        }
        Path output = Paths.get(args[0]);
        Path statusPath = Paths.get(args[1]);
        String expectedSha = args[2].trim().toLowerCase();
        String targetId = args[3];
        long expectedBase = Long.parseLong(args[4]);
        String inventorySha = args[5].trim().toLowerCase();
        String expectedVersion = args[6];
        Path listPath = Paths.get(args[7]);
        int exporterVersion = Integer.parseInt(args[8].trim());
        Path dataPath = Paths.get(args[9]);
        try {
            if (exporterVersion != EXPORTER_VERSION) {
                throw new IllegalArgumentException("unsupported exporter version");
            }
            String actualSha = currentProgram.getExecutableSHA256();
            if (actualSha == null || !actualSha.toLowerCase().equals(expectedSha)) {
                throw new IllegalArgumentException("program SHA-256 mismatch: " + actualSha);
            }
            if (currentProgram.getImageBase().getOffset() != expectedBase) {
                throw new IllegalArgumentException("program image base mismatch");
            }
            if (!"x86:LE:32:default".equals(currentProgram.getLanguageID().getIdAsString())) {
                throw new IllegalArgumentException("program language mismatch");
            }
            String version = Application.getApplicationVersion();
            if (!expectedVersion.equals(version)) {
                throw new IllegalArgumentException("Ghidra version mismatch: " + version);
            }
            List<Request> requests = readRequests(listPath);
            Map<Long, String> bodyByEntry = verifyBodies(requests);
            List<DataItem> dataItems = exportDataItems(dataPath, expectedSha, targetId,
                    expectedBase, inventorySha);
            println("DATA_ITEMS_OK count=" + dataItems.size() + " output=" + dataPath);
            exportFunctions(output, statusPath, requests, bodyByEntry, expectedSha, targetId,
                    expectedBase, inventorySha, version, dataItems.size());
        } catch (Exception error) {
            fail(error.getMessage() == null ? error.toString() : error.getMessage(), statusPath);
        }
    }

    private List<Request> readRequests(Path path) throws IOException {
        List<Request> requests = new ArrayList<>();
        for (String line : Files.readAllLines(path, StandardCharsets.UTF_8)) {
            if (line.trim().isEmpty()) {
                continue;
            }
            String[] parts = line.split("\t", -1);
            if (parts.length != 3) {
                throw new IllegalArgumentException("malformed function-list line");
            }
            long entry = Long.parseLong(parts[0].trim(), 16);
            requests.add(new Request(entry, parts[1], parts[2]));
        }
        requests.sort(Comparator.comparingLong(request -> request.entry));
        for (int index = 1; index < requests.size(); index++) {
            if (requests.get(index - 1).entry == requests.get(index).entry) {
                throw new IllegalArgumentException("duplicate function entry in request list");
            }
        }
        return requests;
    }

    private Map<Long, String> verifyBodies(List<Request> requests) {
        FunctionManager fm = currentProgram.getFunctionManager();
        Map<Long, String> bodies = new TreeMap<>();
        for (Request request : requests) {
            Function function = fm.getFunctionAt(toAddr(request.entry));
            if (function == null || function.isExternal()) {
                throw new IllegalArgumentException("missing internal function " + hex(request.entry));
            }
            if (!request.name.equals(function.getName())) {
                throw new IllegalArgumentException("function name mismatch at " + hex(request.entry));
            }
            StringBuilder body = new StringBuilder();
            AddressRangeIterator ranges = function.getBody().getAddressRanges();
            while (ranges.hasNext()) {
                AddressRange range = ranges.next();
                if (body.length() > 0) {
                    body.append(',');
                }
                body.append(range.getMinAddress().getOffset()).append(':')
                        .append(range.getMaxAddress().getOffset() + 1L);
            }
            if (!request.ranges.equals(body.toString())) {
                throw new IllegalArgumentException("function body mismatch at " + hex(request.entry)
                        + ": expected=" + request.ranges + " actual=" + body);
            }
            bodies.put(request.entry, body.toString());
        }
        return bodies;
    }

    private List<DataItem> exportDataItems(Path output, String sha, String targetId,
            long imageBase, String inventorySha) throws IOException {
        Listing listing = currentProgram.getListing();
        List<DataItem> items = new ArrayList<>();
        DataIterator iterator = listing.getDefinedData(true);
        while (iterator.hasNext()) {
            Data data = iterator.next();
            Address address = data.getAddress();
            MemoryBlock block = currentProgram.getMemory().getBlock(address);
            if (block == null || block.isExecute()) {
                continue;
            }
            Symbol primary = currentProgram.getSymbolTable().getPrimarySymbol(address);
            String label = primary == null ? null : primary.getName();
            String type = data.getDataType().getName();
            items.add(new DataItem(address.getOffset(), data.getMaxAddress().getOffset() + 1L,
                    block.getName(), label == null || label.isEmpty() ? type : label));
        }
        items.sort(Comparator.comparingLong((DataItem item) -> item.start)
                .thenComparingLong(item -> item.end));
        for (int index = 1; index < items.size(); index++) {
            if (items.get(index).start < items.get(index - 1).end) {
                throw new IllegalArgumentException("overlapping defined data items");
            }
        }
        StringBuilder json = new StringBuilder();
        json.append("{\n  \"schema_version\":").append(SCHEMA_VERSION)
                .append(",\n  \"target_id\":").append(q(targetId))
                .append(",\n  \"executable_sha256\":").append(q(sha))
                .append(",\n  \"image_base\":").append(imageBase)
                .append(",\n  \"inventory_sha256\":").append(q(inventorySha))
                .append(",\n  \"items\":[\n");
        for (int index = 0; index < items.size(); index++) {
            DataItem item = items.get(index);
            json.append("    {\"start\":").append(item.start)
                    .append(",\"end\":").append(item.end)
                    .append(",\"section\":").append(q(item.section))
                    .append(",\"name\":").append(q(item.name)).append('}');
            if (index + 1 < items.size()) {
                json.append(',');
            }
            json.append('\n');
        }
        json.append("  ]\n}\n");
        writeAtomic(output, json.toString());
        return items;
    }

    private void exportFunctions(Path output, Path statusPath, List<Request> requests,
            Map<Long, String> bodies, String sha, String targetId, long imageBase,
            String inventorySha, String version, int dataCount) throws Exception {
        Files.createDirectories(output);
        DecompInterface decompiler = new DecompInterface();
        decompiler.toggleCCode(true);
        decompiler.toggleSyntaxTree(false);
        decompiler.setSimplificationStyle("decompile");
        if (!decompiler.openProgram(currentProgram)) {
            throw new IllegalStateException("decompiler could not open program");
        }
        List<String> manifestRows = new ArrayList<>();
        int succeeded = 0;
        long totalNanos = 0;
        long minNanos = Long.MAX_VALUE;
        long maxNanos = 0;
        try {
            for (Request request : requests) {
                long started = System.nanoTime();
                String status = "failed";
                String file = String.format("%08x.c", request.entry);
                String digest = null;
                String error = null;
                int chars = 0;
                try {
                    Function function = currentProgram.getFunctionManager().getFunctionAt(toAddr(request.entry));
                    DecompileResults results = decompiler.decompileFunction(function, 60, monitor);
                    if (!results.decompileCompleted() || results.getDecompiledFunction() == null) {
                        throw new IllegalStateException("decompilation did not complete");
                    }
                    String c = results.getDecompiledFunction().getC();
                    chars = c.length();
                    String header = "// Ghidra decompiler HYPOTHESIS; not static evidence.\n"
                            + "// target_id=" + targetId + "\n"
                            + "// executable_sha256=" + sha + "\n"
                            + "// inventory_sha256=" + inventorySha + "\n"
                            + "// ghidra_version=" + version + "\n"
                            + "// function_entry=" + hex(request.entry) + "\n"
                            + "// function_body=" + bodies.get(request.entry) + "\n\n";
                    Path destination = output.resolve(file);
                    writeAtomic(destination, header + c);
                    digest = sha256((header + c).getBytes(StandardCharsets.UTF_8));
                    status = "ok";
                    succeeded++;
                } catch (Exception failure) {
                    error = failure.getClass().getSimpleName();
                }
                long elapsed = System.nanoTime() - started;
                totalNanos += elapsed;
                minNanos = Math.min(minNanos, elapsed);
                maxNanos = Math.max(maxNanos, elapsed);
                println("DECOMP_" + status.toUpperCase() + " entry=" + hex(request.entry)
                        + " ms=" + (elapsed / 1_000_000L) + " chars=" + chars
                        + (error == null ? "" : " error=" + error));
                manifestRows.add(manifestRow(request.entry, bodies.get(request.entry), file,
                        status, digest));
            }
        } finally {
            decompiler.dispose();
        }
        StringBuilder manifest = new StringBuilder();
        manifest.append("{\n  \"schema_version\":").append(SCHEMA_VERSION)
                .append(",\n  \"target_id\":").append(q(targetId))
                .append(",\n  \"executable_sha256\":").append(q(sha))
                .append(",\n  \"image_base\":").append(imageBase)
                .append(",\n  \"inventory_sha256\":").append(q(inventorySha))
                .append(",\n  \"ghidra_version\":").append(q(version))
                .append(",\n  \"exporter_version\":").append(EXPORTER_VERSION)
                .append(",\n  \"function_count\":").append(requests.size())
                .append(",\n  \"decompiled_count\":").append(succeeded)
                .append(",\n  \"data_item_count\":").append(dataCount)
                .append(",\n  \"functions\":[\n");
        for (int index = 0; index < manifestRows.size(); index++) {
            manifest.append(manifestRows.get(index));
            if (index + 1 < manifestRows.size()) {
                manifest.append(',');
            }
            manifest.append('\n');
        }
        manifest.append("  ]\n}\n");
        writeAtomic(output.resolve("manifest.json"), manifest.toString());
        StringBuilder status = new StringBuilder();
        status.append("{\"ok\":true,\"status_version\":1,\"target_id\":").append(q(targetId))
                .append(",\"executable_sha256\":").append(q(sha))
                .append(",\"inventory_sha256\":").append(q(inventorySha))
                .append(",\"ghidra_version\":").append(q(version))
                .append(",\"function_count\":").append(requests.size())
                .append(",\"decompiled_count\":").append(succeeded)
                .append(",\"failed_count\":").append(requests.size() - succeeded)
                .append(",\"data_item_count\":").append(dataCount)
                .append(",\"total_ms\":").append(totalNanos / 1_000_000L)
                .append(",\"min_function_ms\":").append(requests.isEmpty() ? 0 : minNanos / 1_000_000L)
                .append(",\"max_function_ms\":").append(maxNanos / 1_000_000L)
                .append(",\"errors\":[]}\n");
        writeAtomic(statusPath, status.toString());
        println("DECOMP_EXPORT_OK functions=" + requests.size() + " decompiled=" + succeeded
                + " total_ms=" + (totalNanos / 1_000_000L));
    }

    private static String manifestRow(long entry, String body, String file,
            String status, String digest) {
        return "    {\"entry_va\":" + entry + ",\"body_ranges\":" + q(body)
                + ",\"file\":" + q(file) + ",\"status\":" + q(status)
                + ",\"sha256\":" + (digest == null ? "null" : q(digest)) + "}";
    }

    private static String sha256(byte[] bytes) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
        StringBuilder result = new StringBuilder();
        for (byte value : digest) {
            result.append(String.format("%02x", value & 0xff));
        }
        return result.toString();
    }

    private static void writeAtomic(Path output, String content) throws IOException {
        Path parent = output.toAbsolutePath().getParent();
        Files.createDirectories(parent);
        Path temporary = parent.resolve(output.getFileName().toString() + ".tmp");
        Files.write(temporary, content.getBytes(StandardCharsets.UTF_8));
        Files.move(temporary, output, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
    }

    private static String hex(long value) {
        return String.format("0x%08x", value);
    }

    private static String q(String value) {
        if (value == null) {
            return "null";
        }
        StringBuilder result = new StringBuilder("\"");
        for (int index = 0; index < value.length(); index++) {
            char ch = value.charAt(index);
            switch (ch) {
                case '"': result.append("\\\""); break;
                case '\\': result.append("\\\\"); break;
                case '\n': result.append("\\n"); break;
                case '\r': result.append("\\r"); break;
                case '\t': result.append("\\t"); break;
                default:
                    if (ch < 0x20) {
                        result.append(String.format("\\u%04x", (int) ch));
                    } else {
                        result.append(ch);
                    }
            }
        }
        return result.append('"').toString();
    }

    private void fail(String message, Path statusPath) throws IOException {
        println("EXPORT_FAIL " + message);
        if (statusPath != null) {
            writeAtomic(statusPath, "{\"ok\":false,\"status_version\":1,\"errors\":["
                    + q(message) + "]}\n");
        }
        throw new RuntimeException("ExportDecompilation: " + message);
    }
}
