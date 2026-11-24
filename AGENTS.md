# Working on MBAACC Research

Read [README.md](README.md), the [target manifest](targets/mbaacc-107-rev140.json), and [evidence rules](docs/EVIDENCE.md) before changing the catalog.

- Keep this repository focused on research: original analysis tooling, reviewed metadata, evidence notes, and synthetic test fixtures. Do not add a port, a remake, gameplay implementations, original binaries/assets, raw dumps, or bulk decompiler output.
- The game installation is a read-only input. Verify the pinned SHA-256 before deriving results from it. Store projects, intermediate exports, and generated work queues under ignored `local-data/`.
- Treat other projects as optional evidence sources, not dependencies. Cite exact revisions when known; a working-tree observation cannot be cited as if committed. Do not copy implementation, inherit old symbols blindly, or assume cross-build address compatibility.
- Separate verified function entry points from interior labels and unresolved addresses. Separate category decisions from name decisions. Preserve conflicts and uncertainty; do not fabricate results to increase coverage.
- Agents work in disjoint batches and submit proposals. Only reviewed annotations enter the catalog. Do not edit a shared Ghidra database from agent jobs.
- Write code and code comments in English. Keep generated results deterministic and check Git paths before committing.
