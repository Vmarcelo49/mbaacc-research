# Worker protocol (in-session research agents)

Research workers are ordinary agents of a coordinating session. They need no
separate runner: every state change goes through `tools/ledger.py`, which is
the single authority. A worker handles one item at a time.

Variables used below (the coordinator supplies them in the task prompt):

- `DB` — ledger file, e.g. `local-data/ledger/main.sqlite3`
- `EXE` — the pinned `MBAA.exe` (read-only; SHA-256 is verified by the tools)
- `W` — a unique worker identity, e.g. `w07-proposer`

## Proposal round

0. Prepare: `mkdir -p local-data/work/$W`. Use `LC_ALL=C` for every command.
1. Claim: `python3 tools/ledger.py --db $DB claim --worker $W --phase discovery --count 1 --lease-seconds 3600`
   An empty `claims` list means there is no work: stop. (`status` reports
   `claimable` / `reviewable` per phase as a hint only.)
2. Context: `python3 tools/function_context.py --exe $EXE --entry <entry_va>`
   This prints body ranges, a bounded disassembly decoded from the verified
   image, calls, callers, and the only static anchors you may cite. Look at
   callers and callees with the same command when needed (`--entry` repeats).
   Output is always `{"functions": [...], "data": [...]}`. `--data START END`
   (repeatable, ≤0x4000 bytes, any section) dumps hex/ASCII/dwords of tables,
   vtables, strings or globals referenced by the code; data dumps help you
   understand but are never citable evidence.
   Default disassembly budget is 9,000 characters per function; check
   `disassembly_truncated` and raise `--max-chars` (≤200000) for large bodies.
   Redirect output to a file under your work directory when inspecting many entries.
   Do not use other projects' sources in discovery: evidence is the binary.
3. Decide, then write `local-data/work/$W/<item_id>.json`:

   ```json
   {"schema_version": 1, "kind": "proposal", "batch_id": "<claim batch_id>",
    "reviewer": "<W>", "rows": [{
      "entry_va": <int>, "category": <null|category>, "name": <null|"mbaa_snake_case">,
      "origin": "game|library|unknown", "outcome": "supported|lead|unknown",
      "summary": "<=280 chars (hard limit), original wording",
      "evidence": [{"kind": "static", "va_start": <int>, "va_end": <int>}],
      "limits": "<=280 chars (hard limit): what remains unverified"}]}
   ```

   Addresses: `--entry` and `--data` accept hex (`0x421c10`) or decimal.
   A non-entry address returns an `error` with `inside_function_hex` (the
   function that contains it) or `section` (data) instead of failing the call.
   Each evidence entry must lie inside a single body range of this function;
   a function with several body ranges needs one entry per range cited.
   Cite the narrowest range that shows the behaviour.
4. Submit: `python3 tools/ledger.py --db $DB submit --worker $W --document <file> --item-id <id> --token <token>`
   On a validation error, fix the file and submit again with the same token.
   If you cannot finish, give the item back:
   `ledger.py ... fail --worker $W --item-id <id> --token <token> --reason "<short>"`.
5. Long analysis: `ledger.py ... renew --worker $W --item-id <id> --token <token> --lease-seconds 3600`.

## Review round (independent second decision)

Same steps with `claim ... --review`, `"kind": "review"` and a reviewer
identity different from every proposer. A reviewer must not read the
`submissions` table, other workers' `local-data/work/` directories, or
proposal files: the review is a second, blind decision. `reconcile` later
compares only `category`, `name`, `origin` and `outcome`.

## Tiebreak round (blind third decision)

Two earlier decisions on these items conflict. Proceed exactly as in the
review round, but claim with `--tiebreak` and write `"kind": "review"`.
The same independence rules apply: you must not see either earlier decision.
Decide only from the code. When the evidence does not separate two areas,
prefer `category: null` with `outcome: lead`.

## Vocabulary

Categories: `match_flow` (rounds, scenes, game mode flow), `input`,
`animation`, `movement`, `collision`, `combat`, `effects`, `rendering`,
`audio`, `assets` (files, archives, decoding), `ui` (menus, HUD, text),
`rng`, `platform` (OS, timing, window, device, memory, CRT glue),
`unknown`. A `null` category means "no category claimed"; `unknown` means
"examined, area cannot be determined".

| outcome | meaning |
|---|---|
| `supported` | the cited instructions alone establish the stated category (and name, if given) |
| `lead` | plausible from structure or neighbours, but the deciding evidence is outside the cited ranges |
| `unknown` | no area can be established; category must be `null` or `unknown`, name `null` |

`origin` is independent of outcome: `library` for recognizable third-party
or compiler runtime code, `game` for game logic, `unknown` when unclear.

## Decision rules

- `supported` requires that the cited instructions themselves show the
  behaviour; a name follows from behaviour, never from a guess about intent.
- Prefer `category` with `name: null` over a speculative name. A category is
  a separate, smaller claim than a name.
- `library` origin: CRT, MSVC runtime, DirectX/D3DX, zlib-like or other
  third-party code recognizable by structure. Use `game` only for game logic.
- Compiler-generated idioms (scalar deleting destructors, SEH prologue
  helpers, CRT startup, inlined `memset`/`memcpy` stubs): `origin: library`
  only for runtime-library code; a destructor of a game class is
  `origin: game`, `category: platform` only when the object itself is a
  platform object, else `category: null` with `outcome: lead`.
- Thunks and tiny wrappers: describe what they forward to; name them only if
  the target's role is itself established.
- `unknown` with an honest summary is a valid, useful outcome.
- Never edit the ledger database, the inventory, packets, or other workers'
  files; never touch the source repositories or the executable.

## Coordinator duties

- Keep at most 10 concurrent workers for this deployment (`max_active_claims`
enforces the configured cap). Do not raise it; lower it if rate limiting returns.
- After a round: `ledger.py ... reconcile --actor <coordinator>`, inspect
  `ledger.py ... status` (`needs_attention` lists blocked and disputed items),
  and back up with `ledger.py ... backup`.
- Accepted is still not published: `ledger.py export` writes inputs for
  `tools/publish_catalog.py`, which re-verifies against the PE.
