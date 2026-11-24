# Coordinator playbook (operator reference)

> **A coordinator agent follows [LOOP.md](LOOP.md) and nothing else.** This
> page is for the human operator: settings, disputes and publication.

## Settings (operator only)

```sh
python3 tools/coordinate.py configure --max-workers 10 --items-per-worker 6
python3 tools/coordinate.py show
```

`--max-workers` also sets the ledger's live-claim cap. The conservative
default is 10; do not raise it due to the recent 12-hour rate limit. Lower it
further if throttling returns. The implementation hard ceiling is 64, not an
operational recommendation.
State lives in `local-data/coordinator/state.json` and in the ledger.

## Disputes and blocked items

- `disputed`: compare both documents
  (`sqlite3 -readonly $DB "select kind, reviewer, document from submissions where item_id='<id>'"`)
  and the code. A third worker may write a fresh review. Never overwrite a
  disagreement to make it accepted; if the evidence cannot settle it, close the
  item with `close --status deferred --reason ...`.
- `blocked`: read `last_error`. Tool errors become a fix in `tools/`; items that
  cannot be analyzed (data misidentified as code, for example) are closed as
  `deferred` with a reason.

## Publication

Only on explicit user request: `ledger.py export --batch-id ... --output-dir local-data/export/<batch>`,
then `tools/publish_catalog.py` (dry-run first) with a coordinator and reviewer
identities that match the exported documents.
