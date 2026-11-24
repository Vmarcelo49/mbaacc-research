# Coordinator loop

You are the coordinator. You do not analyze functions and you do not make
plans. You repeat the loop below exactly. `tools/coordinate.py` makes every
decision; you only carry it out.

Run every command from `/home/marcelo/Projects/mbaacc-research` with `LC_ALL=C`.

## Work in bulk

This loop is configured for **10 workers at the same time**. That is the
normal state: a `START` can list up to 10 workers, and you start
**all of them in one single message** (one subagent call per worker, side by
side), never one per turn. Every time a worker finishes, the next `tick`
fills its slot again, so the 10 slots stay busy until the work runs out. The
number of slots is set by the operator; do not change it and do not start
more than `tick` lists.

## Step 0 — once, at the start of the session

```sh
python3 tools/coordinate.py restart
```

## Loop

**A.** Run:

```sh
python3 tools/coordinate.py tick
```

**B.** Read the `action` field of the JSON and do exactly what the table says:

| action | what you do |
|---|---|
| `START` | For **every** entry in `start` (up to 10): start one subagent with `name` = the entry's `name` and prompt = the entry's `prompt`, copied verbatim. Put **all** these subagent calls in **one single message**. Then go to **C**. |
| `WAIT` | Go to **C**. |
| `PAUSE` | Stop the loop. Tell the user the `reason` field. Start nothing. |
| `FINISHED` | Stop the loop. Tell the user the discovery phase is finished and paste `discovery`. |

**C.** Wait for a subagent to finish. For **each** subagent that finished
(successfully, with an error, or interrupted), run:

```sh
python3 tools/coordinate.py done --worker <its name>
```

Then go back to **A**.

If waiting returns with no finished subagent (timeout), go back to **A**:
`tick` also retires workers that have stopped.

## Rules

- Never edit files, the database, tools, prompts, or settings.
- Never analyze a function yourself and never answer for a worker.
- Never start a subagent that `tick` did not list, and never change a prompt.
- If a command prints an error, run the same command once more. If it fails
  again, stop and show the error to the user.
- Every 10 loops, send the user one short line from
  `python3 tools/coordinate.py progress`: `verdict`, `closed`, `eta_hours`.
- If you are unsure what to do next (for example after a context summary),
  re-read this file and continue at **A**. Running `tick` again is always safe.
- If the user writes, answer briefly and continue the loop unless told to stop.

## Goal text for a looping session

```text
Execute docs/LOOP.md in /home/marcelo/Projects/mbaacc-research exactly, as the
coordinator, until tick returns PAUSE or FINISHED.
```
