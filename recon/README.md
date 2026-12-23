# recon worker

Stateless queue worker for massrecon. Two kinds of host run it from here:

- GitHub Actions (`.github/workflows/recon.yml`): 15 shards, kinds
  `probe,check,dns,passive`.
- nitro (`ops/nitro-run.sh` + `ops/massrecon-nitro.service`): the heavy box,
  every networked kind, capped at 8 CPU threads and 7 GB.

Each worker claims units from the shared queue, checks every target against
the unit's program scope (queue scope and bbwatch's own scope files, deny
wins), runs the tool, uploads the result to R2 and reports back. No database
and no recon data live in this repo.

Synced from the massrecon tree by `ops/sync-to-bbwatch.sh`; edit it there.
