# recon worker

Stateless queue worker for massrecon. Two hosts run it:

- GitHub Actions (`.github/workflows/recon.yml`): 15 shards, kinds
  `probe,check,dns,passive`.
- nitro (`ops/nitro-boot.sh` + `ops/nitro-worker.service`): the residential-IP
  heavy box, 24/7, kinds `enum,crawl` (the kinds GHA never runs), capped at
  12 GB / 70% CPU.

Each worker claims units from the shared queue, checks every target against
the unit's program scope, runs the tool, uploads the result to R2 and reports
back. No database and no recon data live in this repo.

Synced from the massrecon tree by `ops/sync-to-bbwatch.sh`; edit it there.
