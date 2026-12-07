# recon worker

Stateless queue worker for massrecon, run by `.github/workflows/recon.yml`.
It claims probe/check/dns/passive units from the shared queue, checks every
target against the unit's program scope, runs the tool, uploads the result
to R2 and reports back. No database and no recon data live in this repo.

Synced from the massrecon tree by `ops/sync-to-bbwatch.sh`; edit it there.
