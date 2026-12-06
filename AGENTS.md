# Passage (`convexio/passage`)

- **Merge workflow:** Work on a feature branch, open a PR to `main`, and comment `/merge` to enqueue via `forgejo-merge-queue` (`mq/main`). Never push directly to `main` or manually rebase-and-merge in loops; load the `forgejo-ci` skill (`convexio/skills`) for CLI commands, CODEOWNERS gating, and troubleshooting.
