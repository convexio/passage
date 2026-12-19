# Passage (`convexio/passage`)

- **Merge workflow:** Work on a feature branch, open a PR to `main`, and comment `/merge` to enqueue via `forgejo-merge-queue` (`mq/main`). Never push directly to `main` or manually rebase-and-merge in loops; load the `forgejo-ci` skill (`convexio/skills`) for CLI commands, CODEOWNERS gating, and troubleshooting.
- **Shared skills:** Load `repo-standards` and `convexio-rust` (`convexio/skills`) for `ops/ci-kit` hooks (`hk/rust.pkl`), `cargo-deny`, and workspace standards.
- **Local verification:** Run `mise run check` (`check:docs` + `lint` + `test`) for the Rust CLI/relay workspace and repo hygiene checks; use `just test`, `just build`, and `just build-mac` on macOS for Xcode/Swift `PassageKit` workflows.
