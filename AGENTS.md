# Repository working agreements

## Lifecycle and authority

- This repository is a standalone pilot. Passing CI, public visibility, and
  successful catalog validation do not make it production-ready or authorize
  broader deployment.
- Keep catalog validation in `pilot` on PRs and `main`. Requiring
  `azd catalog metadata / azd catalog metadata` needs separate, explicit
  user approval naming this repository and check, plus canonical `azd-reference`
  `required-enabled` mode and recorded repository-specific approval. Never
  infer or invent approval.
- Use `nathanmcnulty` for commits, branches, pull requests, repository settings,
  and releases. `patriot-nmcnulty` may be used only for disposable public-fork
  tests and must not author commits in this repository.

## Source-of-truth boundaries

- `azd-reference` owns shared standards, schemas, components, and catalog
  governance. Consume reviewed immutable revisions; do not create local
  variants casually.
- `.azd/catalog.json` is display metadata only. It is not deployment input,
  permission configuration, or a runtime contract.
- The deployment-only path must remain independent of GitHub, Azure DevOps,
  `azd-reference`, `azd-website`, Azure compute, and any catalog service.

## Safe development process

- Preserve Monitor mode and the one-device pilot boundary unless the user
  separately authorizes broader Intune deployment or Lockdown promotion.
- Require PowerShell 7.6+ for maintained management code and Pester 6.2+ for
  development tests. Select/import the intended versions and record them. Native
  macOS zsh/Bash endpoint scripts keep their platform contracts.
- Start with offline validation. Run `./scripts/Test-SantaTemplate.ps1` and
  `Invoke-Pester ./tests -CI` for repository changes.
- Do not upload the package, broaden assignments, publish rules, enable a sync
  service, or claim real-Mac health from fixtures or request acceptance.
- Inspect current Git state and hosted checks before merging. Keep automatic
  repository writes, approvals, and merges outside solution runtime behavior.

Maintainers can use the shared `azd-maintain` skill from `azd-reference` if installed.
