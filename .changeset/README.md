# Changesets

Every user-visible change to a published package needs a changeset:

```sh
pnpm changeset
```

Pick the packages, the semver bump (`patch` for fixes, `minor` for features,
`major` for breaking changes) and write one line for the changelog. The
published packages are versioned together (`fixed` in `config.json`).

On `main`, the release workflow turns pending changesets into a
"Version Packages" pull request. It never publishes. Publishing to npm is a
separate manual run of the Release workflow (Actions → Release → Run workflow,
`confirm: publish`) through the `npm-release` environment; add required
reviewers to that environment where your GitHub plan allows. npm provenance
requires a public repository, so make the repository public before the first
publish.
