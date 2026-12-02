# Changesets

Every user-visible change to a published package needs a changeset:

```sh
pnpm changeset
```

Pick the packages, the semver bump (`patch` for fixes, `minor` for features,
`major` for breaking changes) and write one line for the changelog. The
published packages are versioned together (`fixed` in `config.json`).

On `main`, the release workflow turns pending changesets into a
"Version Packages" pull request. Publishing to npm happens only after that PR
is merged **and** a maintainer approves the `npm-release` environment.
