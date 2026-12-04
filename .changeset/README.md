# Changesets

Every user-visible change to a published package needs a changeset:

```sh
pnpm changeset
```

Pick the packages, the semver bump (`patch` for fixes, `minor` for features,
`major` for breaking changes) and write one line for the changelog. The
published packages are versioned together (`fixed` in `config.json`).

On `main`, the release workflow turns pending changesets into a
"Version Packages" pull request. It never publishes.

## Publishing to npm

Publishing is a manual run of the Release workflow (Actions → Release → Run
workflow, `confirm: publish`). The job runs in the `npm-release` environment;
add yourself as a required reviewer there to also require an approval. It
builds, type-checks, runs the unit and adversarial tests and `publint`, then
publishes every package version not yet on npm with provenance, and creates the
git tags and GitHub releases.

The packages are `promptshield-js` and `@promptshield-js/*`. Publishing needs
an npm account with two-factor authentication that owns the `promptshield-js`
npm organization.

The workflow tries npm trusted publishing (OIDC) first and falls back to the
`NPM_TOKEN` repository secret. npm only accepts a trusted publisher for a
package that already exists, so the first release uses a token and later
releases do not.

### First release: a one-day token

1. On npmjs.com, open Access Tokens → Generate New Token and choose:
   - Packages and scopes: **Read and write (publish and stage)** on **All
     packages**. The unscoped `promptshield-js` does not exist yet, so it
     cannot be selected on its own.
   - **Bypass two-factor authentication**: on, because CI cannot enter a
     one-time code.
   - Expiration: the shortest available (1 day).
2. In the GitHub repository, add it under Settings → Secrets and variables →
   Actions as `NPM_TOKEN`.
3. Run the Release workflow with `confirm: publish`.
4. Delete the token on npmjs.com and the `NPM_TOKEN` secret.

0.1.0 went out this way on 2026-12-04. Two things to expect:

- `EOTP This operation requires a one-time password` means the token was
  created without **Bypass two-factor authentication**.
- A brand-new package first shows only a `0.0.0-stage` placeholder while npm
  validates the upload; the real version replaced it after about five
  minutes, without any approval step.

npm plans to remove direct publishing with granular tokens in January 2027;
after that, the token route stops working and every release must use trusted
publishing.

### Later releases: trusted publishing, no token

A new trusted publisher expires if it has not published within two days, so add
them just before the next release. With an npm that has the `npm trust`
command (the one bundled with current Node 24 does), from a terminal signed in
with `npm login` (npm asks for your 2FA code):

```sh
for pkg in promptshield-js @promptshield-js/core @promptshield-js/openai-compatible \
  @promptshield-js/embeddings @promptshield-js/express @promptshield-js/fastify \
  @promptshield-js/nestjs @promptshield-js/replay; do
  npm trust github "$pkg" --repo Yacineooak/PromptShield --file release.yml \
    --env npm-release --allow-publish --yes
done
```

Or, for each package on npmjs.com: Settings → Trusted publishing → GitHub
Actions, owner `Yacineooak`, repository `PromptShield`, workflow `release.yml`
(the file name only), environment `npm-release`, and tick **Allow npm
publish**. New trusted publishers allow only `npm stage publish` by default,
which this workflow does not use.

Then run the Release workflow. Once it has published, set each package's
Settings → Publishing access to "Require two-factor authentication and
disallow tokens".

If a publish fails with `E404 Not Found - PUT`, npm refused the OIDC exchange:
check the workflow file name, the environment name and **Allow npm publish**
against the package's trusted publisher.
