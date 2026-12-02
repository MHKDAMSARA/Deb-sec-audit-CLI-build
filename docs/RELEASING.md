# Releasing deb-sec-audit

Releases are built and published by `.github/workflows/release.yml` when a version tag
is pushed. Nobody uploads files by hand, and no PyPI password or token is stored
anywhere.

## One-time setup

1. **Make the repository public.** Settings → General → Danger Zone → Change visibility.
   Provenance attestations and the PyPI page's images need a public repository.
2. **Enable private vulnerability reporting.** Settings → Code security → Private
   vulnerability reporting → Enable. `SECURITY.md` points reporters there.
3. **Register Trusted Publishing on PyPI.** This step is for when you are ready for
   `pip install deb-sec-audit` to be public.
   1. Sign in at <https://pypi.org> with two-factor authentication on.
   2. Go to *Your projects → Publishing → Add a new pending publisher*, choose GitHub,
      and enter:

      | Field | Value |
      |---|---|
      | PyPI project name | `deb-sec-audit` |
      | Owner | `MHKDAMSARA` |
      | Repository name | `Deb-sec-audit-CLI-build` |
      | Workflow name | `release.yml` |
      | Environment name | `pypi` |
   3. On GitHub: Settings → Environments → New environment `pypi`. Optionally add
      yourself as a required reviewer, so every upload waits for a click.
   4. Settings → Secrets and variables → Actions → Variables → New repository variable
      `PUBLISH_TO_PYPI` = `true`.

   Until that variable is `true`, tags still build, check and create the GitHub
   Release; only the PyPI upload is skipped.

PyPI uploads are permanent: a version number can never be uploaded twice. Choose the
project name before the first upload.

## Every release

1. Update `version` in `pyproject.toml` and `__version__` in
   `src/deb_sec_audit/__init__.py`.
2. Move the notes into a `## [X.Y.Z] - YYYY-MM-DD` section of `CHANGELOG.md`. The
   GitHub Release notes are taken from it, and a release without a section fails.
3. Run `make lint` and `make test`, commit, push, and wait for CI to pass.
4. Optional dry run: Actions → Release → Run workflow builds and checks the packages
   without publishing.
5. Tag and push:

   ```bash
   git tag -a vX.Y.Z -m "deb-sec-audit X.Y.Z"
   git push origin vX.Y.Z
   ```

The workflow then does the following:

- **build:**
  - checks the tag matches the package version;
  - makes README links absolute for PyPI;
  - builds the sdist and wheel and runs `twine check --strict`;
  - installs the wheel in a clean virtualenv and runs a scan;
  - writes `SHA256SUMS`, and on public repositories, a signed provenance attestation.
- **GitHub Release:** created with the packages, `SHA256SUMS` and the changelog notes.
- **PyPI:** publishes through Trusted Publishing, when enabled.

## Verifying a release (for users)

```bash
sha256sum -c SHA256SUMS                       # files downloaded from the GitHub Release
gh attestation verify deb_sec_audit-X.Y.Z-py3-none-any.whl --repo MHKDAMSARA/Deb-sec-audit-CLI-build
```
