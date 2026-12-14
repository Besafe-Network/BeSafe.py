# Publishing setup — besafe.py

The workflow in `.github/workflows/publish.yml` publishes to PyPI automatically
whenever a `v*` tag is pushed (or when run manually via *Actions → Publish to
PyPI → Run workflow*). It uses **OIDC trusted publishing** — no API token is
stored in GitHub secrets.

## One-time setup (PyPI side)

Because the package does not exist on PyPI yet, use a **pending publisher**:

1. Log in to <https://pypi.org> and go to **Your account → Publishing**:
   <https://pypi.org/manage/account/publishing/>
2. Under *"Add a new pending publisher"*, fill in exactly:
   - **PyPI project name:** `besafe.py`
   - **Owner:** `Besafe-Network`
   - **Repository name:** `BeSafe.py`
   - **Workflow name:** `publish.yml`
   - **Environment name:** `pypi`
3. Save. The very first publish will create the project and permanently link it
   to this repository — no further configuration is needed for later releases.

> The GitHub environment `pypi` does not need to exist in advance — GitHub
> creates it on first use. Optionally configure protection rules for it later
> under *Settings → Environments* (e.g. require manual approval before publish).

## Cutting a release

```bash
# 1. bump the version in pyproject.toml (project.version), commit, push
# 2. tag exactly that version with a leading v, push the tag
git tag v1.0.1
git push origin v1.0.1
```

The workflow verifies the tag matches `project.version` — a mismatch aborts
before anything is uploaded. PyPI versions are immutable: once `1.0.1` is
published it can never be re-uploaded, so every release needs a new version
number.

## After the first publish

Verify at <https://pypi.org/project/besafe.py/> and:

```bash
pip install besafe.py
```

## Fallback: token-based publishing

If you ever cannot use trusted publishing, create a PyPI API token scoped to the
`besafe.py` project, store it as a `PYPI_API_TOKEN` secret in the GitHub repo,
and add to the publish step:

```yaml
        with:
          password: ${{ secrets.PYPI_API_TOKEN }}
```

Prefer trusted publishing — a scoped token in a secret is strictly worse
security-wise than OIDC.
