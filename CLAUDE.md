# Rules for this repository

- Changes are pushed directly to `main`.
- Every change of the application gets a new version: raise `aerie/__init__.py`, describe it in English and Czech in `tools/changes.json`,
  build the signed package with `tools/release.py build --key FILE` and commit `release/` together with the change.
- The private release key is kept by the owner. Ask for it, keep it outside the repository, never commit, log or publish it.
- The repository is public. Real DNS data, names, addresses and configuration of the owner's server must not get into it, not even in tests.
- Released packages are never changed; `python tools/release.py check` must pass before a push.
- Interface texts are English in the code, Czech in `aerie/static/js/cs.js` (`tools/check_i18n.py`).
