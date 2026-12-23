# Rules for this repository

- Changes are pushed directly to `main`.
- Every change of the application gets a new version: raise `aerie/__init__.py`, describe it in English and Czech in `tools/changes.json`,
  build the signed package with `tools/release.py build --key FILE` and commit `release/` together with the change.
- The private release key is kept by the owner. Ask for it, keep it outside the repository, never commit, log or publish it.
- The repository is public. Real DNS data, names, addresses and configuration of the owner's server must not get into it, not even in tests.
- Signatures are checked only for updates from the web. `install.sh` must never check them: the first installation, a manual upgrade and an upgrade
  after the release keys were replaced have to work from the command line at any time.
- Packages are called `nsadmin-VERSION.tar.gz` and contain one folder `nsadmin-VERSION`. `install.sh` without parameters is only the first
  installation, `install.sh --upgrade` upgrades, `install.sh --help` describes both.
- Released packages are never changed; `python tools/release.py check` must pass before a push.
- English is the primary language of everything: code, comments, documentation, command line output, scripts, logs, error messages, commits.
  Czech is secondary and only a translation shown in the web interface: `aerie/static/js/cs.js`, `tools/grammar_cs.txt` and the `cs` notes in
  `tools/changes.json`. `tools/check_i18n.py` finds missing translations.
