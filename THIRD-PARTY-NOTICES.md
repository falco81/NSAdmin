# Third-party components

The code of this project is under the [MIT license](LICENSE.md). The parts below come from other projects and keep their own licenses.

| Component | Used in | License |
|---|---|---|
| [Preact](https://github.com/preactjs/preact) | `aerie/static/vendor/preact-htm.js` | MIT, [text](aerie/static/vendor/preact-LICENSE.txt) |
| [htm](https://github.com/developit/htm) | `aerie/static/vendor/preact-htm.js` | Apache 2.0, [text](aerie/static/vendor/htm-LICENSE.txt) |
| [Lucide](https://github.com/lucide-icons/lucide) icons | `aerie/static/js/icons.js` | ISC, [text](aerie/static/vendor/lucide-LICENSE.txt) |
| [Red Hat fonts](https://github.com/RedHatOfficial/RedHatFont) | `aerie/static/vendor/*.woff2` | SIL OFL 1.1, [text](aerie/static/vendor/RedHat-fonts-OFL.txt) |
| [BIND 9](https://gitlab.isc.org/isc-projects/bind9) option grammar and descriptions, and their Czech translation | `aerie/grammar.json`, `tools/grammar_cs.txt` | MPL 2.0, [text](tools/MPL-2.0.txt) |

The installer downloads these Python packages, they are not part of the repository: Starlette, uvicorn, dnspython, PyMySQL, cryptography and their dependencies. Versions and checksums are in `deploy/requirements.txt`.
