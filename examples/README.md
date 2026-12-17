# AirSCA demo manifests

These examples are drawn from real open-source Python systems and can be uploaded in **Scan** or supplied to the CLI. They are demonstration inputs, not endorsements or security assessments of the upstream projects. Findings depend on the locally imported advisory catalogue and its date.

| File | Upstream source | Scope and use |
| --- | --- | --- |
| `owasp-pygoat-requirements.txt` | [OWASP PyGoat requirements](https://raw.githubusercontent.com/adeyosemanputra/pygoat/master/requirements.txt) | Recommended findings demo. It is an intentionally vulnerable Django learning application; the manifest has 32 exact pins. A read-only comparison against the local raw OSV archive found matches for 15 pins (269 advisory pairs). These are archive reference matches, not a fresh AirSCA database scan, and they describe dependency advisories rather than PyGoat's application-code flaws. |
| `home-assistant-core-2026.12.txt` | [Home Assistant Core 2026.12.0 requirements](https://raw.githubusercontent.com/home-assistant/core/2026.12.0/requirements.txt) | Snapshot of the upstream runtime requirements file. It includes exact pins and a small number of ranges. AirSCA does not follow the `-c` constraint file or resolve the full environment. |
| `open-webui-backend-sample.txt` | [Open WebUI backend requirements](https://raw.githubusercontent.com/open-webui/open-webui/main/backend/requirements.txt) | A readable, curated subset of the upstream backend requirements retrieved 17 December 2026. It is not a complete manifest or lockfile. |

The original synthetic parser and case-study fixtures have been moved to [`archive/legacy-fixtures/`](archive/legacy-fixtures/) so they are no longer presented as the current project demo. They are retained for historical reproducibility; in particular, the vulnerable-webapp manifest is evidence for the documented screenshot case study.

For the most informative vulnerability graph, open **Scan** and upload the PyGoat manifest first. Then inspect **Dependencies**, **Findings** and **Risk Graph**. Home Assistant is useful as a large current manifest, but the local OSV archive produced no affected pins for its versions during a read-only comparison. The graph represents scan associations, not a resolved dependency tree. A manifest declaration is not proof that a package is installed or reachable at runtime.
