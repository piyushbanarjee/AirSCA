# examples/

Sample `requirements.txt` manifests for exercising AirSCA. Upload one in the **Scan**
view (drag-and-drop or file picker), or paste its contents into the paste box.

These files are only test fixtures — nothing in the app reads this folder automatically.

| File | What it shows |
| --- | --- |
| `vulnerable-webapp.txt` | Old web-stack pins; produces many CRITICAL/HIGH findings. Good for the Risk Graph and finding drawer. |
| `data-science.txt` | Numeric/ML stack with a mix of ages; moderate findings. |
| `mixed-specifiers.txt` | One of every parser classification: PINNED, UNRESOLVED, SKIPPED, INVALID. Confirms unresolved packages surface as "not assessed", never safe. |
| `clean-modern.txt` | Recent, well-maintained pins; few or no findings. A healthy-project baseline. |
| `with-markers-and-comments.txt` | Environment markers, inline comments, `--hash` fragments and line continuations. Confirms the pin is still read for matching. |

Results depend on the loaded catalog. These were written against the OSV PyPI dump
(`datasets/PyPI-all.zip`); importing a different or newer catalog will change the exact findings.
