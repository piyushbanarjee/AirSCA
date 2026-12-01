# datasets/

This directory is the offline drop zone for vulnerability catalog archives. `DATASETS_DIR`
in `.env` points here (`DATASETS_DIR=./datasets`), and `POST /api/catalog/import` only ever
reads archives resolved *inside* this directory — absolute paths and `..` traversal are
rejected.

## What to put here

ZIP archives of OSV or NVD JSON records, transferred by physical media. Both shapes are accepted:

- **OSV** — one JSON object per entry (`GHSA-xxxx-xxxx-xxxx.json`, `PYSEC-2021-1.json`, ...) or a
  JSON array of such objects. Recognised fields: `id`, `aliases`, `summary`, `details`,
  `severity[].score`, `affected[].package.name`, `affected[].package.ecosystem`,
  `affected[].ranges[].events`, `affected[].versions`.
- **NVD** — CVE feed documents (`cve.id`, `cve.descriptions`, `metrics.cvssMetricV31` /
  `cvssMetricV40` / `cvssMetricV2`, `configurations`).

Example sources (download on a connected machine, then copy the ZIP here):

- OSV PyPI ecosystem dump: `https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip`
- NVD JSON feeds: `https://nvd.nist.gov/vuln/data-feeds`

Nothing in this directory is fetched by AirSCA. The process runs behind a loopback-only socket
guard (`OFFLINE_MODE=1`), so the only way catalog data gets in is by placing a file here.

## Database

AirSCA stores everything in PostgreSQL:

```
postgresql+psycopg://airsca:airsca@127.0.0.1:5432/airsca
```

Archives are *not* deleted after import. Each import writes a `catalog_imports` row recording
the archive SHA-256 and the imported / skipped / failed record counts, so a re-import of the same
file is traceable.
