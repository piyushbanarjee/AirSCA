# static/vendor — locally bundled third-party assets

AirSCA runs inside an air gap: the served page must never request anything over
the network. Every third-party asset the single-page application needs lives in
this directory and is referenced with a root-relative path (`/vendor/...`),
which FastAPI serves from the `/vendor` StaticFiles mount.

These files were fetched **once at build time** with `curl.exe`. That build-time
fetch is deliberate and is not subject to the runtime offline guard, which only
constrains the Python process. Never replace a local file with a
`<script src="https://...">` or `<link href="https://...">` tag.

## Files in this bundle

| File | Size (bytes) | Source URL |
|---|---|---|
| `d3.min.js` | 279706 | https://cdn.jsdelivr.net/npm/d3@7/dist/d3.min.js |
| `fonts/inter-latin-400-normal.woff2` | 23692 | https://cdn.jsdelivr.net/npm/@fontsource/inter@5.2.5/files/inter-latin-400-normal.woff2 |
| `fonts/inter-latin-500-normal.woff2` | 24368 | https://cdn.jsdelivr.net/npm/@fontsource/inter@5.2.5/files/inter-latin-500-normal.woff2 |
| `fonts/inter-latin-600-normal.woff2` | 24304 | https://cdn.jsdelivr.net/npm/@fontsource/inter@5.2.5/files/inter-latin-600-normal.woff2 |
| `fonts/ibm-plex-mono-latin-400-normal.woff2` | 14812 | https://cdn.jsdelivr.net/npm/@fontsource/ibm-plex-mono@5.2.5/files/ibm-plex-mono-latin-400-normal.woff2 |
| `fonts/ibm-plex-mono-latin-500-normal.woff2` | 14988 | https://cdn.jsdelivr.net/npm/@fontsource/ibm-plex-mono@5.2.5/files/ibm-plex-mono-latin-500-normal.woff2 |

`fonts.css` is written by hand (not downloaded) and contains the `@font-face`
rules plus the fallback stacks.

The bundled D3 is **v7.9.0** — the first line of `d3.min.js` reads
`// https://d3js.org v7.9.0 ...` and the bundle sets `version="7.9.0"`.

## Replacing or restoring an asset

If a file above is missing or corrupt, download it again on a networked machine
and copy it into this directory with the exact same name, then verify:

```powershell
# from the project root
Get-Item "static\vendor\d3.min.js" | Select-Object Length          # expect > 200 KB
Select-String -Path "static\vendor\d3.min.js" -Pattern 'v7\.' -Quiet # expect True
Get-ChildItem "static\vendor\fonts\*.woff2" | Select-Object Name,Length
```

A `.woff2` file must start with the ASCII magic `wOF2`:

```powershell
Get-ChildItem "static\vendor\fonts\*.woff2" | ForEach-Object {
  $b = [System.IO.File]::ReadAllBytes($_.FullName)[0..3]
  "$($_.Name) $([System.Text.Encoding]::ASCII.GetString($b))"
}
```

With the server running, each asset must answer 200:

```powershell
(Invoke-WebRequest http://127.0.0.1:8000/vendor/d3.min.js).StatusCode
(Invoke-WebRequest http://127.0.0.1:8000/vendor/fonts.css).StatusCode
(Invoke-WebRequest http://127.0.0.1:8000/vendor/fonts/inter-latin-400-normal.woff2).StatusCode
```

## Licences

- D3 — ISC Licence, Copyright Mike Bostock. https://github.com/d3/d3
- Inter — SIL Open Font License 1.1. https://github.com/rsms/inter
- IBM Plex Mono — SIL Open Font License 1.1. https://github.com/IBM/plex

Font files are redistributed unmodified from the `@fontsource` packages (latin
subset). The licence text for each project is available at the URLs above.
