# External scanner components

The **Combined engine** drives a pipeline of specialist open-source tools. Their
binaries are **not** committed here — they are large and carry their own licences, so
each user downloads them directly from the official sources.

Run the downloader from the project root:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\get-tools.ps1
```

This populates:

| Folder | Component | Role in the pipeline | Licence |
|--------|-----------|----------------------|---------|
| `httpx/` | ProjectDiscovery httpx | fingerprint | MIT |
| `katana/` | ProjectDiscovery katana | crawl (JS-aware) | MIT |
| `ffuf/` | ffuf | content/directory discovery | MIT |
| `nuclei/` + `nuclei-templates/` | ProjectDiscovery nuclei | vulnerability scan | MIT |
| `sqlmap/` | sqlmap | SQL injection | GPLv2 |
| `dalfox/` | dalfox | cross-site scripting | MIT |

Paths default to `./tools/<name>` and can be overridden per component in `tools.yaml`.

> The console and reports refer to these only by generic stage names (fingerprint,
> crawl, discovery, scanner, sqli, xss). At runtime the real processes are of course
> visible to anyone inspecting the host — this is labelling, not concealment.
