# Third-party notices

This project orchestrates the following independent tools. They are **not** bundled
in this repository; `scripts/get-tools.ps1` downloads them from their official
releases, and each remains under its own licence. The scanner invokes them as
separate processes (via the command line) — it does not link them.

| Component | Project | Licence |
|-----------|---------|---------|
| httpx | github.com/projectdiscovery/httpx | MIT |
| katana | github.com/projectdiscovery/katana | MIT |
| nuclei + nuclei-templates | github.com/projectdiscovery/nuclei | MIT |
| ffuf | github.com/ffuf/ffuf | MIT |
| dalfox | github.com/hahwul/dalfox | MIT |
| sqlmap | github.com/sqlmapproject/sqlmap | **GPL-2.0** |

The local language model (default `qwen2.5:3b`) is pulled with Ollama and is subject
to its own model licence from the publisher.

## If you redistribute a build that bundles these

- **MIT components:** retain each project's copyright and permission notice.
- **sqlmap (GPL-2.0):** you must convey its source (or a written offer for it) and
  keep its licence and notices intact; do not obfuscate or strip its identity.
  Because it is run as a separate process, this does not relicense this project —
  but the obligations above still apply to the copy you distribute.

This file is informational, not legal advice. Review licences for your specific use
before any commercial distribution.
