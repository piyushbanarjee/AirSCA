# AirSCA project drop zone

Put (or clone) a project folder here to scan it with import reachability. Each project
needs a `requirements.txt` at its top level; its `.py` files decide which vulnerable
packages are actually imported.

* The Scan page lists the immediate sub-folders of every allowed root.
* `project_path` must sit under a root in `REACHABILITY_ALLOWED_ROOTS` (`.env`), either a
  JSON list or a `;`-separated list. Relative roots resolve against the AirSCA folder.
* UNC/network paths (`\\server\share`) are always refused.
* A path outside every root is answered with HTTP 403 and the attempt is audited.
* The walk limits come from the `REACHABILITY_MAX_*` keys (files, directories, seconds,
  AST size limit, streaming ceiling). Hitting one marks the analysis incomplete, and every
  finding is then treated as reachable.
