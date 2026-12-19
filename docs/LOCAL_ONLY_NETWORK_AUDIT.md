# Local-only application network audit

Status: automated first-party source gate implemented; final clean-machine
runtime observation remains required.

EasySort is designed to send model requests only to the Ollama API on the same
computer at `http://127.0.0.1:11434`. The Store build does not intentionally
contain publisher telemetry, analytics, or advertising code.

`release/local_only_network_policy.json` defines the machine-verifiable scope.
`tools/audit_local_network_policy.py` fails the Store build when:

- the recursive local-import closure from the GUI, worker, and two PyInstaller
  runtime hooks differs from the complete reviewed runtime-source list;
- a local module is imported by the runtime without joining that audited
  closure, including a module otherwise located under `tests/` or `tools/`;
- any Python source in the exact source archive is neither in the runtime
  closure nor explicitly classified as the `setup_app.py` build/setup helper
  or a non-runtime file under `tests/` or `tools/`;
- a derived first-party runtime source imports a separate network client;
- a first-party runtime string contains an HTTP(S) URL other than the exact
  loopback Ollama endpoint;
- the Ollama client is imported, referenced, or constructed in an unreviewed
  way, its host is no longer the fixed `OLLAMA_HOST` constant, HTTP redirects
  are enabled, or proxy environment variables are trusted;
- dynamic code/module loading is introduced into the reviewed runtime files;
- a locked Python distribution name matches a reviewed advertising or
  telemetry token; or
- any policy, lock, audited source hash, build-spec hash, source commit, or
  generated evidence field is missing or changed.

The build generates `LOCAL-NETWORK-AUDIT.json` from the exact
`EasySort-Source.zip`. MSIX staging independently recreates the audit from
the packaged source archive and compares the parsed JSON objects. It also
checks that the packaged `LOCAL-NETWORK-POLICY.json` matches the bytes of
`release/local_only_network_policy.json` at the same Git commit.
The evidence records the fixed runtime entrypoints, every local import edge,
the derived closure, and a hash-complete classification of every first-party
`.py` file in that archive. Adding a new root-level helper therefore fails
closed until it is either reached and added to the runtime audit or moved into
one of the narrowly reviewed non-runtime categories. A non-runtime allowlist
never exempts a file that becomes reachable from an application entrypoint.
Both Windows pull-request gates watch root-level and nested `.py` changes, so a
new local module cannot avoid this audit through a narrow workflow path filter.

## What this evidence does not prove

Static import-closure and source review is not a packet capture and cannot
prove every behavior of a native binary or third-party process. The evidence
deliberately records these limitations:

- Ollama, downloaded models, Windows components, and user-installed software
  are separate from EasySort. Their update checks and optional online features
  require their own review and configuration.
- The locked `ollama`, `httpx`, `httpcore`, and related Python packages are
  network-capable. The gate proves that EasySort's reviewed first-party call
  binds the Ollama client to loopback with `follow_redirects=False` and
  `trust_env=False`; it does not make a universal claim about all possible
  behavior inside those third-party packages.
- Package-name screening detects known or clearly named advertising and
  telemetry dependencies. It is not a substitute for reviewing the exact
  final binaries and notices.

Before public submission, run the exact self-signed test copy derived from the
roundtrip-verified unsigned submission MSIX on a clean supported Windows machine,
observe outbound connections while exercising preparation, sorting,
PDF/video handling, errors, and shutdown, and retain the packet/firewall or
process-monitor evidence in the private release record. Confirm separately
that Ollama is configured for local-only operation. A qualified privacy review
and a private support/privacy contact remain manual release gates.

## Developer commands

Run these commands from the repository root after staging the Store files.
The audit records both the filename and SHA-256 of the policy and lock.
Use the packaged copies for both commands so the recorded names match.

```powershell
$bundle = "dist/EasySort"
$sourceCommit = (Select-String -LiteralPath "$bundle/BUILD-INFO.txt" `
  -Pattern '^Source-Commit: ').Line -replace '^Source-Commit: ', ''
$auditInputs = @(
  "--source-archive", "$bundle/EasySort-Source.zip",
  "--source-commit", $sourceCommit,
  "--lock", "$bundle/requirements-windows-store.lock",
  "--policy", "$bundle/LOCAL-NETWORK-POLICY.json"
)
python tools/audit_local_network_policy.py generate @auditInputs `
  --output "$bundle/LOCAL-NETWORK-AUDIT.json"
if ($LASTEXITCODE -ne 0) { throw "Local-network audit failed." }

python tools/audit_local_network_policy.py verify @auditInputs `
  --evidence "$bundle/LOCAL-NETWORK-AUDIT.json"
```
