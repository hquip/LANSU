# LANSU source notices

LANSU derives from ARTEX. Product branding and UI were redesigned locally;
original authorship, repository provenance and the AGPL-3.0 license remain.
See [UPSTREAM_NOTICES.md](UPSTREAM_NOTICES.md) and [LICENSE](LICENSE).

The local `kernel/` module contains the previously developed xbai SDK and the
native application-session integration. Its canonical runtime is
`session` → `harness` → `llm` / `tool` / `permission` / `transcript`.

Earlier revisions embedded modified Norma v0.4.3 host contracts/transports/tools,
a Norma-derived schema validator, and the noa compression implementation.
Those execution sources have been retired from this working tree. The native
schema evaluator and range archive implementation replace them. Historical
message/configuration decoders are data compatibility code, not the retired SDK.

Historical upstream attribution and license texts remain in
[kernel/THIRD_PARTY_NOTICES.md](kernel/THIRD_PARTY_NOTICES.md) and `kernel/licenses/`.
This migration does not erase source history or claim authorship of upstream ARTEX.
Other Go and npm dependencies retain their respective licenses.

## Embedded packet-capture source

The capture engine is incorporated from the locally supplied
packet-capture project. Source manifests and retained notices are under capture/.
The public capx source identifies MIT for its original code; third-party and local
private extensions retain their own source notices. Native drivers, proprietary
runtimes, user captures, pairing identities and signing keys are not copied as source.
The LANSU adapter changes module paths to local lansu/captureengine and adds explicit embedded lifecycle/authentication, capture
transaction delivery, native Agent tools and vision images, and direct in-process lifecycle.
See capture/engine/licenses/NOTICE.md and capture/engine/licenses/third-party/.

## Embedded asset-intelligence MCP sources

The AssetX Python MCP, shared stdio transport and cehui Python MCP were supplied
from the user's local E:/src-6k-skill/claude/mcp-servers directory. Their runtime
sources are under recon/sources; original locations and original/embedded hashes
are recorded in recon/SOURCE_MANIFEST.json. The LANSU adapter adds isolated Python
setup, environment-file references, a UTF-8 stdio launcher, registration and Agent
skill binding. Personal environment files and credentials are excluded.
The supplied service directories contain no standalone license file; this notice
records provenance without assigning a new license to those original sources.

## Embedded Android analysis source

The local mobile/engine module incorporates the APK/DEX engine and embedded host
API from the user's F:/111/cursor/asc-go project. Original module provenance,
source hashes and retained documentation are recorded in mobile/engine/NOTICE.md,
mobile/engine/SOURCE_MANIFEST.json and mobile/engine/UPSTREAM_README.md. The LANSU
adapter adds workspace ownership, input hashing, reports, cancellable execution
in the same application executable, HTTP access and Agent tool bindings.

## Local research rules, skills and APITest sources

The user supplied E:/src-6k-skill/claude/rules, .claude/skills and
mcp-servers/apitest_MCP. Adapted reference documents retain original and local
hashes under skills/research-workflow/references/SOURCE_MANIFEST.json. Maintenance
helper sources are archived under research/sources and research/SOURCE_MANIFEST.json;
only explicitly mapped helpers are activated as native Go implementations.
APITest source provenance and adapter changes are recorded in
apitest/SOURCE_MANIFEST.json. The integration replaces its external service-ledger
dependency with task-scoped Go database operations and adds managed context,
tool bindings and lifecycle. Node/Python interpreters remain separate runtime
dependencies; npm dependencies retain their package licenses and locked versions.
Personal .env files, browser profiles, sessions and credentials are not copied.

The report package is from https://github.com/v-yun/vuln-report-skill,
commit 2a61c05510ba9133cd690226c30d5172b233f3e6, Copyright (c) 2026 Yun,
under the MIT License retained in research/sources/skills/report/LICENSE.
The same pinned package is mirrored in the skill reference library. File hashes
and source URLs are recorded in the source manifests. The native Go DOCX adapter
uses the original template styles and page setup, while excluding historical
document content, personal metadata and custom XML. Helper scripts are provided
as scoped task assets and are never automatically executed or submitted.
