# xbai dependency and historical source notices

## Historical Norma integration — retired on 2026-11-09

Previous revisions incorporated source from https://github.com/Autumn-27/Norma :

- A schema validator and noa core from commit `4f5684e567607ade605320100ec118056ab38155`.
- Host application interfaces, codecs, tools and session storage from Norma v0.4.3.
- License: Apache License 2.0, retained at [licenses/Norma-APACHE-2.0.txt](licenses/Norma-APACHE-2.0.txt).
- The former noa implementation identified its acp-kernel port and compression
  rules as MIT, Copyright © 2026 ranxianglei; the historical license is retained at
  [licenses/acp-kernel-MIT.txt](licenses/acp-kernel-MIT.txt).

The incorporated `host/` and `noa/` trees and the inherited schema implementation
were retired from this working tree. Their backup is outside the repository and
is excluded from compilation and release packaging. These notices document
historical provenance; they do not describe a currently linked Norma runtime.

Current implementation: canonical xbai models/transports, native Tool/Registry,
permission rules, `session` lifecycle and transcript persistence; a bounded schema
work-queue validator and independently implemented private range archive store.
Read-only historical JSON/configuration compatibility remains explicit.
Locally authored protocol/integration regression tests were adapted to those APIs.

## Native AST frontend dependencies

The following dependencies are pinned in go.mod/go.sum, rather than copied
Norma source or runtime downloads of target-project code:

- github.com/evanw/esbuild v0.28.2 — MIT, Evan Wallace;
  full notice in licenses/esbuild-MIT.txt.
- github.com/dop251/goja v0.0.0-20261108153707-d8dfb4d8b999 — MIT,
  Dmitry Panov and Robert Krimen; licenses/goja-MIT.txt.
- github.com/go-sourcemap/sourcemap v2.1.3+incompatible — BSD-style,
  go-sourcemap Contributors; licenses/sourcemap-LICENSE.txt.

The Python AST frontend invokes the installed Python standard library with
isolated/site-disabled flags. No Python interpreter/stdlib source is redistributed.
Other module dependencies retain their own source notices and licenses.
