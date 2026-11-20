# Local source provenance

This module incorporates the APK/DEX parser, AXML decoder, decompiler, cross-reference
engine, output protection, workspace scanner and embedded host API supplied at
F:/111/cursor/asc-go. The supplied root module is github.com/asc-go/ascgo.
Its README describes a native Go rewrite of MG1937/ASC; that README is retained as
UPSTREAM_README.md.

LANSU changes the module/import prefix to lansu/mobileengine and uses the existing
Go 1.26.10 host toolchain after compiling and testing the supplied engine with it.
Original and incorporated file hashes are recorded in SOURCE_MANIFEST.json.
The original project and its executable are not changed.

No standalone license file was present in the supplied directory. This notice
records source provenance without assigning a new license to the supplied code.
The LANSU workspace/Agent adapter lives in the parent mobile package and server.
