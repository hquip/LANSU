# Tool batch preflight

The built-in runner validates a complete model tool batch before it runs any
tool hook, requests approval, or executes any member. The check requires a
complete provider turn, nonempty unique call IDs, nonempty tool names present
in the runner's registry, and arguments containing exactly one JSON object.
Whitespace/control characters in IDs or names are rejected. Empty arguments,
arrays, `null`, scalar JSON and extra JSON documents are rejected.

`llm.Turn` preserves `FinishReason`, `Incomplete` and `IncompleteReason` across
OpenAI Chat Completions, OpenAI Responses, Anthropic Messages and Gemini, both
streamed and nonstreamed. Native token limits, safety stops, provider failures,
and streams ending before their terminal event are incomplete output. Legacy
injected providers may omit a finish reason; explicit incomplete reasons still
fail closed. A truncated text answer returns `ErrIncompleteModelOutput`, emits
an error rather than a final answer, and sets `LLMTrace.Error`. Truncated memory
summaries are rejected so compaction uses its existing deterministic fallback.

When a batch fails preflight, **none of its calls run**. Every call receives an
explicit error tool result explaining that no execution or approval occurred.
The provider-facing transcript uses safe placeholders only for malformed call
fields so that all wire formats can receive a complete, matching set of results.
The original calls and native finish metadata remain in the LLM trace. The whole
rejected batch is resolved before checkpoint callbacks receive the transcript.

`Runner.MaxToolBatchRepairs` limits correction requests across a run: zero uses
two requests, a negative value disables corrections, and `MaxSteps` remains an
independent upper bound. Repeated rejection after the budget is exhausted returns
`ErrInvalidToolBatch`; an incomplete batch also wraps `ErrIncompleteModelOutput`.

Preflight adds no general 64 KiB argument limit. File writes and patches retain
their existing limits, provider stream tool arguments retain their existing
2 MiB limit, and approved edits use the same JSON-object validation. Once a
batch passes preflight, the existing scope gate, effect/risk approvals and
per-call hooks still apply. This is validation before execution, **not a
transaction**: a runtime failure in one valid call does not undo earlier work
or cancel later calls; cancellation still stops subsequent calls.

Local verification:

```powershell
go test ./harness ./llm
go vet ./harness ./llm
```

Tests cover a valid first call followed by a damaged second call with zero
execution/approvals/hooks, full rejection transcripts, bounded repair attempts,
native finish reasons for all four wire formats, interrupted SSE streams,
explicitly failed truncated final answers, and file-sized object arguments.
