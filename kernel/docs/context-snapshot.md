# Temporary context index

Embedded hosts can set:

```go
Params{
    ContextSnapshot: func(ctx context.Context) (string, error) {
        return readAuthorizedReferenceIndex(ctx)
    },
}
```

The callback must enforce the current task, role and project read access itself.
Return a reference index (IDs and short descriptions), not fact bodies or new
instructions. The engine does not add tools, change scope or grant approvals.

The built-in runner reads the index before its first model request and refreshes
it after ordinary context compaction or the bounded context-overflow compaction
retry. It keeps one run-local copy between refreshes. A failed refresh clears
stale data and emits a diagnostic; cancellation skips the callback and prevents
the next model request.

Only the provider-facing message copy receives the index, as a clearly marked
untrusted `user` message after the system framing. Its complete wrapper and text
are capped at 8 KiB, with UTF-8-safe trimming. The runner reserves this space
within its configured context budget (at most half a small context window);
pinned task/image messages take precedence if no index fits.

The original goal, assistant/tool result pairs, native user images, checkpoints
and durable session history remain unchanged. `LLMTrace.Messages` includes the
actual request copy. The temporary index never becomes a persisted user goal or
compaction memory and does not accumulate across model turns or resumed runs.

This callback applies to the built-in engine's model loop. It does not intercept
or control a separately launched external CLI's internal compaction.

Local checks:

```powershell
go test ./harness -run ContextSnapshot
go test ./embedded -run EmbeddedContextSnapshot
```
