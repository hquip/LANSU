package wxshim

// The parent reader's platform-specific half is Windows-only: the channel is a named pipe and the
// embedder is a Windows process. ParentReaderNote and ParentReaderNoteUnsupported live in parent.go
// so both builds can name the gap; only the two handle-touching functions are Windows-only, and on
// every other platform there is no host channel to hand to them.
