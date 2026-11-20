package harness

import "xbai/compaction"

// The context policy is an independent SDK capability. These re-exports keep
// existing hosts on the same implementation during their import migration.
type Summarizer = compaction.Summarizer

const CompactionNoticeFormat = compaction.CompactionNoticeFormat

var (
	CompactMessages               = compaction.CompactMessages
	CompactMessagesWithSummarizer = compaction.CompactMessagesWithSummarizer
	NewLLMSummarizer              = compaction.NewLLMSummarizer
	isContextOverflowError        = compaction.IsContextOverflowError
	memoryChars                   = compaction.MemoryChars
	isMemoryMessage               = compaction.IsMemoryMessage
)
