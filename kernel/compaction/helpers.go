package compaction

import (
	"strings"
	"xbai/llm"
)

const (
	defaultMaxContextChars = 120000
	compactThreshold       = 40
	stateReminderMarker    = "[x-bai task state]"
)

var ErrIncompleteModelOutput = llm.ErrIncompleteModelOutput

func cloneChatMessages(messages []llm.ChatMessage) []llm.ChatMessage {
	return llm.CloneMessages(messages)
}
func messageChars(messages []llm.ChatMessage) int { return llm.MessageChars(messages) }
func clamp(value string, max int) string          { return llm.ClampText(value, max) }
func modelOutputError(turn *llm.Turn) error       { return llm.ValidateTurn(turn) }
func isStateReminder(message llm.ChatMessage) bool {
	return message.Role == "user" && strings.HasPrefix(message.Content, stateReminderMarker)
}

func MemoryChars(messages []llm.ChatMessage) int   { return memoryChars(messages) }
func IsMemoryMessage(message llm.ChatMessage) bool { return isMemoryMessage(message) }
