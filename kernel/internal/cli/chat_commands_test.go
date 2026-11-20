package cliapp

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestChatCommandRegistryIsCompleteAndSafeForJSON(t *testing.T) {
	commands := chatHelpCommands()
	wantNames := []string{
		"/help", "/status", "/session", "/new", "/clear", "/compact",
		"/resume", "/model", "/profile", "/approval", "/providers", "/capabilities", "/tools", "/cost", "/subagent", "/verbose", "/loop", "/exit", "/quit",
	}
	if len(commands) != len(wantNames) {
		t.Fatalf("registry has %d commands, want %d: %#v", len(commands), len(wantNames), commands)
	}
	for i, command := range commands {
		if command.Name != wantNames[i] {
			t.Fatalf("command %d name = %q, want %q", i, command.Name, wantNames[i])
		}
		if command.Usage == "" || command.Description == "" {
			t.Fatalf("command %q lacks usage or description: %#v", command.Name, command)
		}
		if !strings.ContainsAny(command.Description, "的一是会令看查新前当话复历指切换工配档退压缩空创交互帮助运行状态标识信息上下文放早模型用具权限出别名") {
			t.Fatalf("command %q description does not appear to be Chinese: %q", command.Name, command.Description)
		}
	}
	for _, required := range []string{"/model", "/profile"} {
		command, _, ok := parseChatCommand(required)
		if !ok || !command.RequiresArgument {
			t.Fatalf("%s must be registered as requiring an argument: %#v, ok=%v", required, command, ok)
		}
	}

	encoded, err := json.Marshal(commands)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"name"`, `"usage"`, `"description"`, `"requires_argument"`} {
		if !strings.Contains(string(encoded), key) {
			t.Fatalf("JSON help lacks %s: %s", key, encoded)
		}
	}

	// Callers receive a copy rather than a mutable view of the registry.
	commands[0].Name = "/changed"
	if got := chatHelpCommands()[0].Name; got != "/help" {
		t.Fatalf("help command registry was mutated through returned slice: %q", got)
	}
}

func TestParseChatCommandRequiresExactNameAndPreservesArgument(t *testing.T) {
	tests := []struct {
		input       string
		wantName    string
		wantArg     string
		wantMatched bool
	}{
		{input: "/help", wantName: "/help", wantMatched: true},
		{input: "  /MODEL   openai/gpt-5  ", wantName: "/model", wantArg: "openai/gpt-5", wantMatched: true},
		{input: "/resume session with spaces", wantName: "/resume", wantArg: "session with spaces", wantMatched: true},
		{input: "/stat", wantMatched: false},
		{input: "/status-extra", wantMatched: false},
		{input: "请检查 /status", wantMatched: false},
		{input: "hello", wantMatched: false},
		{input: "", wantMatched: false},
	}
	for _, test := range tests {
		command, argument, matched := parseChatCommand(test.input)
		if matched != test.wantMatched || command.Name != test.wantName || argument != test.wantArg {
			t.Errorf("parseChatCommand(%q) = (%#v, %q, %v), want name=%q arg=%q matched=%v", test.input, command, argument, matched, test.wantName, test.wantArg, test.wantMatched)
		}
	}
}

func TestChatCommandSuggestionsPreferPrefixThenFuzzy(t *testing.T) {
	if got := commandNames(chatCommandSuggestions("/", 99)); !reflect.DeepEqual(got, commandNames(chatHelpCommands())) {
		t.Fatalf("slash suggestions are not in stable registry order:\n got %#v\nwant %#v", got, commandNames(chatHelpCommands()))
	}
	if got := commandNames(chatCommandSuggestions("/s", 8)); !reflect.DeepEqual(got, []string{"/status", "/session", "/subagent"}) {
		t.Fatalf("prefix suggestions = %#v, want status, session, then subagent", got)
	}
	if got := commandNames(chatCommandSuggestions("/stats", 8)); len(got) == 0 || got[0] != "/status" {
		t.Fatalf("fuzzy suggestion for /stats = %#v, want /status first", got)
	}
	if got := commandNames(chatCommandSuggestions("/help", 8)); len(got) == 0 || got[0] != "/help" {
		t.Fatalf("exact prefix suggestion = %#v, want /help first", got)
	}
}

func TestChatCommandSuggestionsEnforceInputAndOutputBounds(t *testing.T) {
	for _, input := range []string{"ordinary prompt", "please /help", "/model value", "", string([]byte{'/', 0xff})} {
		if got := chatCommandSuggestions(input, 8); got != nil {
			t.Errorf("chatCommandSuggestions(%q) = %#v, want nil", input, got)
		}
	}
	if got := chatCommandSuggestions("/", 0); got != nil {
		t.Fatalf("zero limit returned %#v", got)
	}
	if got := chatCommandSuggestions("/", -1); got != nil {
		t.Fatalf("negative limit returned %#v", got)
	}
	if got := chatCommandSuggestions("/", 3); len(got) != 3 {
		t.Fatalf("limit 3 returned %d candidates: %#v", len(got), got)
	}
	if got := chatCommandSuggestions("/", maxChatCommandSuggestions+100); len(got) > maxChatCommandSuggestions {
		t.Fatalf("suggestions exceeded hard maximum: %d", len(got))
	}

	tooLong := "/" + strings.Repeat("界", maxChatCommandInputRunes)
	if utf8.RuneCountInString(tooLong) <= maxChatCommandInputRunes {
		t.Fatal("test fixture is not over the input boundary")
	}
	if got := chatCommandSuggestions(tooLong, 8); got != nil {
		t.Fatalf("overlong input returned %#v", got)
	}
	if _, _, ok := parseChatCommand(tooLong); ok {
		t.Fatal("parser accepted overlong command input")
	}
}

func TestChatHelpTextIsGeneratedFromRegistry(t *testing.T) {
	help := chatHelpText()
	if !strings.HasPrefix(help, "x-bai 交互命令：\n") {
		t.Fatalf("unexpected help heading: %q", help)
	}
	for _, command := range chatHelpCommands() {
		if !strings.Contains(help, command.Usage) || !strings.Contains(help, command.Description) {
			t.Errorf("help does not include metadata for %s:\n%s", command.Name, help)
		}
	}
	if strings.HasSuffix(help, "\n") {
		t.Fatalf("help has an unstable trailing newline: %q", help)
	}
}

func commandNames(commands []chatSlashCommand) []string {
	names := make([]string, len(commands))
	for i, command := range commands {
		names[i] = command.Name
	}
	return names
}
