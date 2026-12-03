package wxapp

import (
	"reflect"
	"testing"
)

func TestAppExPIDsMatchProcessGroupAndBundle(t *testing.T) {
	const expected = "/Applications/LANSU Test.app/Contents/MacOS/WeChatAppEx.app/Contents/MacOS/WeChatAppEx"
	rows := "100 90 " + expected + "\n" +
		"101 91 " + expected + "\n" +
		"102 90 /Applications/WeChat.app/Contents/MacOS/WeChatAppEx\n" +
		"103 90 " + expected + "\n"
	if got := parseAppExPIDs(rows, 90, expected); !reflect.DeepEqual(got, []int{100, 103}) {
		t.Fatalf("unexpected applet PIDs: %v", got)
	}
}
