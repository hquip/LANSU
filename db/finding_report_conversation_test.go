package db

import (
	"fmt"
	"testing"
)

func TestResolveFindingReportConversationMatchesWholeID(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	defer d.Close()
	for _, test := range []struct {
		name, title, detail string
	}{
		{"title", "人工报告 · finding#%d", "report contents"},
		{"plain", "人工报告", "finding_id=%d; saved"},
		{"plain_whitespace", "人工报告", "finding_id = %d; saved"},
		{"json", "人工报告", `{"finding_id":%d}`},
		{"json_whitespace", "人工报告", `{"finding_id": %d}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			findingID, err := d.AddFinding(0, 0, "report-reference-test", "fixture", "low", "summary", "evidence", "reporter", nil)
			if err != nil {
				t.Fatal(err)
			}
			defer d.DeleteFinding(findingID)
			createConversation := func(id int64) int64 {
				t.Helper()
				title, detail := test.title, test.detail
				if test.name == "title" {
					title = fmt.Sprintf(title, id)
				} else {
					detail = fmt.Sprintf(detail, id)
				}
				conversation, err := d.CreateConversation("reporter", title, nil)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = d.DeleteConversation(conversation.ID) })
				if _, err := d.AppendConvActivity(conversation.ID, Activity{Kind: "user", Detail: detail}); err != nil {
					t.Fatal(err)
				}
				return conversation.ID
			}
			createConversation(findingID*10 + 1)
			resolved, err := d.ResolveFindingReportConversation(findingID)
			if err != nil || resolved != nil {
				t.Fatalf("matched a longer finding ID: conversation=%v error=%v", resolved, err)
			}
			correct := createConversation(findingID)
			resolved, err = d.ResolveFindingReportConversation(findingID)
			if err != nil || resolved == nil || *resolved != correct {
				t.Fatalf("exact finding ID was not linked: conversation=%v expected=%d error=%v", resolved, correct, err)
			}
			var stored int64
			if err := d.QueryRow("SELECT report_conversation_id FROM findings WHERE id=$1", findingID).Scan(&stored); err != nil || stored != correct {
				t.Fatalf("incorrect persisted report conversation: got=%d expected=%d error=%v", stored, correct, err)
			}
		})
	}
}
