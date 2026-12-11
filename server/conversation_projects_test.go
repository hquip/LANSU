package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"lansu/db"
)

func TestConversationProjectLifecycle(t *testing.T) {
	dsn, _, err := db.DSN()
	if errors.Is(err, db.ErrNonTestDatabase) {
		t.Fatal(err)
	}
	if err != nil {
		t.Skip("requires an isolated PostgreSQL test database")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	s := &Server{m: &Manager{pg: pg}}

	request := func(handler http.HandlerFunc, method string, id int64, body string, status int, result any) {
		t.Helper()
		response := retestRequest(handler, method, id, body)
		if response.Code != status {
			t.Fatalf("%s #%d = %d, want %d: %s", method, id, response.Code, status, response.Body)
		}
		if result != nil {
			if err := json.Unmarshal(response.Body.Bytes(), result); err != nil {
				t.Fatal(err)
			}
		}
	}

	original, err := pg.CreateConversation("auto", "Existing chat", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteConversation(original.ID) })
	if original.ProjectID != nil {
		t.Fatal("existing caller created a conversation with a project")
	}
	messageID, err := pg.AppendConvActivity(original.ID, db.Activity{Kind: "user", Summary: "Retained message", Detail: "Original conversation history"})
	if err != nil {
		t.Fatal(err)
	}

	name := fmt.Sprintf("Folder %d", time.Now().UnixNano())
	body := fmt.Sprintf(`{"name":%q}`, " "+name+" ")
	var project db.ConversationProject
	request(s.pgSaveConversationProject, http.MethodPost, 0, body, http.StatusCreated, &project)
	t.Cleanup(func() { _ = pg.DeleteConversationProject(context.Background(), project.ID) })
	if project.ID <= 0 || project.Name != name {
		t.Fatalf("invalid project: %+v", project)
	}
	request(s.pgSaveConversationProject, http.MethodPost, 0, body, http.StatusConflict, nil)
	request(s.pgSaveConversationProject, http.MethodPost, 0, `{"name":" "}`, http.StatusBadRequest, nil)
	request(s.pgSaveConversationProject, http.MethodPatch, project.ID, fmt.Sprintf(`{"name":%q}`, name+" renamed"), http.StatusOK, &project)

	projectBody := fmt.Sprintf(`{"project_id":%d}`, project.ID)
	request(s.pgMoveConversation, http.MethodPatch, original.ID, `{}`, http.StatusBadRequest, nil)
	request(s.pgMoveConversation, http.MethodPatch, original.ID, projectBody, http.StatusOK, nil)
	var created db.Conversation
	request(s.pgCreateConversation, http.MethodPost, 0,
		fmt.Sprintf(`{"agent_key":"auto","title":"New project chat","project_id":%d}`, project.ID), http.StatusOK, &created)
	t.Cleanup(func() { _ = pg.DeleteConversation(created.ID) })
	if created.ProjectID == nil || *created.ProjectID != project.ID {
		t.Fatalf("conversation creation did not store its project: %+v", created)
	}
	agentKey := fmt.Sprintf("project_notes_%d", original.ID)
	if _, err := pg.CreateAgent(agentKey, "Project notes", ""); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteAgent(agentKey) })
	if err := pg.SetAgentDelegatable(agentKey, true); err != nil {
		t.Fatal(err)
	}
	delegated, err := pg.CreateAgentDelegation(t.Context(), original.ID, original.ID, "project-notes", 1, agentKey, "native", "Summarize meeting notes", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteConversation(delegated.ChildConversationID) })

	var listed struct {
		Conversations []db.Conversation        `json:"conversations"`
		Projects      []db.ConversationProject `json:"projects"`
	}
	request(s.pgListConversations, http.MethodGet, 0, "", http.StatusOK, &listed)
	found := make(map[int64]bool)
	for _, c := range listed.Conversations {
		if c.ProjectID != nil && *c.ProjectID == project.ID {
			found[c.ID] = true
		}
	}
	if !found[original.ID] || !found[created.ID] || !found[delegated.ChildConversationID] {
		t.Fatalf("conversation list missing assignments: %v", found)
	}
	foundProject := false
	for _, item := range listed.Projects {
		if item == project && item.Name == name+" renamed" {
			foundProject = true
		}
	}
	if !foundProject {
		t.Fatalf("renamed project missing from list: %+v", listed.Projects)
	}

	var detached db.Conversation
	request(s.pgMoveConversation, http.MethodPatch, created.ID, `{"project_id":null}`, http.StatusOK, &detached)
	if detached.ProjectID != nil {
		t.Fatalf("conversation still assigned: %+v", detached)
	}
	request(s.pgDeleteConversationProject, http.MethodDelete, project.ID, "", http.StatusOK, nil)
	request(s.pgMoveConversation, http.MethodPatch, original.ID, projectBody, http.StatusNotFound, nil)
	saved, err := pg.GetConversation(original.ID)
	if err != nil || saved == nil || saved.ProjectID != nil || saved.Title != original.Title {
		t.Fatalf("deleting project must preserve its conversations: %+v, %v", saved, err)
	}
	detail, err := pg.ConvActivityDetail(original.ID, messageID)
	if err != nil || detail != "Original conversation history" {
		t.Fatalf("deleting project must preserve history: %q, %v", detail, err)
	}
}
