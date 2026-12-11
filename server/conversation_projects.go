package server

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strings"
	"unicode/utf8"

	"lansu/db"
)

func writeConversationProjectError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, db.ErrConversationProjectNotFound):
		writeErr(w, http.StatusNotFound, "项目文件夹不存在")
	case errors.Is(err, db.ErrConversationProjectNameUsed):
		writeErr(w, http.StatusConflict, "已有同名项目文件夹")
	default:
		log.Printf("conversation projects: %v", err)
		writeErr(w, http.StatusInternalServerError, "项目文件夹操作失败")
	}
}

func validConversationProjectID(w http.ResponseWriter, id *int64) bool {
	if id == nil || *id > 0 {
		return true
	}
	writeErr(w, http.StatusBadRequest, "项目文件夹 ID 无效")
	return false
}

func (s *Server) pgSaveConversationProject(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Name string `json:"name"`
	}
	if !decodeConversationRequest(w, r, &req) {
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || utf8.RuneCountInString(name) > 80 || strings.ContainsRune(name, 0) {
		writeErr(w, http.StatusBadRequest, "项目名称须为 1 至 80 个字符")
		return
	}
	if r.Method == http.MethodPost {
		project, err := pg.CreateConversationProject(r.Context(), name)
		if err != nil {
			writeConversationProjectError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, project)
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "项目文件夹 ID 无效")
		return
	}
	project, err := pg.RenameConversationProject(r.Context(), id, name)
	if err != nil {
		writeConversationProjectError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, project)
}

func (s *Server) pgDeleteConversationProject(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "项目文件夹 ID 无效")
		return
	}
	if err := pg.DeleteConversationProject(r.Context(), id); err != nil {
		writeConversationProjectError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]int64{"deleted": id})
}

func (s *Server) pgMoveConversation(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "对话 ID 无效")
		return
	}
	var req struct {
		ProjectID json.RawMessage `json:"project_id"`
	}
	if !decodeConversationRequest(w, r, &req) {
		return
	}
	var projectID *int64
	if err := json.Unmarshal(req.ProjectID, &projectID); err != nil {
		writeErr(w, http.StatusBadRequest, "project_id 须为项目文件夹 ID 或 null")
		return
	}
	if !validConversationProjectID(w, projectID) {
		return
	}
	conversation, err := pg.MoveConversation(r.Context(), id, projectID)
	if err != nil {
		writeConversationProjectError(w, err)
		return
	}
	if conversation == nil {
		writeErr(w, http.StatusNotFound, "对话不存在")
		return
	}
	writeJSON(w, http.StatusOK, conversation)
}
