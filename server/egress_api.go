package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"lansu/egress"
	"lansu/vault"
)

const settingSSHProviders = "egress_ssh_providers"

var errProviderCredMissing = errors.New("跳板凭据不存在（可能已被删除）")

type sshProviderRow struct {
	ID           int64  `json:"id"`
	Name         string `json:"name"`
	Host         string `json:"host"`
	Port         int    `json:"port"`
	User         string `json:"user"`
	CredentialID int64  `json:"credential_id,omitempty"`
	CreatedAt    string `json:"created_at,omitempty"`
	Status       string `json:"status,omitempty"`
	SocksAddr    string `json:"socks_addr,omitempty"`
	StartedAt    string `json:"started_at,omitempty"`
}

func (s *Server) loadSSHProviders() []sshProviderRow {
	var rows []sshProviderRow
	if s.m == nil || s.m.pg == nil {
		return rows
	}
	raw, ok, _ := s.m.pg.GetSetting(settingSSHProviders)
	if ok && raw != "" {
		_ = json.Unmarshal([]byte(raw), &rows)
	}
	if rows == nil {
		rows = []sshProviderRow{}
	}
	return rows
}

func (s *Server) saveSSHProviders(rows []sshProviderRow) error {
	b, _ := json.Marshal(rows)
	return s.m.pg.SetSetting(settingSSHProviders, string(b))
}

func (s *Server) listSSHProviders(w http.ResponseWriter, r *http.Request) {
	rows := s.loadSSHProviders()
	if s.egress != nil {
		for i := range rows {
			if addr, since, ok := s.egress.Status(rows[i].ID); ok {
				rows[i].Status = "running"
				rows[i].SocksAddr = addr
				rows[i].StartedAt = since.Format(time.RFC3339)
			} else {
				rows[i].Status = "stopped"
			}
		}
	}
	writeJSON(w, 200, map[string]any{"providers": rows, "vault_ready": s.vault != nil})
}

func (s *Server) createSSHProvider(w http.ResponseWriter, r *http.Request) {
	if s.vault == nil {
		writeErr(w, 503, "凭据保险库未初始化")
		return
	}
	var req struct {
		Name         string `json:"name"`
		Host         string `json:"host"`
		Port         int    `json:"port"`
		User         string `json:"user"`
		AuthKind     string `json:"auth_kind"` // key | password
		Secret       string `json:"secret"`
		CredentialID int64  `json:"credential_id"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	if req.Port == 0 {
		req.Port = 22
	}
	if strings.TrimSpace(req.Host) == "" || req.Port <= 0 || req.Port > 65535 || strings.TrimSpace(req.User) == "" {
		writeErr(w, 400, "host/port/user 必填且端口需在 1-65535")
		return
	}
	credID := req.CredentialID
	if strings.TrimSpace(req.Secret) != "" {
		kind := "key"
		if strings.EqualFold(req.AuthKind, "password") {
			kind = "password"
		}
		meta, _ := json.Marshal(map[string]any{"purpose": "ssh_jump", "host": strings.TrimSpace(req.Host)})
		id, err := s.vault.Save(r.Context(), vault.SaveInput{
			TaskID:   0,
			Kind:     kind,
			Username: strings.TrimSpace(req.User),
			Secret:   req.Secret,
			Meta:     meta,
		}, "admin")
		if err != nil {
			writeErr(w, 500, "保存跳板凭据失败: "+err.Error())
			return
		}
		credID = id
	}
	if credID <= 0 {
		writeErr(w, 400, "需要填写密码/私钥或 credential_id")
		return
	}
	s.sshProvidersMu.Lock()
	rows := s.loadSSHProviders()
	var maxID int64
	for _, x := range rows {
		if x.ID > maxID {
			maxID = x.ID
		}
	}
	row := sshProviderRow{
		ID:           maxID + 1,
		Name:         strings.TrimSpace(req.Name),
		Host:         strings.TrimSpace(req.Host),
		Port:         req.Port,
		User:         strings.TrimSpace(req.User),
		CredentialID: credID,
		CreatedAt:    time.Now().UTC().Format(time.RFC3339),
		Status:       "stopped",
	}
	if row.Name == "" {
		row.Name = row.Host
	}
	rows = append(rows, row)
	saveErr := s.saveSSHProviders(rows)
	s.sshProvidersMu.Unlock()
	if saveErr != nil {
		writeErr(w, 500, saveErr.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"provider": row})
}

func (s *Server) deleteSSHProvider(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if id <= 0 {
		writeErr(w, 400, "id 非法")
		return
	}
	var removed sshProviderRow
	socksAddr := ""
	if s.egress != nil {
		if addr, _, ok := s.egress.Status(id); ok {
			socksAddr = addr
		}
		s.egress.Stop(id)
	}
	s.sshProvidersMu.Lock()
	rows := s.loadSSHProviders()
	out := make([]sshProviderRow, 0, len(rows))
	found := false
	for _, x := range rows {
		if x.ID == id {
			found = true
			removed = x
			continue
		}
		out = append(out, x)
	}
	if !found {
		s.sshProvidersMu.Unlock()
		writeErr(w, 404, "跳板不存在")
		return
	}
	saveErr := s.saveSSHProviders(out)
	s.sshProvidersMu.Unlock()
	if saveErr != nil {
		writeErr(w, 500, saveErr.Error())
		return
	}
	if removed.CredentialID > 0 && s.vault != nil {
		_ = s.vault.Delete(r.Context(), removed.CredentialID, "admin")
	}
	poolName := fmt.Sprintf("ssh-jump-%d", id)
	_, _ = s.removeManagedPoolProxy(poolName, socksAddr)
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) sshProviderAuth(ctx context.Context, credID int64) (egress.Auth, error) {
	if s.vault == nil {
		return egress.Auth{}, errors.New("凭据保险库未初始化")
	}
	it, err := s.vault.Get(ctx, credID, -1)
	if err != nil {
		return egress.Auth{}, err
	}
	if it == nil {
		return egress.Auth{}, errProviderCredMissing
	}
	s.vault.Touch(ctx, credID, 0, 0, "ssh_jump")
	if it.Kind == "password" {
		return egress.Auth{Password: it.Secret}, nil
	}
	return egress.Auth{PrivateKey: it.Secret}, nil
}

func (s *Server) startSSHProvider(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if id <= 0 || s.egress == nil {
		writeErr(w, 400, "id 非法或 SSH 跳板未初始化")
		return
	}
	var row *sshProviderRow
	rows := s.loadSSHProviders()
	for i := range rows {
		if rows[i].ID == id {
			row = &rows[i]
			break
		}
	}
	if row == nil {
		writeErr(w, 404, "跳板不存在")
		return
	}
	auth, err := s.sshProviderAuth(r.Context(), row.CredentialID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	addr, err := s.egress.Start(r.Context(), egress.Provider{
		ID: row.ID, Name: row.Name, Host: row.Host, Port: row.Port, User: row.User,
	}, auth)
	if err != nil {
		writeErr(w, 500, "启动跳板失败: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "socks_addr": addr})
}

func (s *Server) stopSSHProvider(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if id <= 0 || s.egress == nil {
		writeErr(w, 400, "id 非法")
		return
	}
	socksAddr := ""
	if addr, _, ok := s.egress.Status(id); ok {
		socksAddr = addr
	}
	stopped := s.egress.Stop(id)
	_, _ = s.removeManagedPoolProxy(fmt.Sprintf("ssh-jump-%d", id), socksAddr)
	writeJSON(w, 200, map[string]any{"stopped": stopped})
}

func (s *Server) useSSHProvider(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if id <= 0 || s.egress == nil {
		writeErr(w, 400, "id 非法")
		return
	}
	addr, _, ok := s.egress.Status(id)
	if !ok {
		writeErr(w, 400, "跳板尚未启动，请先启动再接入代理池")
		return
	}
	label := fmt.Sprintf("ssh-jump-%d", id)
	remark := "SSH 跳板 SOCKS5 出口"
	for _, row := range s.loadSSHProviders() {
		if row.ID == id {
			remark = fmt.Sprintf("SSH 跳板: %s (%s@%s:%d)", row.Name, row.User, row.Host, row.Port)
			break
		}
	}
	if _, err := s.upsertManagedPoolProxy(label, addr, remark, true); err != nil {
		writeErr(w, 500, "接入代理池失败: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "socks_addr": addr})
}
