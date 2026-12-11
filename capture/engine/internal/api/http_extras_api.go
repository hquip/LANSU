package api

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"lansu/captureengine/internal/decode"
	"lansu/captureengine/internal/model"
	"lansu/captureengine/internal/store"
)

func (s *Server) updateHTTPMeta(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad tx id")
		return
	}
	var req struct {
		Color string `json:"color"`
		Note  string `json:"note"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32768)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json")
		return
	}
	allowed := map[string]bool{"": true, "red": true, "orange": true, "yellow": true, "green": true, "blue": true, "purple": true}
	c := strings.ToLower(strings.TrimSpace(req.Color))
	if !allowed[c] {
		writeErr(w, http.StatusBadRequest, "unsupported color")
		return
	}
	tx, ok, err := s.st.UpdateHTTPMeta(id, c, req.Note)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeErr(w, http.StatusNotFound, "transaction not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "tx": summarizeHTTP(tx)})
}

func (s *Server) deleteExcludedHistory(w http.ResponseWriter, r *http.Request) {
	var rules []store.HostRule
	if s.proxy != nil {
		_, exc := s.proxy.Scope().Snapshot()
		for _, rule := range exc {
			if !rule.Enabled || (strings.TrimSpace(rule.Host) == "" && strings.TrimSpace(rule.Prefix) == "") {
				continue
			}
			rules = append(rules, store.HostRule{Host: rule.Host, Prefix: rule.Prefix, Subtree: rule.Subtree})
		}
	}
	incNoise := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("include_noise")))
	if incNoise == "1" || incNoise == "true" {
		rules = append(rules, store.DefaultNoiseRules()...)
	}
	if len(rules) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": 0})
		return
	}
	deleted, err := s.st.DeleteHTTPMatching(store.HTTPFilter{IncludeRules: rules})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": deleted})
}

func (s *Server) deleteFilteredHistory(w http.ResponseWriter, r *http.Request) {
	f := s.httpFilterFromRequest(r)
	expr := strings.TrimSpace(r.URL.Query().Get("filter"))
	regexMode := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("regex")))
	useRegex := (regexMode == "1" || regexMode == "true") && f.Query != ""
	if f.Scheme == "" && f.Host == "" && f.Method == "" && f.MIME == "" && f.Status == "" && f.Query == "" && f.Scope == "" && !f.HideStatic && !f.HasParams && f.Color == "" && expr == "" {
		writeErr(w, http.StatusBadRequest, "至少提供一个主动筛选条件（如协议/方法/状态/关键词/表达式/Scope/标记），整库清空请用「清空历史」")
		return
	}
	if expr == "" && !useRegex {
		deleted, err := s.st.DeleteHTTPMatching(f)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": deleted})
		return
	}
	var compiledExpr *decode.Filter
	if expr != "" {
		cf, err := decode.CompileFilter(expr)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "bad filter: "+err.Error())
			return
		}
		compiledExpr = cf
	}
	var compiledRegex *regexp.Regexp
	query := store.HTTPQuery{Filter: f, Limit: 0, Offset: 0, Summary: true}
	if useRegex {
		re, err := regexp.Compile("(?i)" + f.Query)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "bad regex: "+err.Error())
			return
		}
		compiledRegex = re
		query.Filter.Query = ""
		query.Summary = false
	}
	txs, _, disk, err := s.st.QueryHTTPPage(query)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !disk {
		txs = s.st.FilterHTTPTx(query.Filter)
	}
	if compiledExpr != nil {
		out := txs[:0]
		for _, tx := range txs {
			if compiledExpr.Match(decode.FilterFields{Host: tx.Host, Method: tx.Method, URL: tx.URL, MIME: tx.MIME, Scheme: tx.Scheme, Status: tx.Status}) {
				out = append(out, tx)
			}
		}
		txs = out
	}
	if compiledRegex != nil {
		out := txs[:0]
		for _, tx := range txs {
			if compiledRegex.MatchString(tx.URL) || compiledRegex.MatchString(tx.Host) || compiledRegex.MatchString(tx.Path) || compiledRegex.MatchString(tx.Method) || compiledRegex.MatchString(tx.MIME) || compiledRegex.MatchString(tx.Note) || compiledRegex.MatchString(tx.ReqRaw) || compiledRegex.MatchString(tx.RespRaw) {
				out = append(out, tx)
			}
		}
		txs = out
	}
	if len(txs) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": 0})
		return
	}
	ids := make([]int64, 0, len(txs))
	for _, tx := range txs {
		ids = append(ids, int64(tx.ID))
	}
	deleted, err := s.st.DeleteHTTPByIDs(ids)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": deleted})
}

func (s *Server) listHTTPHosts(w http.ResponseWriter, r *http.Request) {
	var rules []store.HostRule
	hide := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("hide_excluded")))
	if (hide == "1" || hide == "true") && s.proxy != nil {
		_, exc := s.proxy.Scope().Snapshot()
		for _, rule := range exc {
			if rule.Enabled {
				rules = append(rules, store.HostRule{Host: rule.Host, Prefix: rule.Prefix, Subtree: rule.Subtree})
			}
		}
	}
	hideNoise := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("hide_noise")))
	if hideNoise == "1" || hideNoise == "true" {
		rules = append(rules, store.DefaultNoiseRules()...)
	}
	hosts, err := s.st.ListHTTPHosts(rules)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if hosts == nil {
		hosts = []store.HostSummary{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"hosts": hosts, "count": len(hosts)})
}

type harImportDoc struct {
	Log struct {
		Entries []struct {
			StartedDateTime string `json:"startedDateTime"`
			Request         struct {
				Method      string `json:"method"`
				URL         string `json:"url"`
				HTTPVersion string `json:"httpVersion"`
				Headers     []struct {
					Name  string `json:"name"`
					Value string `json:"value"`
				} `json:"headers"`
				PostData *struct {
					MimeType string `json:"mimeType"`
					Text     string `json:"text"`
				} `json:"postData"`
			} `json:"request"`
			Response struct {
				Status      int    `json:"status"`
				StatusText  string `json:"statusText"`
				HTTPVersion string `json:"httpVersion"`
				Headers     []struct {
					Name  string `json:"name"`
					Value string `json:"value"`
				} `json:"headers"`
				Content struct {
					Size     int    `json:"size"`
					MimeType string `json:"mimeType"`
					Text     string `json:"text"`
					Encoding string `json:"encoding"`
				} `json:"content"`
			} `json:"response"`
		} `json:"entries"`
	} `json:"log"`
}

func (s *Server) importHTTPHar(w http.ResponseWriter, r *http.Request) {
	const maxHARImportBytes = 128 << 20
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxHARImportBytes))
	if err != nil {
		writeErr(w, http.StatusRequestEntityTooLarge, "HAR 文件读取失败或超过 128 MB 上限: "+err.Error())
		return
	}
	var doc harImportDoc
	if err := json.Unmarshal(body, &doc); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid har json: "+err.Error())
		return
	}
	imported := 0
	for _, e := range doc.Log.Entries {
		u, err := url.Parse(strings.TrimSpace(e.Request.URL))
		if err != nil || u.Host == "" {
			continue
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "https" {
			scheme = "https"
		}
		method := strings.ToUpper(strings.TrimSpace(e.Request.Method))
		if method == "" {
			method = "GET"
		}
		path := u.RequestURI()
		if path == "" {
			path = "/"
		}
		proto := strings.TrimSpace(e.Request.HTTPVersion)
		if proto == "" {
			proto = "HTTP/1.1"
		}
		reqHdr := map[string]string{}
		var reqRaw strings.Builder
		reqRaw.WriteString(method + " " + path + " " + proto + "\r\n")
		hasHost := false
		for _, h := range e.Request.Headers {
			if strings.HasPrefix(h.Name, ":") || h.Name == "" {
				continue
			}
			if strings.EqualFold(h.Name, "host") {
				hasHost = true
			}
			reqHdr[h.Name] = h.Value
			reqRaw.WriteString(h.Name + ": " + h.Value + "\r\n")
		}
		if !hasHost {
			reqHdr["Host"] = u.Host
			reqRaw.WriteString("Host: " + u.Host + "\r\n")
		}
		reqBody := ""
		if e.Request.PostData != nil {
			reqBody = e.Request.PostData.Text
		}
		reqRaw.WriteString("\r\n" + reqBody)

		respProto := strings.TrimSpace(e.Response.HTTPVersion)
		if respProto == "" {
			respProto = "HTTP/1.1"
		}
		respBody := e.Response.Content.Text
		if strings.EqualFold(e.Response.Content.Encoding, "base64") && respBody != "" {
			if dec, err := base64.StdEncoding.DecodeString(respBody); err == nil {
				respBody = string(dec)
			}
		}
		respHdr := map[string]string{}
		var respRaw strings.Builder
		statusText := e.Response.StatusText
		if statusText == "" {
			statusText = http.StatusText(e.Response.Status)
		}
		respRaw.WriteString(fmt.Sprintf("%s %d %s\r\n", respProto, e.Response.Status, statusText))
		for _, h := range e.Response.Headers {
			if strings.HasPrefix(h.Name, ":") || h.Name == "" {
				continue
			}
			// HAR content.text is already decoded plaintext; drop stale
			// compression/framing headers so imported responses remain valid.
			if strings.EqualFold(h.Name, "content-encoding") ||
				strings.EqualFold(h.Name, "transfer-encoding") ||
				strings.EqualFold(h.Name, "content-length") {
				continue
			}
			respHdr[h.Name] = h.Value
			respRaw.WriteString(h.Name + ": " + h.Value + "\r\n")
		}
		if len(respBody) > 0 {
			cl := strconv.Itoa(len(respBody))
			respHdr["Content-Length"] = cl
			respRaw.WriteString("Content-Length: " + cl + "\r\n")
		}
		respRaw.WriteString("\r\n" + respBody)
		ts := time.Now()
		if parsed, err := time.Parse(time.RFC3339Nano, e.StartedDateTime); err == nil {
			ts = parsed
		}
		respLen := e.Response.Content.Size
		if respLen == 0 {
			respLen = len(respBody)
		}
		inScope := true
		if s.proxy != nil {
			inScope = s.proxy.Scope().InScope(scheme, u.Host, u.Path)
		}
		s.st.AddHTTPTx(&model.HTTPTx{
			TS:          ts,
			LastSeen:    ts,
			Scheme:      scheme,
			Method:      method,
			Host:        u.Host,
			Path:        path,
			URL:         scheme + "://" + u.Host + path,
			Status:      e.Response.Status,
			RespLen:     respLen,
			Proto:       respProto,
			MIME:        e.Response.Content.MimeType,
			ReqHdr:      reqHdr,
			RespHdr:     respHdr,
			ReqRaw:      reqRaw.String(),
			RespRaw:     respRaw.String(),
			Decrypted:   scheme == "https",
			CaptureMode: "har-import",
			InScope:     inScope,
			OutOfScope:  !inScope,
		})
		imported++
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "imported": imported})
}

type compareReplayReq struct {
	IDs            []uint64          `json:"ids"`
	ReplaceHeaders map[string]string `json:"replace_headers"`
	RemoveHeaders  []string          `json:"remove_headers"`
	Follow         bool              `json:"follow"`
}

type compareReplayItem struct {
	ID         uint64 `json:"id"`
	Method     string `json:"method"`
	Host       string `json:"host"`
	Path       string `json:"path"`
	OrigStatus int    `json:"orig_status"`
	OrigLen    int    `json:"orig_len"`
	NewStatus  int    `json:"new_status"`
	NewLen     int    `json:"new_len"`
	LenDiff    int    `json:"len_diff"`
	Verdict    string `json:"verdict"` // same | diff | error
	Millis     int64  `json:"millis"`
	NewRespRaw string `json:"new_resp_raw,omitempty"`
	Error      string `json:"error,omitempty"`
}

func (s *Server) compareReplay(w http.ResponseWriter, r *http.Request) {
	if s.proxy == nil {
		writeErr(w, http.StatusNotImplemented, "proxy not available")
		return
	}
	var req compareReplayReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json")
		return
	}
	if len(req.IDs) == 0 {
		writeErr(w, http.StatusBadRequest, "ids required")
		return
	}
	if len(req.IDs) > 40 {
		req.IDs = req.IDs[:40]
	}
	results := make([]compareReplayItem, 0, len(req.IDs))
	for _, id := range req.IDs {
		tx, ok := s.st.GetHTTPTx(id)
		if !ok || tx == nil {
			results = append(results, compareReplayItem{ID: id, Verdict: "error", Error: "not found"})
			continue
		}
		raw := rewriteRawHeaders(tx.ReqRaw, req.ReplaceHeaders, req.RemoveHeaders)
		res := s.proxy.SendRawTLSContext(r.Context(), tx.Scheme, tx.Host, raw, req.Follow, nil)
		item := compareReplayItem{
			ID:         tx.ID,
			Method:     tx.Method,
			Host:       tx.Host,
			Path:       tx.Path,
			OrigStatus: tx.Status,
			OrigLen:    tx.RespLen,
			NewStatus:  res.Status,
			NewLen:     res.RespLen,
			LenDiff:    res.RespLen - tx.RespLen,
			Millis:     res.Millis,
			NewRespRaw: res.RespRaw,
			Error:      res.Error,
		}
		if res.Error != "" {
			item.Verdict = "error"
		} else if res.Status == tx.Status && absInt(item.LenDiff) <= max(32, tx.RespLen/20) {
			item.Verdict = "same"
		} else {
			item.Verdict = "diff"
		}
		results = append(results, item)
	}
	writeJSON(w, http.StatusOK, map[string]any{"count": len(results), "results": results})
}

func rewriteRawHeaders(raw string, replace map[string]string, remove []string) string {
	sep := "\r\n\r\n"
	idx := strings.Index(raw, sep)
	lineSep := "\r\n"
	if idx < 0 {
		sep = "\n\n"
		idx = strings.Index(raw, sep)
		lineSep = "\n"
	}
	var head, body string
	if idx >= 0 {
		head = raw[:idx]
		body = raw[idx+len(sep):]
	} else {
		head = raw
	}
	lines := strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n")
	if len(lines) == 0 {
		return raw
	}
	rmSet := map[string]bool{}
	for _, k := range remove {
		if t := strings.ToLower(strings.TrimSpace(k)); t != "" {
			rmSet[t] = true
		}
	}
	repLower := map[string]string{}
	repOrigKey := map[string]string{}
	for k, v := range replace {
		if t := strings.ToLower(strings.TrimSpace(k)); t != "" {
			repLower[t] = v
			repOrigKey[t] = strings.TrimSpace(k)
		}
	}
	used := map[string]bool{}
	out := []string{lines[0]}
	for _, ln := range lines[1:] {
		if strings.TrimSpace(ln) == "" {
			continue
		}
		k, _, ok := strings.Cut(ln, ":")
		if !ok {
			out = append(out, ln)
			continue
		}
		kl := strings.ToLower(strings.TrimSpace(k))
		if rmSet[kl] {
			continue
		}
		if nv, exists := repLower[kl]; exists {
			out = append(out, repOrigKey[kl]+": "+nv)
			used[kl] = true
			continue
		}
		out = append(out, ln)
	}
	for kl, nv := range repLower {
		if !used[kl] {
			out = append(out, repOrigKey[kl]+": "+nv)
		}
	}
	return strings.Join(out, lineSep) + lineSep + lineSep + body
}

func absInt(x int) int {
	if x < 0 {
		return -x
	}
	return x
}
