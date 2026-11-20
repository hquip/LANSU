package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"lansu/apitest"
	"lansu/db"
	authstate "lansu/identity"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
)

func RunIdentityRequestBroker(ctx context.Context, dataDir string, input io.Reader, output io.Writer) error {
	taskID, err := strconv.ParseInt(os.Getenv("LANSU_APITEST_TASK_ID"), 10, 64)
	if err != nil || taskID <= 0 {
		return errors.New("owned task context required")
	}
	absolute, err := filepath.Abs(dataDir)
	if err != nil {
		return err
	}
	if !apitest.SamePath(os.Getenv("LANSU_APITEST_TASK_ROOT"), filepath.Join(absolute, "tasks", strconv.FormatInt(taskID, 10))) {
		return errors.New("identity task scope mismatch")
	}
	var request identityRequestInput
	decoder := json.NewDecoder(io.LimitReader(input, 32768))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&request) != nil {
		return errors.New("invalid identity request")
	}
	if request.Effect != "query" && request.Effect != "controlled-write" || request.Basis == "" {
		return errors.New("review request business effect before dispatch")
	}
	if request.Effect == "controlled-write" && (request.TestObject == "" || request.Recovery == "") {
		return errors.New("controlled write requires owned test object and recovery")
	}
	dsn, _, err := db.DSN()
	if err != nil {
		return errors.New("database configuration unavailable")
	}
	database, err := db.Open(dsn)
	if err != nil {
		return errors.New("database unavailable")
	}
	defer database.Close()
	task, err := database.GetTask(taskID)
	if err != nil || task == nil || task.Paused || db.IsTerminal(task.Status) {
		return errors.New("task is unavailable or not executable")
	}
	archive, err := database.GetTaskArchiveByTask(taskID)
	if err != nil || archive != nil && archive.State != db.ArchiveFailed {
		return errors.New("task is archived or archiving")
	}
	client := &http.Client{}
	if raw := os.Getenv("LANSU_IDENTITY_PROXY"); raw != "" {
		proxy, e := url.Parse(raw)
		if e != nil {
			return errors.New("identity proxy unavailable")
		}
		transport, e := buildProbeTransport(proxy, os.Getenv("LANSU_IDENTITY_CA"))
		if e != nil {
			return errors.New("identity transport unavailable")
		}
		client.Transport = transport
	}
	store := authstate.Store{DB: database, Directory: absolute, Client: client}
	result, err := store.Request(ctx, taskID, request.ProfileID, request.Method, request.URL, request.Headers, request.Body)
	if err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(result)
}
