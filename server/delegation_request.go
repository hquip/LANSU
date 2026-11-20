package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"lansu/db"
)

type delegationRequestKey struct{}

func withDelegationRequest(ctx context.Context, key string, value any) (context.Context, error) {
	if len(key) > 120 {
		return ctx, fmt.Errorf("request_key 最多120字节")
	}
	body, err := json.Marshal(value)
	if err != nil {
		return ctx, err
	}
	sum := sha256.Sum256(body)
	fingerprint := hex.EncodeToString(sum[:])
	if key == "" {
		key = "auto:" + fingerprint
	}
	return context.WithValue(ctx, delegationRequestKey{}, db.DelegationRequest{Key: key, Fingerprint: fingerprint}), nil
}

func (s *Server) ordinaryDelegationRequest(ctx context.Context, key, role, executor, instruction string, inputs, outputs []string) (context.Context, error) {
	caller, frame, err := s.delegationCaller(ctx)
	if err != nil {
		return ctx, err
	}
	parentDir := filepath.Join(s.m.dir, "sessions", s.convBusyKey(caller.ID))
	files := []map[string]string{}
	for _, name := range inputs {
		rel, err := delegationLocalPath(parentDir, name)
		if err != nil {
			return ctx, err
		}
		root, err := os.OpenRoot(parentDir)
		if err != nil {
			return ctx, err
		}
		file, err := root.Open(rel)
		root.Close()
		if err != nil {
			return ctx, err
		}
		info, err := file.Stat()
		if err != nil || !info.Mode().IsRegular() || info.Size() > 5<<20 {
			file.Close()
			return ctx, fmt.Errorf("委派输入仅支持至多5 MiB普通文件")
		}
		hash := sha256.New()
		_, err = io.Copy(hash, io.LimitReader(file, (5<<20)+1))
		file.Close()
		if err != nil {
			return ctx, err
		}
		files = append(files, map[string]string{"path": rel, "sha256": hex.EncodeToString(hash.Sum(nil))})
	}
	// Default replay protection is per user turn. An explicit key also survives
	// transport retries in a later turn; content conflicts are rejected by DB.
	var turn any = frame.RunID
	if key != "" {
		turn = nil
	}
	return withDelegationRequest(ctx, key, map[string]any{"turn": turn, "role": role, "executor": executor, "instruction": instruction, "inputs": files, "outputs": outputs})
}
