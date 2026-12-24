//go:build !unix

package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

type jobDaemonRequest struct {
	Action      string   `json:"action"`
	Command     string   `json:"command,omitempty"`
	Dir         string   `json:"dir,omitempty"`
	Env         []string `json:"env,omitempty"`
	Interactive bool     `json:"interactive,omitempty"`
	ID          string   `json:"id,omitempty"`
	Text        string   `json:"text,omitempty"`
	TimeoutMS   int      `json:"timeout_ms,omitempty"`
	MemoryMB    int      `json:"memory_mb,omitempty"`
}

func jobDaemonAvailable() bool { return false }

func runKeepaliveDaemon() {
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	<-sigCh
}

func callJobDaemon(_ context.Context, _ jobDaemonRequest) (string, error) {
	return "", fmt.Errorf("background/interactive sandbox jobs require a Linux persistent Docker container")
}
