package server

import (
	"context"
	"log"
	"os"
	"strconv"
	"strings"
	"time"
)

const llmRecordRetentionEnv = "LANSU_LLM_RECORD_RETENTION_DAYS"

func (s *Server) startLLMRecordRetention() {
	value := strings.TrimSpace(os.Getenv(llmRecordRetentionEnv))
	if value == "" || value == "0" {
		return
	}
	days, err := strconv.Atoi(value)
	if err != nil || days < 1 || days > 3650 {
		log.Printf("[llmrec] %s must be 0 or an integer from 1 to 3650", llmRecordRetentionEnv)
		return
	}
	go s.runLLMRecordRetention(days)
}

func (s *Server) runLLMRecordRetention(days int) {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for s.ctx.Err() == nil {
		s.pruneExpiredLLMRecords(days)
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *Server) pruneExpiredLLMRecords(days int) {
	const batchSize = 500
	ctx, cancel := context.WithTimeout(s.ctx, 10*time.Second)
	defer cancel()
	cutoff := time.Now().UTC().AddDate(0, 0, -days)
	for range 20 {
		count, err := s.m.pg.PruneLLMRecords(ctx, cutoff, batchSize)
		if err != nil {
			if s.ctx.Err() == nil {
				log.Printf("[llmrec] retention cleanup: %v", err)
			}
			return
		}
		if count < batchSize {
			return
		}
	}
}
