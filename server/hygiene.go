package server

import (
	"compress/gzip"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"xbai/transcript"
)

// hardenSkillDirPermissions removes unsafe group/world-writable bits (0o022)
// from skill directories and files on Unix hosts without modifying symlinks.
func (s *Server) hardenSkillDirPermissions() {
	if s == nil || strings.TrimSpace(s.skillDir) == "" || runtime.GOOS == "windows" {
		return
	}
	dirsFixed, filesFixed := hardenSkillTree(s.skillDir)
	if dirsFixed > 0 || filesFixed > 0 {
		log.Printf("[hygiene] hardened skill permissions under %s (%d dirs, %d files)", s.skillDir, dirsFixed, filesFixed)
	}
}

func hardenSkillTree(root string) (dirsFixed, filesFixed int) {
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		info, statErr := d.Info()
		if statErr != nil {
			return nil
		}
		perm := info.Mode().Perm()
		if perm&0o002 == 0 {
			return nil
		}
		if d.IsDir() {
			target := (perm &^ 0o022) | 0o755
			if target > 0o755 {
				target = 0o755
			}
			if os.Chmod(path, target) == nil {
				dirsFixed++
			}
			return nil
		}
		if info.Mode().IsRegular() {
			target := perm &^ 0o022
			if os.Chmod(path, target) == nil {
				filesFixed++
			}
		}
		return nil
	})
	return dirsFixed, filesFixed
}

const (
	transcriptCompressMinBytes  = 512 * 1024 // 512 KiB
	transcriptCompressIdleAge   = 2 * time.Hour
	transcriptRetentionTTL      = 14 * 24 * time.Hour
	transcriptRetentionMaxBytes = int64(512) << 20 // 512 MiB
)

func (s *Server) startTranscriptMaintenanceLoop() {
	if s == nil || s.m == nil || strings.TrimSpace(s.m.dir) == "" {
		return
	}
	go func() {
		// Brief startup delay so active tasks settle before maintenance scans.
		select {
		case <-s.ctx.Done():
			return
		case <-time.After(10 * time.Second):
		}
		s.runTranscriptMaintenanceOnce()
		ticker := time.NewTicker(6 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-s.ctx.Done():
				return
			case <-ticker.C:
				s.runTranscriptMaintenanceOnce()
			}
		}
	}()
}

func (s *Server) runTranscriptMaintenanceOnce() {
	if s == nil || s.m == nil || strings.TrimSpace(s.m.dir) == "" {
		return
	}
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[hygiene] panic recovered in transcript maintenance: %v", r)
		}
	}()
	dir := filepath.Join(s.m.dir, "transcripts")
	compressed, savedBytes := compressArchivedTranscripts(dir, transcriptCompressMinBytes, transcriptCompressIdleAge)
	if compressed > 0 {
		log.Printf("[hygiene] compressed %d archived transcript files under %s (saved %.1f MiB)",
			compressed, dir, float64(savedBytes)/(1024*1024))
	}
	store := transcript.NewConversationStore(dir)
	pruned, err := store.Prune(transcript.RetentionPolicy{
		TTL:      transcriptRetentionTTL,
		MaxBytes: transcriptRetentionMaxBytes,
	}, true)
	if err != nil {
		log.Printf("[hygiene] transcript retention prune failed: %v", err)
		return
	}
	if len(pruned) > 0 {
		var totalBytes int64
		for _, r := range pruned {
			totalBytes += r.Bytes
		}
		log.Printf("[hygiene] pruned %d expired completed transcripts (reclaimed %.1f MiB)",
			len(pruned), float64(totalBytes)/(1024*1024))
	}
}

// isImmutableArchivedTranscript identifies transcript files that are never
// appended to again after creation/rotation: handover snapshots and rotated
// .part-NNNNNN segments.
func isImmutableArchivedTranscript(name string) bool {
	if !strings.HasSuffix(name, ".jsonl") {
		return false
	}
	if strings.HasPrefix(name, "handover-") {
		return true
	}
	return strings.HasPrefix(name, "session-") && strings.Contains(name, ".part-")
}

func compressArchivedTranscripts(dir string, minBytes int64, minIdle time.Duration) (count int, savedBytes int64) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, 0
	}
	now := time.Now()
	for _, entry := range entries {
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		name := entry.Name()
		if !isImmutableArchivedTranscript(name) {
			continue
		}
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if info.Size() < minBytes || now.Sub(info.ModTime()) < minIdle {
			continue
		}
		srcPath := filepath.Join(dir, name)
		dstPath := srcPath + ".gz"
		if _, err := os.Stat(dstPath); err == nil {
			continue // already compressed
		}
		gzSize, err := gzipFileAtomic(srcPath, dstPath, info.ModTime())
		if err != nil {
			log.Printf("[hygiene] compress %s failed: %v", name, err)
			continue
		}
		if err := os.Remove(srcPath); err != nil {
			log.Printf("[hygiene] remove compressed source %s failed: %v", name, err)
			continue
		}
		count++
		if info.Size() > gzSize {
			savedBytes += info.Size() - gzSize
		}
	}
	return count, savedBytes
}

func gzipFileAtomic(srcPath, dstPath string, mtime time.Time) (int64, error) {
	in, err := os.Open(srcPath)
	if err != nil {
		return 0, err
	}
	defer in.Close()

	tmp, err := os.CreateTemp(filepath.Dir(dstPath), ".gz-*")
	if err != nil {
		return 0, err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	_ = tmp.Chmod(0o600)

	gz := gzip.NewWriter(tmp)
	if _, err := io.Copy(gz, in); err != nil {
		_ = gz.Close()
		_ = tmp.Close()
		return 0, err
	}
	if err := gz.Close(); err != nil {
		_ = tmp.Close()
		return 0, err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return 0, err
	}
	stat, err := tmp.Stat()
	if err != nil {
		_ = tmp.Close()
		return 0, err
	}
	if err := tmp.Close(); err != nil {
		return 0, err
	}
	_ = os.Chtimes(tmpName, mtime, mtime)
	if err := os.Rename(tmpName, dstPath); err != nil {
		return 0, err
	}
	cleanup = false
	return stat.Size(), nil
}
