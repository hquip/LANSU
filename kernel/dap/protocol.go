// Package dap implements a native Debug Adapter Protocol (DAP) client and
// session manager for programmatic white-box and binary debugging (dlv dap,
// debugpy, lldb-dap, gdb --interpreter=dap, and custom adapters).
package dap

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

const (
	maxDAPMessageBytes    = 8 << 20
	maxDAPHeaderBytes     = 32 << 10
	maxDAPHeaderLines     = 64
	maxDAPHeaderLineBytes = 8 << 10
)

// Message represents a Debug Adapter Protocol base message (request, response, or event).
type Message struct {
	Seq        int            `json:"seq"`
	Type       string         `json:"type"`
	Command    string         `json:"command,omitempty"`
	Arguments  map[string]any `json:"arguments,omitempty"`
	RequestSeq int            `json:"request_seq,omitempty"`
	Success    bool           `json:"success,omitempty"`
	Message    string         `json:"message,omitempty"`
	Event      string         `json:"event,omitempty"`
	Body       map[string]any `json:"body,omitempty"`
}

// WriteMessage writes one Content-Length framed DAP JSON message to w.
func WriteMessage(w io.Writer, msg Message) error {
	payload, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	if len(payload) > maxDAPMessageBytes {
		return fmt.Errorf("outbound dap message exceeds maximum %d bytes", maxDAPMessageBytes)
	}
	_, err = fmt.Fprintf(w, "Content-Length: %d\r\n\r\n%s", len(payload), payload)
	return err
}

// ReadMessage reads one Content-Length framed DAP JSON message from r.
func ReadMessage(r *bufio.Reader) (Message, error) {
	length := -1
	headerBytes := 0
	headerLines := 0
	for {
		line, n, err := readHeaderLine(r)
		if err != nil {
			return Message{}, err
		}
		headerLines++
		headerBytes += n
		if headerLines > maxDAPHeaderLines {
			return Message{}, fmt.Errorf("dap header exceeds maximum %d lines", maxDAPHeaderLines)
		}
		if headerBytes > maxDAPHeaderBytes {
			return Message{}, fmt.Errorf("dap header exceeds maximum %d bytes", maxDAPHeaderBytes)
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) == 2 && strings.EqualFold(strings.TrimSpace(parts[0]), "Content-Length") {
			if length >= 0 {
				return Message{}, errors.New("dap message contains duplicate Content-Length headers")
			}
			val, err := strconv.Atoi(strings.TrimSpace(parts[1]))
			if err != nil {
				return Message{}, fmt.Errorf("invalid dap Content-Length: %w", err)
			}
			if val < 0 || val > maxDAPMessageBytes {
				return Message{}, fmt.Errorf("dap Content-Length %d out of bounds", val)
			}
			length = val
		}
	}
	if length < 0 {
		return Message{}, errors.New("dap message missing Content-Length")
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(r, body); err != nil {
		return Message{}, err
	}
	var msg Message
	if err := json.Unmarshal(body, &msg); err != nil {
		return Message{}, fmt.Errorf("decode dap message: %w", err)
	}
	return msg, nil
}

func readHeaderLine(r *bufio.Reader) (string, int, error) {
	if r == nil {
		return "", 0, errors.New("nil dap reader")
	}
	line := make([]byte, 0, min(maxDAPHeaderLineBytes, r.Size()))
	for {
		frag, err := r.ReadSlice('\n')
		if len(line)+len(frag) > maxDAPHeaderLineBytes {
			return "", len(line) + len(frag), fmt.Errorf("dap header line exceeds maximum %d bytes", maxDAPHeaderLineBytes)
		}
		line = append(line, frag...)
		switch {
		case err == nil:
			return string(line), len(line), nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		default:
			return "", len(line), err
		}
	}
}
