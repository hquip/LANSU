package mobile

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"lansu/mobileengine/embedded"
	"os"
	"os/exec"
)

type workerReply struct {
	Progress *Progress       `json:"progress,omitempty"`
	Result   embedded.Result `json:"result"`
	Error    string          `json:"error,omitempty"`
}

// RunWorker uses the compiled engine only: no database, HTTP server or task runner.
func RunWorker(ctx context.Context, input io.Reader, output io.Writer) error {
	var req embedded.Request
	decoder := json.NewDecoder(io.LimitReader(input, 65537))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		return errors.New("invalid Android analysis request")
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		return errors.New("expected one Android analysis request")
	}
	if err := validateInput(req.Path); err != nil {
		return json.NewEncoder(output).Encode(workerReply{Error: err.Error()})
	}
	result, err := embedded.Execute(ctx, req, func(p embedded.Progress) {
		json.NewEncoder(output).Encode(workerReply{Progress: &Progress{Phase: "exporting", Done: p.Done, Total: p.Total}})
	})
	reply := workerReply{Result: result}
	if err != nil {
		reply.Error = err.Error()
	}
	return json.NewEncoder(output).Encode(reply)
}

type boundedBuffer struct {
	bytes.Buffer
	limit int
}

var nativeSlots = make(chan struct{}, 2)

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if len(p) > b.limit-b.Len() {
		return 0, errors.New("Android analysis response exceeds limit")
	}
	return b.Buffer.Write(p)
}

// ExecuteNative starts this same executable, keeping the embedded parser's
// lifetime bounded even while it is inside a non-interruptible decompiler stage.
func ExecuteNative(ctx context.Context, req embedded.Request) (embedded.Result, error) {
	var zero embedded.Result
	select {
	case nativeSlots <- struct{}{}:
		defer func() { <-nativeSlots }()
	case <-ctx.Done():
		return zero, ctx.Err()
	}
	executable, err := os.Executable()
	if err != nil {
		return zero, err
	}
	input, err := json.Marshal(req)
	if err != nil {
		return zero, err
	}
	command := exec.CommandContext(ctx, executable, "-android-analyze")
	hideWindow(command)
	command.Stdin = bytes.NewReader(input)
	command.Env = append(os.Environ(), "GOMEMLIMIT=768MiB")
	stdout, err := command.StdoutPipe()
	if err != nil {
		return zero, err
	}
	command.Stderr = &boundedBuffer{limit: 8192}
	if err = command.Start(); err != nil {
		return zero, err
	}
	release, err := constrainMemory(command)
	if err != nil {
		command.Process.Kill()
		command.Wait()
		return zero, err
	}
	defer release()
	var reply workerReply
	decoder := json.NewDecoder(io.LimitReader(stdout, 16<<20))
	for {
		var message workerReply
		err = decoder.Decode(&message)
		if err == io.EOF {
			break
		}
		if err != nil {
			command.Process.Kill()
			command.Wait()
			return zero, errors.New("invalid or oversized embedded worker response")
		}
		if message.Progress != nil {
			emitProgress(ctx, message.Progress.Phase, message.Progress.Done, message.Progress.Total)
		} else {
			reply = message
		}
	}
	if err = command.Wait(); err != nil {
		if ctx.Err() != nil {
			return zero, ctx.Err()
		}
		return zero, fmt.Errorf("embedded Android worker failed (resource limit or parser exit): %w", err)
	}
	if ctx.Err() != nil {
		return zero, ctx.Err()
	}
	if reply.Result.Action == "" && reply.Error == "" {
		return zero, errors.New("embedded worker returned no result")
	}
	if reply.Error != "" {
		return reply.Result, errors.New(reply.Error)
	}
	return reply.Result, nil
}
