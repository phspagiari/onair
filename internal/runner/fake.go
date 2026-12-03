package runner

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"sync"
	"time"
)

type FakeResponse struct {
	Stdout   []byte
	ExitCode int
	Err      error // for Stream: the error that stops it from starting

	// Stream only. StreamErr is what the stream's Close returns, like the exit status
	// of a process that ended on its own. Block makes Read wait, once Stdout is read,
	// until the context given to Stream is done, like a live `log stream`.
	StreamErr error
	Block     bool
}

// FakeCall records a fake command's start time and its optional context deadline.
type FakeCall struct {
	Key               string
	Started, Deadline time.Time
}

// Fake is a Runner for tests. A command with no entry in Responses fails with
// "unexpected command: <key>".
type Fake struct {
	Responses map[string]FakeResponse // keyed by Key(name, args...)
	Calls     []string                // every Key seen, in order; guarded by mu
	Stdin     map[string][]byte       // stdin captured by RunStdin, by Key

	mu       sync.Mutex
	open     int // streams started and not yet closed
	commands []FakeCall
}

// OpenStreams is the number of streams that were started and not yet closed.
func (f *Fake) OpenStreams() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.open
}

// CommandCalls returns a copy of the recorded commands in arrival order.
func (f *Fake) CommandCalls() []FakeCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]FakeCall(nil), f.commands...)
}

func (f *Fake) lookup(ctx context.Context, key string, stdin []byte, captureStdin bool) (FakeResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Calls = append(f.Calls, key)
	deadline, _ := ctx.Deadline()
	f.commands = append(f.commands, FakeCall{Key: key, Started: time.Now(), Deadline: deadline})
	if captureStdin {
		if f.Stdin == nil {
			f.Stdin = map[string][]byte{}
		}
		f.Stdin[key] = stdin
	}
	resp, ok := f.Responses[key]
	if !ok {
		return FakeResponse{}, fmt.Errorf("unexpected command: %s", key)
	}
	return resp, resp.Err
}

func (f *Fake) Run(ctx context.Context, name string, args ...string) (Result, error) {
	resp, err := f.lookup(ctx, Key(name, args...), nil, false)
	if err != nil {
		return Result{}, err
	}
	return Result{Stdout: resp.Stdout, ExitCode: resp.ExitCode}, nil
}

func (f *Fake) RunStdin(ctx context.Context, stdin []byte, name string, args ...string) (Result, error) {
	resp, err := f.lookup(ctx, Key(name, args...), stdin, true)
	if err != nil {
		return Result{}, err
	}
	return Result{Stdout: resp.Stdout, ExitCode: resp.ExitCode}, nil
}

func (f *Fake) Stream(ctx context.Context, name string, args ...string) (io.ReadCloser, error) {
	resp, err := f.lookup(ctx, Key(name, args...), nil, false)
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	f.open++
	f.mu.Unlock()
	return &fakeStream{f: f, r: bytes.NewReader(resp.Stdout), ctx: ctx, block: resp.Block, err: resp.StreamErr}, nil
}

type fakeStream struct {
	f     *Fake
	r     *bytes.Reader
	ctx   context.Context
	block bool
	err   error
	once  sync.Once
}

func (s *fakeStream) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	if err == io.EOF && s.block {
		<-s.ctx.Done()
	}
	return n, err
}

func (s *fakeStream) Close() error {
	s.once.Do(func() {
		s.f.mu.Lock()
		s.f.open--
		s.f.mu.Unlock()
	})
	return s.err
}
