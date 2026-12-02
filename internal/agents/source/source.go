// Package source holds the file seams a traffic-agent adapter reads through. It sits
// apart from package agents so an adapter can take these inputs without importing the
// registry that lists it.
package source

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/phspagiari/onair/internal/browser"
)

// ReadTail returns at most the last n bytes of a file.
type ReadTail func(path string, n int64) ([]byte, error)

// Inputs are everything an adapter may read. An adapter reads files only, through these
// two functions, at absolute paths it declares as constants; it never runs a command.
type Inputs struct {
	ReadFile browser.ReadFile
	ReadTail ReadTail
	Loc      *time.Location // the zone of local-time log timestamps; nil = time.Local
}

// Location is in.Loc, or time.Local when it is nil.
func (in Inputs) Location() *time.Location {
	if in.Loc == nil {
		return time.Local
	}
	return in.Loc
}

// WithDefaults fills a nil reader with one that fails, so an adapter never calls nil.
func (in Inputs) WithDefaults() Inputs {
	if in.ReadFile == nil {
		in.ReadFile = func(string) ([]byte, error) { return nil, errors.New("no file reader configured") }
	}
	if in.ReadTail == nil {
		in.ReadTail = func(string, int64) ([]byte, error) { return nil, errors.New("no tail reader configured") }
	}
	return in
}

// TailFile is the production ReadTail: it opens path and reads at most its last n bytes.
func TailFile(path string, n int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	return Tail(f, fi.Size(), n)
}

// Tail reads at most the last n bytes of r, whose size is size. It seeks first and reads
// through a limit, so no more than n bytes are ever read. When the tail starts inside
// the file, its first line is partial and is dropped.
func Tail(r io.ReadSeeker, size, n int64) ([]byte, error) {
	if n <= 0 || size <= 0 {
		return []byte{}, nil
	}
	off := max(size-n, 0)
	if _, err := r.Seek(off, io.SeekStart); err != nil {
		return nil, fmt.Errorf("seek: %w", err)
	}
	data, err := io.ReadAll(io.LimitReader(r, n))
	if err != nil {
		return nil, err
	}
	if off > 0 {
		data = DropPartialLine(data)
	}
	return data, nil
}

// DropPartialLine removes everything up to and including the first newline: the part
// of a line a tail cut in two. Without a newline nothing whole is left.
func DropPartialLine(data []byte) []byte {
	i := bytes.IndexByte(data, '\n')
	if i < 0 {
		return []byte{}
	}
	return data[i+1:]
}

// Bound keeps at most the last n bytes of data, dropping the partial first line when
// it cut anything: an adapter's guard against a ReadTail that returned more than asked.
func Bound(data []byte, n int64) []byte {
	if int64(len(data)) <= n {
		return data
	}
	return DropPartialLine(data[int64(len(data))-n:])
}
