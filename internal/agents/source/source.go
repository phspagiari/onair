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

// ReadAtMost returns a whole file of at most n bytes, and ErrTooLarge for a larger one.
type ReadAtMost func(path string, n int64) ([]byte, error)

// ErrTooLarge is a file longer than the bound its reader was given.
var ErrTooLarge = errors.New("file too large")

// Inputs are everything an adapter may read. An adapter reads files only, through
// ReadAtMost and ReadTail (both bounded in bytes), at absolute paths it declares as
// constants; it never runs a command.
type Inputs struct {
	ReadFile   browser.ReadFile // the unbounded reader; only the fallback for ReadAtMost
	ReadAtMost ReadAtMost       // nil = ReadFile, then the size check
	ReadTail   ReadTail
	Loc        *time.Location // the zone of local-time log timestamps; nil = time.Local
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
	if in.ReadAtMost == nil {
		read := in.ReadFile
		in.ReadAtMost = func(path string, n int64) ([]byte, error) {
			data, err := read(path)
			if err != nil {
				return nil, err
			}
			if int64(len(data)) > n {
				return nil, fmt.Errorf("%w (over %d bytes)", ErrTooLarge, n)
			}
			return data, nil
		}
	}
	if in.ReadTail == nil {
		in.ReadTail = func(string, int64) ([]byte, error) { return nil, errors.New("no tail reader configured") }
	}
	return in
}

// ReadFileAtMost is the production ReadAtMost: it reads at most n+1 bytes of path and
// fails with ErrTooLarge when there was more than n.
func ReadFileAtMost(path string, n int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readAtMost(f, n)
}

func readAtMost(r io.Reader, n int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, n+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > n {
		return nil, fmt.Errorf("%w (over %d bytes)", ErrTooLarge, n)
	}
	return data, nil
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
