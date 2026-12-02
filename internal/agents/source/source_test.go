package source

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// recorder is an io.ReadSeeker that counts every byte read through it.
type recorder struct {
	r    *bytes.Reader
	read int64
}

func (c *recorder) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.read += int64(n)
	return n, err
}

func (c *recorder) Seek(off int64, whence int) (int64, error) { return c.r.Seek(off, whence) }

func TestTailReadsNoMoreThanN(t *testing.T) {
	const n = 4 << 20
	var b bytes.Buffer
	b.WriteString("FIRST-MIB-MARKER\n")
	line := strings.Repeat("x", 99) + "\n"
	for b.Len() < 10<<20 {
		b.WriteString(line)
	}
	b.WriteString("last line\n")
	rec := &recorder{r: bytes.NewReader(b.Bytes())}
	got, err := Tail(rec, int64(b.Len()), n)
	if err != nil {
		t.Fatal(err)
	}
	if rec.read > n {
		t.Errorf("read %d bytes, the bound is %d", rec.read, n)
	}
	if bytes.Contains(got, []byte("FIRST-MIB-MARKER")) || !bytes.HasSuffix(got, []byte("last line\n")) {
		t.Errorf("tail holds the wrong part of the file")
	}
	if !bytes.HasPrefix(got, []byte(line)) {
		t.Errorf("the partial first line was not dropped: %q", got[:min(len(got), 120)])
	}
}

func TestTailOfASmallFileIsTheWholeFile(t *testing.T) {
	data := []byte("one\ntwo\n")
	got, err := Tail(bytes.NewReader(data), int64(len(data)), 4<<20)
	if err != nil || !bytes.Equal(got, data) {
		t.Errorf("Tail = %q, %v", got, err)
	}
}

func TestTailFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "example.log")
	if err := os.WriteFile(p, []byte("aaaa\nbbbb\ncccc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := TailFile(p, 7)
	if err != nil || string(got) != "cccc\n" {
		t.Errorf("TailFile = %q, %v", got, err)
	}
	if _, err := TailFile(filepath.Join(t.TempDir(), "missing"), 7); err == nil {
		t.Error("a missing file read without error")
	}
}

func TestBound(t *testing.T) {
	if got := Bound([]byte("ab\ncd\n"), 10); string(got) != "ab\ncd\n" {
		t.Errorf("Bound under the limit = %q", got)
	}
	if got := Bound([]byte("ab\ncd\nef\n"), 5); string(got) != "ef\n" {
		t.Errorf("Bound over the limit = %q", got)
	}
}

func TestWithDefaultsNeverNil(t *testing.T) {
	in := Inputs{}.WithDefaults()
	if _, err := in.ReadFile("/x"); err == nil {
		t.Error("default ReadFile succeeded")
	}
	if _, err := in.ReadTail("/x", 1); err == nil {
		t.Error("default ReadTail succeeded")
	}
	if (Inputs{}).Location() == nil {
		t.Error("nil location")
	}
}

var _ io.ReadSeeker = (*recorder)(nil)

func TestReadAtMost(t *testing.T) {
	if got, err := readAtMost(strings.NewReader("abcd"), 4); err != nil || string(got) != "abcd" {
		t.Errorf("at the bound: %q, %v", got, err)
	}
	rec := &recorder{r: bytes.NewReader(bytes.Repeat([]byte("x"), 10<<20))}
	if _, err := readAtMost(rec, 1<<20); !errors.Is(err, ErrTooLarge) {
		t.Errorf("over the bound: %v", err)
	}
	if rec.read > 1<<20+1 {
		t.Errorf("read %d bytes for a bound of %d", rec.read, 1<<20)
	}
	in := Inputs{ReadFile: func(string) ([]byte, error) { return []byte("12345"), nil }}.WithDefaults()
	if _, err := in.ReadAtMost("/x", 4); !errors.Is(err, ErrTooLarge) {
		t.Errorf("fallback over the bound: %v", err)
	}
	p := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(p, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadFileAtMost(p, 10); err != nil || string(got) != "{}" {
		t.Errorf("ReadFileAtMost = %q, %v", got, err)
	}
}
