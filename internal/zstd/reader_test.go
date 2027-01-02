//nolint:paralleltest,testpackage
package zstd

import (
	"bytes"
	"io"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
)

type dummyReadCloser struct {
	io.Reader
}

func (dummyReadCloser) Close() error {
	return nil
}

func compress(t *testing.T, data []byte) []byte {
	t.Helper()

	var b bytes.Buffer

	w, err := zstd.NewWriter(&b)
	if err != nil {
		t.Fatal(err)
	}

	if _, err = w.Write(data); err != nil {
		t.Fatal(err)
	}

	if err = w.Close(); err != nil {
		t.Fatal(err)
	}

	return b.Bytes()
}

// TestCloseBeforeEnd closes readers before the end of their stream, which
// used to pool the decoders with their goroutines still running. They kept
// the decoders reachable, so the goroutines and buffers were never freed.
func TestCloseBeforeEnd(t *testing.T) {
	// Enough blocks that the decoder's goroutines are still running after
	// the first byte has been read
	b := compress(t, make([]byte, 16<<20))

	before := runtime.NumGoroutine()

	for range 100 {
		// A bytes.Reader isn't decoded synchronously as a bytes.Buffer is
		rc, err := NewReader(nil, 0, []io.ReadCloser{dummyReadCloser{bytes.NewReader(b)}})
		if err != nil {
			t.Fatal(err)
		}

		if _, err = rc.Read(make([]byte, 1)); err != nil {
			t.Fatal(err)
		}

		if err = rc.Close(); err != nil {
			t.Fatal(err)
		}

		// Drop the pooled decoder as the garbage collector would
		zstdReaderPool = sync.Pool{}
	}

	// Allow any goroutines that are stopping to finish
	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > before && time.Now().Before(deadline) {
		runtime.GC()
		time.Sleep(10 * time.Millisecond)
	}

	if after := runtime.NumGoroutine(); after > before {
		t.Fatalf("%d goroutines before, %d after", before, after)
	}
}
