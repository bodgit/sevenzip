// Package ppmd implements the PPMD filter.
package ppmd

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/stangelandcl/ppmd"
)

var (
	errAlreadyClosed          = errors.New("ppmd: already closed")
	errNeedOneReader          = errors.New("ppmd: need exactly one reader")
	errInsufficientProperties = errors.New("ppmd: not enough properties")
	errCorruptData            = errors.New("ppmd: corrupt data")
	errMemoryTooLarge         = errors.New("ppmd: memory size too large")
)

// maxMemory is the largest model memory size accepted, which is the largest
// that the 7-Zip GUI offers on 64-bit systems. The decoder allocates all of it
// up front, so without a limit a tiny archive could make it allocate nearly
// 4 GiB, and sizes close to that overflow its heap size calculation.
const maxMemory = 1 << 30

type readCloser struct {
	c   io.Closer
	r   io.Reader
	err error
}

func (rc *readCloser) Close() error {
	var err error
	if rc.c != nil {
		err = rc.c.Close()
		rc.c, rc.r = nil, nil
	}

	if err != nil {
		return fmt.Errorf("ppmd: error closing: %w", err)
	}

	return nil
}

func (rc *readCloser) Read(p []byte) (n int, err error) {
	if rc.r == nil {
		return 0, errAlreadyClosed
	}

	if rc.err != nil {
		return 0, rc.err
	}

	// The decoder doesn't validate the model it builds from the compressed
	// data, so a corrupt or malicious stream can make it panic. Report that
	// as an error instead of crashing the caller.
	defer func() {
		if r := recover(); r != nil {
			n, err = 0, fmt.Errorf("%w: %v", errCorruptData, r)
			rc.err = err
		}
	}()

	n, err = rc.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		err = fmt.Errorf("ppmd: error reading: %w", err)
	}

	return n, err
}

// NewReader returns a new PPMD io.ReadCloser.
func NewReader(p []byte, uncompressedSize uint64, readers []io.ReadCloser) (io.ReadCloser, error) {
	if len(readers) != 1 {
		return nil, errNeedOneReader
	}

	if len(p) != 5 {
		return nil, errInsufficientProperties
	}

	order := p[0]
	memory := binary.LittleEndian.Uint32(p[1:])

	if memory > maxMemory {
		return nil, fmt.Errorf("%w: %d > %d", errMemoryTooLarge, memory, maxMemory)
	}

	pr, err := newH7zReader(readers[0], int(order), int(memory), int(uncompressedSize)) //nolint:gosec
	if err != nil {
		return nil, fmt.Errorf("ppmd: error creating reader: %w", err)
	}

	return &readCloser{
		c: readers[0],
		r: &pr,
	}, nil
}

// newH7zReader creates the decoder, which starts the model and reads the
// first bytes of the compressed data, so it can panic just as Read can.
func newH7zReader(r io.Reader, order, memory, size int) (pr ppmd.Reader, err error) {
	defer func() {
		if v := recover(); v != nil {
			err = fmt.Errorf("%w: %v", errCorruptData, v)
		}
	}()

	return ppmd.NewH7zReader(r, order, memory, size) //nolint:wrapcheck
}
