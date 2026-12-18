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
)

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

	pr, err := ppmd.NewH7zReader(readers[0], int(order), int(memory), int(uncompressedSize)) //nolint:gosec
	if err != nil {
		return nil, fmt.Errorf("ppmd: error creating reader: %w", err)
	}

	return &readCloser{
		c: readers[0],
		r: &pr,
	}, nil
}
