// Package brotli implements the Brotli decompressor.
package brotli

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/andybalholm/brotli"
	"github.com/bodgit/plumbing"
)

type readCloser struct {
	c io.Closer
	r *brotli.Reader

	// frames is where the next frame is read from once the current one is
	// exhausted, nil if the data isn't split into frames.
	frames io.Reader
}

const (
	frameMagic  uint32 = 0x184d2a50
	frameSize   uint32 = 8
	brotliMagic uint16 = 0x5242 // 'B', 'R'
)

var (
	//nolint:gochecknoglobals
	brotliReaderPool sync.Pool

	errAlreadyClosed = errors.New("brotli: already closed")
	errNeedOneReader = errors.New("brotli: need exactly one reader")
	errInvalidFrame  = errors.New("brotli: invalid frame header")
)

// This isn't part of the Brotli format but is prepended by the 7-zip
// implementation. It compresses the data in chunks and each one is written as
// a separate Brotli stream with its own header.
type headerFrame struct {
	FrameMagic       uint32
	FrameSize        uint32
	CompressedSize   uint32
	BrotliMagic      uint16
	UncompressedSize uint16 // * 64 KB
}

func (hf *headerFrame) valid() bool {
	return hf.FrameMagic == frameMagic && hf.FrameSize == frameSize && hf.BrotliMagic == brotliMagic
}

func (rc *readCloser) Close() error {
	if rc.c == nil || rc.r == nil {
		return errAlreadyClosed
	}

	if err := rc.c.Close(); err != nil {
		return fmt.Errorf("brotli: error closing: %w", err)
	}

	brotliReaderPool.Put(rc.r)
	rc.c, rc.r = nil, nil

	return nil
}

func (rc *readCloser) Read(p []byte) (int, error) {
	if rc.r == nil {
		return 0, errAlreadyClosed
	}

	for {
		n, err := rc.r.Read(p)
		if err == nil {
			return n, nil
		}

		if !errors.Is(err, io.EOF) {
			return n, fmt.Errorf("brotli: error reading: %w", err)
		}

		if rc.frames == nil {
			return n, err //nolint:wrapcheck
		}

		// More frames may follow, so don't pass on the end of this one
		if n > 0 {
			return n, nil
		}

		if err := rc.nextFrame(); err != nil {
			return 0, err
		}
	}
}

// nextFrame moves on to the next frame, it returns io.EOF if there isn't one.
func (rc *readCloser) nextFrame() error {
	hr := new(headerFrame)
	if err := binary.Read(rc.frames, binary.LittleEndian, hr); err != nil {
		if !errors.Is(err, io.EOF) {
			err = fmt.Errorf("brotli: error reading frame: %w", err)
		}

		return err
	}

	if !hr.valid() {
		return errInvalidFrame
	}

	_ = rc.r.Reset(io.LimitReader(rc.frames, int64(hr.CompressedSize)))

	return nil
}

// NewReader returns a new Brotli io.ReadCloser.
func NewReader(_ []byte, _ uint64, readers []io.ReadCloser) (io.ReadCloser, error) {
	if len(readers) != 1 {
		return nil, errNeedOneReader
	}

	hr, b := new(headerFrame), new(bytes.Buffer)
	b.Grow(binary.Size(hr))

	// The 7-Zip Brotli compressor adds a 16 byte frame to the beginning of
	// the data which will confuse a pure Brotli implementation. Read it
	// but keep a copy so we can add it back if it doesn't look right
	if err := binary.Read(io.TeeReader(readers[0], b), binary.LittleEndian, hr); err != nil {
		if !errors.Is(err, io.EOF) {
			err = fmt.Errorf("brotli: error reading frame: %w", err)
		}

		return nil, err
	}

	var reader, frames io.Reader

	// If the header looks right, continue reading that frame, otherwise
	// prepend it again and hope for the best
	if hr.valid() {
		reader, frames = io.LimitReader(readers[0], int64(hr.CompressedSize)), readers[0]
	} else {
		reader = plumbing.MultiReadCloser(io.NopCloser(b), readers[0])
	}

	r, ok := brotliReaderPool.Get().(*brotli.Reader)
	if ok {
		_ = r.Reset(reader)
	} else {
		r = brotli.NewReader(reader)
	}

	return &readCloser{
		c:      readers[0],
		r:      r,
		frames: frames,
	}, nil
}
