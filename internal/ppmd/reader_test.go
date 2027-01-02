//nolint:paralleltest,testpackage
package ppmd

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"testing"
)

type dummyReadCloser struct {
	io.Reader
}

func (dummyReadCloser) Close() error {
	return nil
}

// Random data, which the decoder reads as an invalid model and panics on.
const corruptStream = "" +
	"009d2420134537cd6d02282e0981e140232a4a87383a21d1845c408ad7570438" +
	"13032a0bd5a30dcca6e3aa2df04715d879279a96879a4f3690ac2025a60c7db1" +
	"5e0501ebc34b734355fe4a059bd3899d920e95f1c46d432f9b08e64d7f9b3896" +
	"5d5a77a7ac183c3833e1a3425ead69d4f975012fd1a49ed832f69e6e9c63b453" +
	"ec"

func TestReadCorruptStream(t *testing.T) {
	data, err := hex.DecodeString(corruptStream)
	if err != nil {
		t.Fatal(err)
	}

	// Order 6, 1 MiB of memory
	props := []byte{6, 0, 0, 0x10, 0}

	rc, err := NewReader(props, 1<<20, []io.ReadCloser{dummyReadCloser{bytes.NewReader(data)}})
	if err != nil {
		t.Fatal(err)
	}

	_, err = io.Copy(io.Discard, rc)
	if !errors.Is(err, errCorruptData) {
		t.Fatalf("expected errCorruptData, got %v", err)
	}

	// The decoder is left in an unknown state so keep failing
	if _, err = rc.Read(make([]byte, 1)); !errors.Is(err, errCorruptData) {
		t.Fatalf("expected errCorruptData on second read, got %v", err)
	}
}

func TestNewReaderMemoryTooLarge(t *testing.T) {
	for _, memory := range []uint32{
		maxMemory + 1,
		0xc0000000, // 3 GiB
		0xffffffdb, // The largest the decoder accepts, which overflows its heap size
	} {
		props := binary.LittleEndian.AppendUint32([]byte{6}, memory)

		_, err := NewReader(props, 1, []io.ReadCloser{dummyReadCloser{bytes.NewReader(nil)}})
		if !errors.Is(err, errMemoryTooLarge) {
			t.Errorf("memory %#x: expected errMemoryTooLarge, got %v", memory, err)
		}
	}
}
