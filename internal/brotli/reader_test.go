package brotli_test

import (
	"bytes"
	"encoding/binary"
	"io"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"

	brotlienc "github.com/andybalholm/brotli"
	"github.com/bodgit/sevenzip/internal/brotli"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func numbers(from, to int) string {
	b := new(strings.Builder)
	for i := from; i < to; i++ {
		b.WriteString(strconv.Itoa(i))
	}

	return b.String()
}

func compress(t *testing.T, data string) []byte {
	t.Helper()

	b := new(bytes.Buffer)
	w := brotlienc.NewWriter(b)

	_, err := io.WriteString(w, data)
	require.NoError(t, err)
	require.NoError(t, w.Close())

	return b.Bytes()
}

// frame returns data compressed with the header that 7-Zip adds.
func frame(t *testing.T, data string) []byte {
	t.Helper()

	compressed := compress(t, data)

	b := binary.LittleEndian.AppendUint32(nil, 0x184d2a50)
	b = binary.LittleEndian.AppendUint32(b, 8)
	b = binary.LittleEndian.AppendUint32(b, uint32(len(compressed))) //nolint:gosec
	b = append(b, 'B', 'R', 1, 0)

	return append(b, compressed...)
}

//nolint:funlen
func TestReader(t *testing.T) {
	t.Parallel()

	one, two := numbers(0, 20000), numbers(20000, 50000)

	tables := []struct {
		name string
		data []byte
		want string
		err  string
	}{
		{
			name: "no frames",
			data: compress(t, one),
			want: one,
		},
		{
			name: "one frame",
			data: frame(t, one),
			want: one,
		},
		{
			name: "multiple frames",
			data: bytes.Join([][]byte{frame(t, one), frame(t, ""), frame(t, two)}, nil),
			want: one + two,
		},
		{
			name: "invalid second frame",
			data: append(frame(t, one), compress(t, two)...),
			want: one,
			err:  "invalid frame header",
		},
		{
			name: "truncated second frame header",
			data: append(frame(t, one), frame(t, two)[:15]...),
			want: one,
			err:  io.ErrUnexpectedEOF.Error(),
		},
		{
			name: "truncated second frame",
			data: append(frame(t, one), frame(t, two)[:20]...),
			want: one,
			err:  io.ErrUnexpectedEOF.Error(),
		},
	}

	for _, table := range tables {
		t.Run(table.name, func(t *testing.T) {
			t.Parallel()

			for _, r := range []io.Reader{
				bytes.NewReader(table.data),
				iotest.OneByteReader(bytes.NewReader(table.data)),
			} {
				rc, err := brotli.NewReader(nil, 0, []io.ReadCloser{io.NopCloser(r)})
				require.NoError(t, err)

				got, err := io.ReadAll(rc)
				if table.err == "" {
					require.NoError(t, err)
				} else {
					require.ErrorContains(t, err, table.err)
				}

				assert.Equal(t, table.want, string(got))
				require.NoError(t, rc.Close())
			}
		})
	}
}
