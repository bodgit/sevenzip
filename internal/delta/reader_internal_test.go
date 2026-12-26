package delta

import (
	"bytes"
	"io"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The property byte holds distance-1, so 0xff is a distance of 256.
func TestNewReaderDistance(t *testing.T) {
	t.Parallel()

	for _, table := range []struct {
		name     string
		property byte
		want     int
	}{
		{"minimum", 0x00, 1},
		{"maximum", 0xff, 256},
	} {
		t.Run(table.name, func(t *testing.T) {
			t.Parallel()

			src := make([]byte, 512)
			for i := range src {
				src[i] = byte(i)
			}

			rc, err := NewReader([]byte{table.property}, 0, []io.ReadCloser{
				io.NopCloser(bytes.NewReader(src)),
			})
			require.NoError(t, err)

			defer func() {
				require.NoError(t, rc.Close())
			}()

			dr, ok := rc.(*readCloser)
			require.True(t, ok)
			require.Equal(t, table.want, dr.delta)

			// A distance the filter cannot represent leaves Read spinning.
			p := make([]byte, len(src))
			n, err := rc.Read(p)
			require.NoError(t, err)
			assert.Equal(t, len(src), n)
		})
	}
}

// TestReadEOF checks the end of the underlying data is passed on rather than
// Read returning nothing forever.
func TestReadEOF(t *testing.T) {
	t.Parallel()

	rc, err := NewReader([]byte{0x00}, 0, []io.ReadCloser{
		io.NopCloser(bytes.NewReader([]byte{1, 1, 1})),
	})
	require.NoError(t, err)

	defer func() {
		require.NoError(t, rc.Close())
	}()

	b, err := io.ReadAll(rc)
	require.NoError(t, err)
	assert.Equal(t, []byte{1, 2, 3}, b)

	n, err := rc.Read(make([]byte, 1))
	assert.Equal(t, 0, n)
	assert.ErrorIs(t, err, io.EOF)
}
