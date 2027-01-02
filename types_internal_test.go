package sevenzip

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"hash/crc32"
	"io"
	"math"
	"runtime"
	"slices"
	"testing"
	"testing/iotest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

//nolint:gochecknoglobals
var (
	// One packed stream of 10 bytes.
	testPackInfo1 = []byte{idPackInfo, 0x00, 0x01, idSize, 0x0a, idEnd}
	// One folder with a single copy coder, unpacking to 10 bytes.
	testUnpackInfo1 = []byte{
		idUnpackInfo, idFolder, 0x01, 0x00,
		0x01, 0x01, 0x00,
		idCodersUnpackSize, 0x0a, idEnd,
	}
	// Two packed streams of 10 and 20 bytes.
	testPackInfo2 = []byte{idPackInfo, 0x00, 0x02, idSize, 0x0a, 0x14, idEnd}
	// Two folders, each with a single copy coder, unpacking to 10 and 20
	// bytes respectively.
	testUnpackInfo2 = []byte{
		idUnpackInfo, idFolder, 0x02, 0x00,
		0x01, 0x01, 0x00,
		0x01, 0x01, 0x00,
		idCodersUnpackSize, 0x0a, 0x14, idEnd,
	}
	// One folder with two copy coders, the first coder's output is the
	// folder's unbound output and unpacks to 10 bytes, the second coder
	// feeds it and unpacks to 20 bytes.
	testUnpackInfoReversed = []byte{
		idUnpackInfo, idFolder, 0x01, 0x00,
		0x02, 0x01, 0x00, 0x01, 0x00,
		0x00, 0x01, // in 0, out 1
		idCodersUnpackSize, 0x0a, 0x14, idEnd,
	}
)

func testHeader(streamsInfo []byte, files byte) []byte {
	var h []byte

	if streamsInfo != nil {
		h = slices.Concat([]byte{idMainStreamsInfo}, streamsInfo, []byte{idEnd})
	}

	return slices.Concat(h, []byte{idFilesInfo, files, idEnd, idEnd})
}

//nolint:funlen
func TestReadHeader(t *testing.T) {
	t.Parallel()

	tables := []struct {
		name    string
		header  []byte
		sizes   []uint64
		wantErr error
	}{
		{
			name:   "one file per folder without substreams",
			header: testHeader(slices.Concat(testPackInfo2, testUnpackInfo2), 2),
			sizes:  []uint64{10, 20},
		},
		{
			name: "two files in one folder",
			header: testHeader(slices.Concat(testPackInfo1, testUnpackInfo1, []byte{
				idSubStreamsInfo, idNumUnpackStream, 0x02, idSize, 0x04, idEnd,
			}), 2),
			sizes: []uint64{4, 6},
		},
		{
			name:   "unbound output from first coder",
			header: testHeader(slices.Concat(testPackInfo1, testUnpackInfoReversed), 1),
			sizes:  []uint64{10},
		},
		{
			name: "unbound output from first coder with substreams",
			header: testHeader(slices.Concat(testPackInfo1, testUnpackInfoReversed, []byte{
				idSubStreamsInfo, idNumUnpackStream, 0x02, idSize, 0x04, idEnd,
			}), 2),
			sizes: []uint64{4, 6},
		},
		{
			name:    "files without streams info",
			header:  testHeader(nil, 1),
			wantErr: errStreamMismatch,
		},
		{
			name:    "files without unpack info",
			header:  testHeader([]byte{}, 1),
			wantErr: errStreamMismatch,
		},
		{
			name:    "more files than folders",
			header:  testHeader(slices.Concat(testPackInfo1, testUnpackInfo1), 2),
			wantErr: errStreamMismatch,
		},
		{
			name:    "fewer files than folders",
			header:  testHeader(slices.Concat(testPackInfo2, testUnpackInfo2), 1),
			wantErr: errStreamMismatch,
		},
		{
			name: "more files than substreams",
			header: testHeader(slices.Concat(testPackInfo1, testUnpackInfo1, []byte{
				idSubStreamsInfo, idNumUnpackStream, 0x02, idSize, 0x04, idEnd,
			}), 3),
			wantErr: errStreamMismatch,
		},
		{
			name: "substreams without sizes",
			header: testHeader(slices.Concat(testPackInfo1, testUnpackInfo1, []byte{
				idSubStreamsInfo, idNumUnpackStream, 0x02, idEnd,
			}), 2),
			wantErr: errMissingSubStreamSizes,
		},
		{
			name: "substreams fill folder",
			header: testHeader(slices.Concat(testPackInfo1, testUnpackInfo1, []byte{
				idSubStreamsInfo, idNumUnpackStream, 0x02, idSize, 0x0a, idEnd,
			}), 2),
			sizes: []uint64{10, 0},
		},
		{
			name: "substreams larger than folder",
			header: testHeader(slices.Concat(testPackInfo1, testUnpackInfo1, []byte{
				idSubStreamsInfo, idNumUnpackStream, 0x02, idSize, 0x14, idEnd,
			}), 2),
			wantErr: errSubStreamSizes,
		},
		{
			// math.MaxUint64 + 2 wraps around to 1, which is smaller than
			// the folder
			name: "substream sizes overflow",
			header: testHeader(slices.Concat(testPackInfo1, testUnpackInfo1, []byte{
				idSubStreamsInfo, idNumUnpackStream, 0x03, idSize,
				0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
				0x02, idEnd,
			}), 3),
			wantErr: errSubStreamSizes,
		},
	}

	for _, table := range tables {
		t.Run(table.name, func(t *testing.T) {
			t.Parallel()

			h, err := readHeader(bufio.NewReader(bytes.NewReader(table.header)))

			if table.wantErr != nil {
				assert.ErrorIs(t, err, table.wantErr)

				return
			}

			require.NoError(t, err)

			sizes := make([]uint64, 0, len(h.filesInfo.file))
			for _, f := range h.filesInfo.file {
				sizes = append(sizes, f.UncompressedSize)
			}

			assert.Equal(t, table.sizes, sizes)
		})
	}
}

// TestNewReaderIssue491 is the reproducer from
// https://github.com/bodgit/sevenzip/issues/491, a header declaring files
// with streams but with no unpack info to describe them.
func TestNewReaderIssue491(t *testing.T) {
	t.Parallel()

	data := []byte("7z\xbc\xaf'\x1c00\xb8\xe7\xedw\x10\x00\x00\x00\x00\x00\x00\x00j\x00\x00\x00\x00\x00\x00\x00\xa3\x15\xc6V0000000000000000\x01\x04\x00\x05\xa40\x00\x00") //nolint:lll

	_, err := NewReader(bytes.NewReader(data), int64(len(data)))
	assert.ErrorIs(t, err, errStreamMismatch)
}

// shortReader returns at most one byte from each call to Read, as a
// bufio.Reader can at the end of its buffer, or a decompressor can when
// reading an encoded header.
type shortReader struct {
	io.Reader
	io.ByteReader
}

func newShortReader(b []byte) *shortReader {
	r := bytes.NewReader(b)

	return &shortReader{iotest.OneByteReader(r), r}
}

//nolint:funlen
func TestReadCoder(t *testing.T) {
	t.Parallel()

	tables := []struct {
		name       string
		coder      []byte
		id         []byte
		properties []byte
		wantErr    error
	}{
		{
			name:  "copy",
			coder: []byte{0x01, 0x00},
			id:    []byte{0x00},
		},
		{
			name:       "lzma",
			coder:      []byte{0x23, 0x03, 0x01, 0x01, 0x05, 0x5d, 0x00, 0x00, 0x10, 0x00},
			id:         []byte{0x03, 0x01, 0x01},
			properties: []byte{0x5d, 0x00, 0x00, 0x10, 0x00},
		},
		{
			name:    "truncated id",
			coder:   []byte{0x03, 0x03, 0x01},
			wantErr: io.ErrUnexpectedEOF,
		},
		{
			name:    "truncated properties",
			coder:   []byte{0x23, 0x03, 0x01, 0x01, 0x05, 0x5d, 0x00},
			wantErr: io.ErrUnexpectedEOF,
		},
		{
			name: "most properties",
			coder: slices.Concat([]byte{0x21, 0x00}, testNumber(maxCoderProperties),
				make([]byte, maxCoderProperties)),
			id:         []byte{0x00},
			properties: make([]byte, maxCoderProperties),
		},
		{
			name: "too many properties",
			coder: slices.Concat([]byte{0x21, 0x00}, testNumber(maxCoderProperties+1),
				make([]byte, maxCoderProperties+1)),
			wantErr: errCoderPropertiesSize,
		},
	}

	for _, table := range tables {
		t.Run(table.name, func(t *testing.T) {
			t.Parallel()

			c, err := readCoder(newShortReader(table.coder))

			if table.wantErr != nil {
				assert.ErrorIs(t, err, table.wantErr)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, table.id, c.id)
			assert.Equal(t, table.properties, c.properties)
		})
	}
}

//nolint:funlen
func TestReadFilesInfo(t *testing.T) {
	t.Parallel()

	// A name property for a single file named "a", used to check parsing
	// carries on correctly after a skipped property.
	name := []byte{idName, 0x05, 0x00, 'a', 0x00, 0x00, 0x00}

	tables := []struct {
		name     string
		property []byte
		empty    bool
		wantErr  error
	}{
		{
			name:     "dummy",
			property: []byte{idDummy, 0x02, 0x00, 0x00},
		},
		{
			name:     "anti",
			property: []byte{idAnti, 0x01, 0x80},
		},
		{
			name:     "comment",
			property: []byte{idComment, 0x03, 0x00, 'x', 0x00},
		},
		{
			name: "start position",
			// All defined, not external, one 64-bit value
			property: []byte{idStartPos, 0x0a, 0x01, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08},
		},
		{
			name:     "unknown",
			property: []byte{0x30, 0x02, 0xaa, 0xbb},
		},
		{
			name:     "empty stream and file",
			property: []byte{idEmptyStream, 0x01, 0x80, idEmptyFile, 0x01, 0x80},
			empty:    true,
		},
		{
			name: "modified time",
			// All defined, not external, one 64-bit time
			property: []byte{idMTime, 0x0a, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
		},
		{
			name: "attributes",
			// All defined, not external, one 32-bit value
			property: []byte{idWinAttributes, 0x06, 0x01, 0x00, 0x20, 0x00, 0x00, 0x00},
		},
		{
			name:     "property longer than its data",
			property: []byte{idWinAttributes, 0x07, 0x01, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00},
			wantErr:  errPropertyLength,
		},
		{
			name:     "property shorter than its data",
			property: []byte{idWinAttributes, 0x05, 0x01, 0x00, 0x20, 0x00, 0x00, 0x00},
			wantErr:  io.ErrUnexpectedEOF,
		},
		{
			name:     "length too large",
			property: []byte{0x30, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
			wantErr:  errUint64TooLarge,
		},
		{
			name:     "truncated",
			property: []byte{0x30, 0x7f, 0xaa},
			wantErr:  io.EOF,
		},
	}

	for _, table := range tables {
		t.Run(table.name, func(t *testing.T) {
			t.Parallel()

			b := slices.Concat([]byte{0x01}, table.property, name, []byte{idEnd})

			// The file has a stream unless it's empty
			streams := uint64(1)
			if table.empty {
				streams = 0
			}

			f, err := readFilesInfo(bufio.NewReader(bytes.NewReader(b)), streams)

			if table.wantErr != nil {
				assert.ErrorIs(t, err, table.wantErr)

				return
			}

			require.NoError(t, err)
			require.Len(t, f.file, 1)
			assert.Equal(t, "a", f.file[0].Name)
		})
	}
}

func TestReadArchiveProperties(t *testing.T) {
	t.Parallel()

	tables := []struct {
		name       string
		properties []byte
		wantErr    error
	}{
		{
			name:       "none",
			properties: []byte{idEnd},
		},
		{
			name:       "two",
			properties: []byte{0x20, 0x02, 0xaa, 0xbb, 0x21, 0x00, idEnd},
		},
		{
			name:       "length too large",
			properties: []byte{0x20, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
			wantErr:    errUint64TooLarge,
		},
		{
			name:       "truncated",
			properties: []byte{0x20, 0x7f, 0xaa},
			wantErr:    io.EOF,
		},
	}

	for _, table := range tables {
		t.Run(table.name, func(t *testing.T) {
			t.Parallel()

			// The archive properties are followed by a valid header
			// containing a single 10 byte file
			b := slices.Concat([]byte{idArchiveProperties}, table.properties,
				testHeader(slices.Concat(testPackInfo1, testUnpackInfo1), 1))

			h, err := readHeader(bufio.NewReader(bytes.NewReader(b)))

			if table.wantErr != nil {
				assert.ErrorIs(t, err, table.wantErr)

				return
			}

			require.NoError(t, err)
			require.Len(t, h.filesInfo.file, 1)
			assert.Equal(t, uint64(10), h.filesInfo.file[0].UncompressedSize)
		})
	}
}

// testNumber encodes v as a number in a header.
func testNumber(v uint64) []byte {
	var (
		first byte
		extra []byte
	)

	for i := range 8 {
		if v < 1<<(7*(i+1)) {
			first |= byte(v >> (8 * i)) //nolint:gosec

			break
		}

		first |= 0x80 >> i
		extra = append(extra, byte(v>>(8*i))) //nolint:gosec
	}

	return append([]byte{first}, extra...)
}

//nolint:gochecknoglobals
var (
	// testMaxCount is the largest value allowed for a count in a header.
	testMaxCount = testNumber(math.MaxUint32)
	// testMaxFiles is the most files, folders or streams allowed in a
	// header.
	testMaxFiles = testNumber(maxFiles)
)

// testAllocs fails the test if f allocates more than 1 MiB. It mustn't be
// run in parallel with other tests as they would be counted too.
func testAllocs(t *testing.T, f func()) {
	t.Helper()

	var before, after runtime.MemStats

	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)

	assert.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(1<<20))
}

// TestReadHeaderAllocations checks that counts in a header that aren't backed
// by any data don't cause large allocations.
//
//nolint:funlen,paralleltest
func TestReadHeaderAllocations(t *testing.T) {
	tables := []struct {
		name    string
		header  []byte
		wantErr error
	}{
		{
			name:    "files",
			header:  slices.Concat([]byte{idFilesInfo}, testMaxFiles, []byte{idEnd, idEnd}),
			wantErr: errStreamMismatch,
		},
		{
			name:    "empty streams",
			header:  slices.Concat([]byte{idFilesInfo}, testMaxFiles, []byte{idEmptyStream, 0x7f, 0xff}),
			wantErr: io.EOF,
		},
		{
			name: "names",
			header: slices.Concat([]byte{idFilesInfo}, testMaxFiles, []byte{
				idName, 0x05, 0x00, 'a', 0x00, 0x00, 0x00, idEnd, idEnd,
			}),
			wantErr: errWrongNumberOfFilenames,
		},
		{
			name:    "times",
			header:  slices.Concat([]byte{idFilesInfo}, testMaxFiles, []byte{idMTime, 0x7f, 0x01, 0x00}),
			wantErr: io.EOF,
		},
		{
			name:    "attributes",
			header:  slices.Concat([]byte{idFilesInfo}, testMaxFiles, []byte{idWinAttributes, 0x7f, 0x01, 0x00}),
			wantErr: io.EOF,
		},
		{
			name:    "pack stream digests",
			header:  slices.Concat([]byte{idMainStreamsInfo, idPackInfo, 0x00}, testMaxFiles, []byte{idCRC, 0x01}),
			wantErr: io.EOF,
		},
		{
			name: "coder properties",
			header: slices.Concat([]byte{
				idMainStreamsInfo, idUnpackInfo, idFolder, 0x01, 0x00, 0x01, 0x21, 0x00,
			}, testMaxCount),
			wantErr: errCoderPropertiesSize,
		},
		{
			name: "coders",
			header: []byte{
				idMainStreamsInfo, idUnpackInfo, idFolder, 0x01, 0x00, maxCoders + 1,
			},
			wantErr: errTooManyCoders,
		},
		{
			name: "coder streams",
			header: slices.Concat([]byte{
				idMainStreamsInfo, idUnpackInfo, idFolder, 0x01, 0x00, 0x01, 0x11, 0x00,
			}, testMaxCount, []byte{0x01}),
			wantErr: errTooManyCoderStreams,
		},
		{
			name: "substream sizes",
			header: slices.Concat([]byte{idMainStreamsInfo}, testPackInfo1, testUnpackInfo1, []byte{
				idSubStreamsInfo, idNumUnpackStream,
			}, testMaxFiles, []byte{idSize}),
			wantErr: io.EOF,
		},
		{
			name:    "too many files",
			header:  slices.Concat([]byte{idFilesInfo}, testNumber(maxFiles+1), []byte{idEnd, idEnd}),
			wantErr: errTooManyFiles,
		},
		{
			name:    "too many folders",
			header:  slices.Concat([]byte{idMainStreamsInfo, idUnpackInfo, idFolder}, testNumber(maxFolders+1)),
			wantErr: errTooManyFolders,
		},
		{
			name:    "too many pack streams",
			header:  slices.Concat([]byte{idMainStreamsInfo, idPackInfo, 0x00}, testNumber(maxPackStreams+1)),
			wantErr: errTooManyPackStreams,
		},
		{
			name: "too many streams",
			header: slices.Concat([]byte{idMainStreamsInfo}, testPackInfo2, testUnpackInfo2, []byte{
				idSubStreamsInfo, idNumUnpackStream,
			}, testNumber(maxStreams), []byte{0x01, idSize}),
			wantErr: errTooManyStreams,
		},
		{
			name: "too many streams overflow",
			header: slices.Concat([]byte{idMainStreamsInfo}, testPackInfo2, testUnpackInfo2, []byte{
				idSubStreamsInfo, idNumUnpackStream,
			}, testNumber(math.MaxUint64), []byte{0x02, idSize}),
			wantErr: errTooManyStreams,
		},
	}

	for _, table := range tables {
		t.Run(table.name, func(t *testing.T) {
			testAllocs(t, func() {
				_, err := readHeader(bufio.NewReader(bytes.NewReader(table.header)))
				assert.ErrorIs(t, err, table.wantErr)
			})
		})
	}
}

// testArchive returns an archive with the packed streams followed by the
// header.
func testArchive(packed, header []byte) []byte {
	b := make([]byte, 32) //nolint:mnd
	copy(b, []byte{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c, 0x00, 0x04})
	binary.LittleEndian.PutUint64(b[12:], uint64(len(packed)))
	binary.LittleEndian.PutUint64(b[20:], uint64(len(header)))
	binary.LittleEndian.PutUint32(b[28:], crc32.ChecksumIEEE(header))
	binary.LittleEndian.PutUint32(b[8:], crc32.ChecksumIEEE(b[12:32]))

	return slices.Concat(b, packed, header)
}

// TestNewReaderFileCount is the reproducer from GHSA-jc9m-8pww-rhff, a header
// declaring the maximum number of files without any data to back them, along
// with the most files allowed, both as a plain header and as an encoded
// header which declares a large size.
//
//nolint:paralleltest
func TestNewReaderFileCount(t *testing.T) {
	reproducer := slices.Concat([]byte{idHeader, idFilesInfo}, testMaxCount, []byte{idEnd, idEnd})
	header := slices.Concat([]byte{idHeader, idFilesInfo}, testMaxFiles, []byte{idEnd, idEnd})

	encoded := func(size uint64) []byte {
		return slices.Concat([]byte{
			idEncodedHeader,
			idPackInfo, 0x00, 0x01, idSize, byte(len(header)), idEnd, //nolint:gosec
			idUnpackInfo, idFolder, 0x01, 0x00, 0x01, 0x01, 0x00,
			idCodersUnpackSize,
		}, testNumber(size), []byte{
			idEnd, idEnd,
		})
	}

	tables := []struct {
		name    string
		archive []byte
		wantErr error
	}{
		{
			name:    "reproducer",
			archive: testArchive(nil, reproducer),
			wantErr: errTooManyFiles,
		},
		{
			name:    "plain",
			archive: testArchive(nil, header),
			wantErr: errStreamMismatch,
		},
		{
			name:    "encoded",
			archive: testArchive(header, encoded(maxHeaderSize)),
			wantErr: errStreamMismatch,
		},
		{
			name:    "encoded too large",
			archive: testArchive(header, encoded(1<<40)), // 1 TiB
			wantErr: errHeaderTooLarge,
		},
	}

	for _, table := range tables {
		t.Run(table.name, func(t *testing.T) {
			testAllocs(t, func() {
				_, err := NewReader(bytes.NewReader(table.archive), int64(len(table.archive)))
				assert.ErrorIs(t, err, table.wantErr)
			})
		})
	}
}

// TestFilterTruncated is a file filtered with Delta or BCJ whose packed stream
// is shorter than its declared size. Reading past the end of the packed stream
// used to make both filters return no data without an error, so reading the
// file looped forever.
func TestFilterTruncated(t *testing.T) {
	t.Parallel()

	tables := []struct {
		name  string
		coder []byte
	}{
		{
			name:  "delta",
			coder: []byte{0x21, 0x03, 0x01, 0x00}, // Delta, distance 1
		},
		{
			name:  "bcj",
			coder: []byte{0x04, 0x03, 0x03, 0x01, 0x03}, // BCJ x86
		},
	}

	for _, table := range tables {
		t.Run(table.name, func(t *testing.T) {
			t.Parallel()

			header := slices.Concat(
				[]byte{
					idHeader, idMainStreamsInfo,
					idPackInfo, 0x00, 0x01, idSize, 0x04, idEnd,
					idUnpackInfo, idFolder, 0x01, 0x00,
					0x01, // one coder
				},
				table.coder,
				[]byte{
					idCodersUnpackSize, 0x64, idEnd, // 100 bytes
					idEnd,
					idFilesInfo, 0x01, idEnd,
					idEnd,
				},
			)
			archive := testArchive([]byte{1, 1, 1, 1}, header)

			r, err := NewReader(bytes.NewReader(archive), int64(len(archive)))
			require.NoError(t, err)
			require.Len(t, r.File, 1)

			rc, err := r.File[0].Open()
			require.NoError(t, err)

			defer func() {
				assert.NoError(t, rc.Close())
			}()

			done := make(chan error, 1)

			go func() {
				_, err := io.Copy(io.Discard, rc)
				done <- err
			}()

			select {
			case err := <-done:
				require.ErrorIs(t, err, io.ErrUnexpectedEOF)
			case <-time.After(10 * time.Second):
				t.Fatal("reading the file didn't finish")
			}
		})
	}
}

func TestCheckPackRange(t *testing.T) {
	t.Parallel()

	tables := []struct {
		name     string
		packInfo *packInfo
		wantErr  error
	}{
		{
			name: "no pack info",
		},
		{
			name:     "within",
			packInfo: &packInfo{position: 2, size: []uint64{3, 4}},
		},
		{
			name:     "exact",
			packInfo: &packInfo{position: 2, size: []uint64{3, 5}},
		},
		{
			name:     "position beyond",
			packInfo: &packInfo{position: 11, size: []uint64{0}},
			wantErr:  errPackRange,
		},
		{
			name:     "sizes beyond",
			packInfo: &packInfo{position: 2, size: []uint64{3, 6}},
			wantErr:  errPackRange,
		},
		{
			name:     "sizes overflow",
			packInfo: &packInfo{size: []uint64{2, math.MaxUint64}},
			wantErr:  errPackRange,
		},
	}

	for _, table := range tables {
		t.Run(table.name, func(t *testing.T) {
			t.Parallel()

			si := &streamsInfo{packInfo: table.packInfo}
			assert.ErrorIs(t, si.checkPackRange(10), table.wantErr)
		})
	}
}

func TestNewReaderPackRange(t *testing.T) {
	t.Parallel()

	// One file in a folder with a single 10 byte pack stream
	header := slices.Concat([]byte{idHeader}, testHeader(slices.Concat(testPackInfo1, testUnpackInfo1), 1))

	// An encoded header declaring a pack stream far larger than the
	// archive, which is otherwise valid
	inner := slices.Concat([]byte{idHeader, idFilesInfo}, testMaxCount, []byte{idEnd, idEnd})
	encoded := []byte{
		idEncodedHeader,
		idPackInfo, 0x00, 0x01, idSize, 0xf0, 0x00, 0x00, 0x00, 0x40, idEnd, // 1 GiB
		idUnpackInfo, idFolder, 0x01, 0x00, 0x01, 0x01, 0x00,
		idCodersUnpackSize, byte(len(inner)), idEnd, //nolint:gosec
		idEnd,
	}

	tables := []struct {
		name    string
		archive []byte
		wantErr error
	}{
		{
			name:    "plain",
			archive: testArchive(make([]byte, 10), header),
		},
		{
			name:    "plain truncated",
			archive: testArchive(make([]byte, 9), header),
			wantErr: errPackRange,
		},
		{
			name:    "encoded",
			archive: testArchive(inner, encoded),
			wantErr: errPackRange,
		},
	}

	for _, table := range tables {
		t.Run(table.name, func(t *testing.T) {
			t.Parallel()

			_, err := NewReader(bytes.NewReader(table.archive), int64(len(table.archive)))
			if table.wantErr == nil {
				assert.NoError(t, err)

				return
			}

			assert.ErrorIs(t, err, table.wantErr)
		})
	}
}

//nolint:funlen
func TestReadHeaderSubStreamCRCs(t *testing.T) {
	t.Parallel()

	// Two folders, each with a single copy coder, unpacking to 10 and 20
	// bytes respectively, without the trailing idEnd so tests can append
	// folder CRC definitions.
	unpackInfo2Body := testUnpackInfo2[:len(testUnpackInfo2)-1]

	tables := []struct {
		name    string
		header  []byte
		sizes   []uint64
		crcs    []uint32
		wantErr error
	}{
		{
			name: "single-stream folder CRC in unpack info, multi-stream in substreams",
			header: testHeader(slices.Concat(
				testPackInfo2,
				unpackInfo2Body,
				[]byte{idCRC, 0x00, 0x80, 0x44, 0x33, 0x22, 0x11, idEnd},
				[]byte{
					idSubStreamsInfo,
					idNumUnpackStream, 0x01, 0x02,
					idSize, 0x04,
					idCRC, 0x01, 0x88, 0x77, 0x66, 0x55, 0xcc, 0xbb, 0xaa, 0x99,
					idEnd,
				},
			), 3),
			sizes: []uint64{10, 4, 16},
			crcs:  []uint32{0x11223344, 0x55667788, 0x99aabbcc},
		},
		{
			name: "multi-stream in substreams, single-stream folder CRC in unpack info",
			header: testHeader(slices.Concat(
				testPackInfo2,
				unpackInfo2Body,
				[]byte{idCRC, 0x00, 0x40, 0xcc, 0xbb, 0xaa, 0x99, idEnd},
				[]byte{
					idSubStreamsInfo,
					idNumUnpackStream, 0x02, 0x01,
					idSize, 0x04,
					idCRC, 0x01, 0x44, 0x33, 0x22, 0x11, 0x88, 0x77, 0x66, 0x55,
					idEnd,
				},
			), 3),
			sizes: []uint64{4, 6, 20},
			crcs:  []uint32{0x11223344, 0x55667788, 0x99aabbcc},
		},
		{
			name: "all folders have unpack CRC, multi-stream folder uses substream CRCs",
			header: testHeader(slices.Concat(
				testPackInfo2,
				unpackInfo2Body,
				[]byte{idCRC, 0x01, 0x44, 0x33, 0x22, 0x11, 0xef, 0xbe, 0xad, 0xde, idEnd},
				[]byte{
					idSubStreamsInfo,
					idNumUnpackStream, 0x01, 0x02,
					idSize, 0x04,
					idCRC, 0x01, 0x88, 0x77, 0x66, 0x55, 0xcc, 0xbb, 0xaa, 0x99,
					idEnd,
				},
			), 3),
			sizes: []uint64{10, 4, 16},
			crcs:  []uint32{0x11223344, 0x55667788, 0x99aabbcc},
		},
		{
			name: "single-stream folder without unpack CRC uses substream CRC",
			header: testHeader(slices.Concat(
				testPackInfo2,
				unpackInfo2Body,
				[]byte{idCRC, 0x00, 0x40, 0x88, 0x77, 0x66, 0x55, idEnd},
				[]byte{
					idSubStreamsInfo,
					idCRC, 0x01, 0x44, 0x33, 0x22, 0x11,
					idEnd,
				},
			), 2),
			sizes: []uint64{10, 20},
			crcs:  []uint32{0x11223344, 0x55667788},
		},
		{
			name: "zero unpack CRC still counts as defined",
			header: testHeader(slices.Concat(
				testPackInfo2,
				unpackInfo2Body,
				[]byte{idCRC, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, idEnd},
				[]byte{
					idSubStreamsInfo,
					idNumUnpackStream, 0x01, 0x02,
					idSize, 0x04,
					idCRC, 0x01, 0x88, 0x77, 0x66, 0x55, 0xcc, 0xbb, 0xaa, 0x99,
					idEnd,
				},
			), 3),
			sizes: []uint64{10, 4, 16},
			crcs:  []uint32{0x00000000, 0x55667788, 0x99aabbcc},
		},
		{
			name: "partial substream CRC bitmask with single-stream unpack CRC",
			header: testHeader(slices.Concat(
				testPackInfo2,
				unpackInfo2Body,
				[]byte{idCRC, 0x00, 0x80, 0x44, 0x33, 0x22, 0x11, idEnd},
				[]byte{
					idSubStreamsInfo,
					idNumUnpackStream, 0x01, 0x02,
					idSize, 0x04,
					idCRC, 0x00, 0x40, 0xcc, 0xbb, 0xaa, 0x99,
					idEnd,
				},
			), 3),
			sizes: []uint64{10, 4, 16},
			crcs:  []uint32{0x11223344, 0, 0x99aabbcc},
		},
		{
			name: "no substream CRCs preserves single-stream unpack CRC",
			header: testHeader(slices.Concat(
				testPackInfo2,
				unpackInfo2Body,
				[]byte{idCRC, 0x00, 0x80, 0x44, 0x33, 0x22, 0x11, idEnd},
				[]byte{
					idSubStreamsInfo,
					idNumUnpackStream, 0x01, 0x02,
					idSize, 0x04,
					idEnd,
				},
			), 3),
			sizes: []uint64{10, 4, 16},
			crcs:  []uint32{0x11223344, 0, 0},
		},
		{
			name: "empty folder before multi-stream folder",
			header: testHeader(slices.Concat(
				testPackInfo2,
				unpackInfo2Body,
				[]byte{idCRC, 0x00, 0x80, 0xef, 0xbe, 0xad, 0xde, idEnd},
				[]byte{
					idSubStreamsInfo,
					idNumUnpackStream, 0x00, 0x02,
					idSize, 0x04,
					idCRC, 0x01, 0x44, 0x33, 0x22, 0x11, 0x88, 0x77, 0x66, 0x55,
					idEnd,
				},
			), 2),
			sizes: []uint64{4, 16},
			crcs:  []uint32{0x11223344, 0x55667788},
		},
		{
			name: "unexpected substream CRC when all folders have single-stream unpack CRCs",
			header: testHeader(slices.Concat(
				testPackInfo2,
				unpackInfo2Body,
				[]byte{idCRC, 0x01, 0x44, 0x33, 0x22, 0x11, 0x88, 0x77, 0x66, 0x55, idEnd},
				[]byte{
					idSubStreamsInfo,
					idCRC, 0x01,
					idEnd,
				},
			), 2),
			wantErr: errUint64NonZero,
		},
	}

	for _, table := range tables {
		t.Run(table.name, func(t *testing.T) {
			t.Parallel()

			h, err := readHeader(bufio.NewReader(bytes.NewReader(table.header)))

			if table.wantErr != nil {
				assert.ErrorIs(t, err, table.wantErr)

				return
			}

			require.NoError(t, err)

			sizes := make([]uint64, 0, len(h.filesInfo.file))
			crcs := make([]uint32, 0, len(h.filesInfo.file))

			for _, f := range h.filesInfo.file {
				sizes = append(sizes, f.UncompressedSize)
				crcs = append(crcs, f.CRC32)
			}

			assert.Equal(t, table.sizes, sizes)
			assert.Equal(t, table.crcs, crcs)
		})
	}
}

//nolint:funlen
func TestNewReaderSubStreamCRCs(t *testing.T) {
	t.Parallel()

	// Build a valid 7-zip archive with two copy folders:
	//   - folder 0: 1 file ("a", 10 bytes), CRC stored in UnpackInfo
	//   - folder 1: 2 files ("b" 4 bytes, "c" 16 bytes), CRCs stored in SubStreamsInfo
	fileA := []byte("0123456789")
	fileB := []byte("abcd")
	fileC := []byte("efghijklmnopqrst")
	payload := slices.Concat(fileA, fileB, fileC)

	crcA := crc32.ChecksumIEEE(fileA)
	crcB := crc32.ChecksumIEEE(fileB)
	crcC := crc32.ChecksumIEEE(fileC)

	unpackInfo2Body := testUnpackInfo2[:len(testUnpackInfo2)-1]

	hdr := slices.Concat(
		[]byte{idHeader, idMainStreamsInfo},
		testPackInfo2,
		unpackInfo2Body,
		[]byte{idCRC, 0x00, 0x80},
		binary.LittleEndian.AppendUint32(nil, crcA),
		[]byte{idEnd},
		[]byte{
			idSubStreamsInfo,
			idNumUnpackStream, 0x01, 0x02,
			idSize, 0x04,
			idCRC, 0x01,
		},
		binary.LittleEndian.AppendUint32(nil, crcB),
		binary.LittleEndian.AppendUint32(nil, crcC),
		[]byte{idEnd, idEnd},
		[]byte{
			idFilesInfo, 0x03,
			idName, 0x0d, 0x00,
			'a', 0x00, 0x00, 0x00,
			'b', 0x00, 0x00, 0x00,
			'c', 0x00, 0x00, 0x00,
			idEnd, idEnd,
		},
	)

	archive := testArchive(payload, hdr)

	r, err := NewReader(bytes.NewReader(archive), int64(len(archive)))
	require.NoError(t, err)
	require.Len(t, r.File, 3)

	want := []struct {
		name string
		data []byte
		crc  uint32
	}{
		{"a", fileA, crcA},
		{"b", fileB, crcB},
		{"c", fileC, crcC},
	}

	for i, w := range want {
		f := r.File[i]
		assert.Equal(t, w.name, f.Name)
		assert.Equal(t, w.crc, f.CRC32)

		rc, err := f.Open()
		require.NoError(t, err)

		got, err := io.ReadAll(rc)
		require.NoError(t, err)
		require.NoError(t, rc.Close())

		assert.Equal(t, w.data, got)
		assert.Equal(t, f.CRC32, crc32.ChecksumIEEE(got))
	}
}

// TestNewReaderManyFolders is from GHSA-px2m-xq55-6489, an archive with one
// file in each of many folders. Finding the folder of each file used to add
// up the streams of all of the previous folders, so opening it took time
// proportional to the number of files multiplied by the number of folders.
func TestNewReaderManyFolders(t *testing.T) {
	t.Parallel()

	const folders = 1 << 18

	// Each folder is one byte copied from its own pack stream
	packed := make([]byte, folders)
	for i := range packed {
		packed[i] = byte(i)
	}

	count := testNumber(folders)
	header := slices.Concat(
		[]byte{idHeader, idMainStreamsInfo, idPackInfo, 0x00}, count, []byte{idSize},
		bytes.Repeat([]byte{0x01}, folders),
		[]byte{idEnd, idUnpackInfo, idFolder}, count, []byte{0x00},
		bytes.Repeat([]byte{0x01, 0x01, 0x00}, folders), // one copy coder
		[]byte{idCodersUnpackSize}, bytes.Repeat([]byte{0x01}, folders),
		[]byte{idEnd, idSubStreamsInfo, idNumUnpackStream},
		bytes.Repeat([]byte{0x01}, folders),
		[]byte{idEnd, idEnd, idFilesInfo}, count, []byte{idEnd, idEnd},
	)
	archive := testArchive(packed, header)

	done := make(chan struct{})

	var (
		r   *Reader
		err error
	)

	go func() {
		defer close(done)

		r, err = NewReader(bytes.NewReader(archive), int64(len(archive)))
	}()

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("opening the archive didn't finish")
	}

	require.NoError(t, err)
	require.Len(t, r.File, folders)

	for i, f := range r.File {
		require.Equal(t, i, f.folder)
	}

	// Each file is read from its own folder's pack stream
	for _, i := range []int{0, 1, folders / 2, folders - 1} {
		rc, err := r.File[i].Open()
		require.NoError(t, err)

		got, err := io.ReadAll(rc)
		require.NoError(t, err)
		require.NoError(t, rc.Close())
		assert.Equal(t, []byte{byte(i)}, got) //nolint:gosec
	}
}

// TestNewReaderPPMdMemory is the reproducer from GHSA-m9r3-2x4v-q8vh, an
// encoded header compressed with PPMd declaring the largest memory size the
// decoder accepts. Its heap size calculation overflowed and NewReader
// panicked.
func TestNewReaderPPMdMemory(t *testing.T) {
	t.Parallel()

	archive, err := hex.DecodeString("" +
		"377abcaf271c00042b0fbdfd00000000000000001a0000000000000055" +
		"1d67a017060001090000070b010001230304010502dbffffff0c010000")
	require.NoError(t, err)

	_, err = NewReader(bytes.NewReader(archive), int64(len(archive)))
	require.ErrorContains(t, err, "ppmd: memory size too large")
}
