package sevenzip

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"math/bits"
	"slices"
	"time"

	"github.com/bodgit/sevenzip/internal/util"
	"github.com/bodgit/windows"
	"golang.org/x/text/encoding/unicode"
	"golang.org/x/text/transform"
)

const (
	idEnd = iota
	idHeader
	idArchiveProperties
	idAdditionalStreamsInfo
	idMainStreamsInfo
	idFilesInfo
	idPackInfo
	idUnpackInfo
	idSubStreamsInfo
	idSize
	idCRC
	idFolder
	idCodersUnpackSize
	idNumUnpackStream
	idEmptyStream
	idEmptyFile
	idAnti
	idName
	idCTime
	idATime
	idMTime
	idWinAttributes
	idComment
	idEncodedHeader
	idStartPos
	idDummy
)

var (
	errUnexpectedID           = errors.New("sevenzip: unexpected id")
	errMissingUnpackInfo      = errors.New("sevenzip: missing unpack info")
	errWrongNumberOfFilenames = errors.New("sevenzip: wrong number of filenames")
	errPropertyLength         = errors.New("sevenzip: property length mismatch")
	errUint64NonZero          = errors.New("sevenzip: uint64 value must be non-zero")
	errUint64TooLarge         = errors.New("sevenzip: uint64 value too large")
	errInvalidBindPair        = errors.New("sevenzip: invalid bind pair")
	errStreamMismatch         = errors.New("sevenzip: number of files and streams do not match")
	errMissingSubStreamSizes  = errors.New("sevenzip: missing substream sizes")
	errSubStreamSizes         = errors.New("sevenzip: substream sizes exceed folder size")
	errInvalidPackedStream    = errors.New("sevenzip: invalid packed stream")
	errMissingPackInfo        = errors.New("sevenzip: missing pack info")
	errPackStreamMismatch     = errors.New("sevenzip: number of folder and pack streams do not match")
	errPackRange              = errors.New("sevenzip: pack streams exceed archive")
	errTooManyCoders          = errors.New("sevenzip: too many coders in folder")
	errTooManyCoderStreams    = errors.New("sevenzip: too many coder streams in folder")
	errTooManyFiles           = errors.New("sevenzip: too many files")
	errTooManyFolders         = errors.New("sevenzip: too many folders")
	errTooManyStreams         = errors.New("sevenzip: too many streams")
	errTooManyPackStreams     = errors.New("sevenzip: too many packed streams")
	errHeaderTooLarge         = errors.New("sevenzip: header too large")
	errCoderPropertiesSize    = errors.New("sevenzip: coder properties too large")
)

const (
	// maxCoders and maxCoderStreams are the limits 7-Zip places on the
	// number of coders, and their streams, in a folder.
	maxCoders       = 64
	maxCoderStreams = 64

	// maxCoderProperties is the most property bytes a coder can have. The
	// largest of any supported method is AES with 34 bytes, the rest have
	// a handful at most.
	maxCoderProperties = 1 << 10

	// maxFiles is the most files an archive can have. Allocations grow with
	// the header data read, but a compressed header can describe a vast
	// number of files in very little space, so the count needs a hard
	// limit too. Each folder and each stream holds at least one file, so
	// they share the same limit.
	maxFiles   = 1 << 20
	maxFolders = maxFiles
	maxStreams = maxFiles

	// maxPackStreams allows for BCJ2, which needs four packed streams for
	// each folder.
	maxPackStreams = 4 * maxFolders

	// maxHeaderSize is the largest an encoded header can be once decoded.
	// A compressed header can declare almost any size in very little
	// space, and while allocations grow with the data read, some grow by
	// more than the data itself.
	maxHeaderSize = 1 << 28
)

func checkUint64(v uint64, nonZero bool) error {
	if nonZero && v == 0 {
		return errUint64NonZero
	}

	// Ensure the value does not exceed math.MaxInt to prevent implicit
	// conversion panics when passed to make() on 32-bit architectures,
	// and limit it to math.MaxUint32 to prevent slice allocation panics
	// on 64-bit architectures.
	if v > uint64(math.MaxInt) || v > math.MaxUint32 {
		return errUint64TooLarge
	}

	return nil
}

func readUint64(r io.ByteReader) (uint64, error) {
	b, err := r.ReadByte()
	if err != nil {
		return 0, fmt.Errorf("readUint64: ReadByte error: %w", err)
	}

	l := bits.LeadingZeros8(^b)

	var v uint64
	if l < 7 {
		v |= uint64(b&((1<<(8-l))-1)) << (8 * l)
	}

	for i := range l {
		b, err := r.ReadByte()
		if err != nil {
			return 0, fmt.Errorf("readUint64: ReadByte error: %w", err)
		}

		v |= uint64(b) << (8 * i)
	}

	return v, nil
}

// readUint64Bounded is for values that are ultimately used as the length
// argument of a slice. Fuzzing can generate lengths that will cause a panic.
func readUint64Bounded(r io.ByteReader, nonZero bool) (uint64, error) {
	v, err := readUint64(r)
	if err != nil {
		return 0, err
	}

	if err := checkUint64(v, nonZero); err != nil {
		return 0, err
	}

	return v, nil
}

func readBool(r io.ByteReader, count uint64) ([]bool, error) {
	if err := checkUint64(count, true); err != nil {
		return nil, err
	}

	// Preallocate with a maximum initial capacity of 1024 to prevent memory DoS
	// on invalid high counts. Growth via append has negligible performance impact
	// because 7z decompression CPU cycles dominate total execution time.
	defined := make([]bool, 0, min(count, 1024))

	var b, mask byte
	for range count {
		if mask == 0 {
			var err error

			b, err = r.ReadByte()
			if err != nil {
				return nil, fmt.Errorf("readBool: ReadByte error: %w", err)
			}

			mask = 0x80
		}

		defined = append(defined, (b&mask) != 0)
		mask >>= 1
	}

	return defined, nil
}

// readOptionalBool reads a vector of count booleans which may be replaced by a
// single byte marking them all as true, in which case nil is returned rather
// than allocating count booleans that aren't backed by any data.
func readOptionalBool(r io.ByteReader, count uint64) ([]bool, error) {
	if err := checkUint64(count, true); err != nil {
		return nil, err
	}

	all, err := r.ReadByte()
	if err != nil {
		return nil, fmt.Errorf("readOptionalBool: ReadByte error: %w", err)
	}

	if all == 0 {
		return readBool(r, count)
	}

	return nil, nil
}

func readSizes(r io.ByteReader, count uint64) ([]uint64, error) {
	if err := checkUint64(count, true); err != nil {
		return nil, err
	}

	// Preallocate with a maximum initial capacity of 1024 to prevent memory DoS
	// on invalid high counts. Growth via append has negligible performance impact
	// because 7z decompression CPU cycles dominate total execution time.
	sizes := make([]uint64, 0, min(count, 1024))

	for range count {
		size, err := readUint64(r)
		if err != nil {
			return nil, err
		}

		sizes = append(sizes, size)
	}

	return sizes, nil
}

// readCRC reads count optional CRCs, returning them along with which of them
// are defined, where nil means all of them are.
func readCRC(r util.Reader, count uint64) ([]uint32, []bool, error) {
	if err := checkUint64(count, true); err != nil {
		return nil, nil, err
	}

	defined, err := readOptionalBool(r, count)
	if err != nil {
		return nil, nil, err
	}

	crcs := make([]uint32, 0, min(count, 1024))

	for i := range count {
		var crc uint32

		if defined == nil || defined[i] {
			if err := binary.Read(r, binary.LittleEndian, &crc); err != nil {
				return nil, nil, fmt.Errorf("readCRC: Read error: %w", err)
			}
		}

		crcs = append(crcs, crc)
	}

	return crcs, defined, nil
}

//nolint:cyclop
func readPackInfo(r util.Reader) (*packInfo, error) {
	p := new(packInfo)

	var err error

	p.position, err = readUint64(r)
	if err != nil {
		return nil, err
	}

	p.streams, err = readUint64Bounded(r, true)
	if err != nil {
		return nil, err
	}

	if p.streams > maxPackStreams {
		return nil, errTooManyPackStreams
	}

	id, err := r.ReadByte()
	if err != nil {
		return nil, fmt.Errorf("readPackInfo: ReadByte error: %w", err)
	}

	if id == idSize {
		if p.size, err = readSizes(r, p.streams); err != nil {
			return nil, err
		}

		id, err = r.ReadByte()
		if err != nil {
			return nil, fmt.Errorf("readPackInfo: ReadByte error: %w", err)
		}
	}

	if id == idCRC {
		if p.digest, _, err = readCRC(r, p.streams); err != nil {
			return nil, err
		}

		id, err = r.ReadByte()
		if err != nil {
			return nil, fmt.Errorf("readPackInfo: ReadByte error: %w", err)
		}
	}

	if id != idEnd {
		return nil, errUnexpectedID
	}

	return p, nil
}

func readCoder(r util.Reader) (*coder, error) {
	c := new(coder)

	v, err := r.ReadByte()
	if err != nil {
		return nil, fmt.Errorf("readCoder: ReadByte error: %w", err)
	}

	c.id = make([]byte, v&0xf)
	if _, err := io.ReadFull(r, c.id); err != nil {
		return nil, fmt.Errorf("readCoder: ReadFull error: %w", err)
	}

	if v&0x10 != 0 {
		c.in, err = readUint64Bounded(r, true)
		if err != nil {
			return nil, err
		}

		c.out, err = readUint64Bounded(r, true)
		if err != nil {
			return nil, err
		}
	} else {
		c.in, c.out = 1, 1
	}

	if v&0x20 != 0 {
		size, err := readUint64Bounded(r, true)
		if err != nil {
			return nil, err
		}

		if size > maxCoderProperties {
			return nil, errCoderPropertiesSize
		}

		c.properties = make([]byte, size)
		if _, err := io.ReadFull(r, c.properties); err != nil {
			return nil, fmt.Errorf("readCoder: ReadFull error: %w", err)
		}
	}

	return c, nil
}

//nolint:cyclop,funlen,gocognit
func readFolder(r util.Reader) (*folder, error) {
	f := new(folder)

	coders, err := readUint64Bounded(r, true)
	if err != nil {
		return nil, err
	}

	if coders > maxCoders {
		return nil, errTooManyCoders
	}

	f.coder = make([]*coder, 0, coders)

	for range coders {
		coder, err := readCoder(r)
		if err != nil {
			return nil, err
		}

		f.coder = append(f.coder, coder)

		f.in += coder.in
		f.out += coder.out

		// Each coder has at most maxCoderStreams streams so this can't
		// overflow. The stream counts size several slices, so limit them
		if f.in > maxCoderStreams || f.out > maxCoderStreams {
			return nil, errTooManyCoderStreams
		}
	}

	if err := checkUint64(f.in, true); err != nil {
		return nil, err
	}

	if err := checkUint64(f.out, true); err != nil {
		return nil, err
	}

	if f.in < f.out {
		return nil, errInvalidBindPair
	}

	bindPairs := f.out - 1

	f.bindPair = make([]*bindPair, 0, bindPairs)

	for range bindPairs {
		in, err := readUint64Bounded(r, false)
		if err != nil {
			return nil, err
		}

		out, err := readUint64Bounded(r, false)
		if err != nil {
			return nil, err
		}

		if in >= f.in || out >= f.out {
			return nil, errInvalidBindPair
		}

		f.bindPair = append(f.bindPair, &bindPair{
			in:  in,
			out: out,
		})
	}

	f.packedStreams = f.in - bindPairs

	if f.packedStreams == 1 {
		f.packed = []uint64{}
		for i := range f.in {
			if f.findInBindPair(i) == nil {
				f.packed = append(f.packed, i)
			}
		}
	} else {
		f.packed = make([]uint64, f.packedStreams)
		for i := range f.packedStreams {
			if f.packed[i], err = readUint64(r); err != nil {
				return nil, err
			}
		}
	}

	// Each packed stream must be an input, and there must be exactly the
	// expected number of them otherwise the pack sizes will be misread
	if uint64(len(f.packed)) != f.packedStreams || slices.ContainsFunc(f.packed, func(i uint64) bool {
		return i >= f.in
	}) {
		return nil, errInvalidPackedStream
	}

	return f, nil
}

//nolint:cyclop,funlen,gocognit
func readUnpackInfo(r util.Reader) (*unpackInfo, error) {
	u := new(unpackInfo)

	if id, err := r.ReadByte(); err != nil || id != idFolder {
		if err != nil {
			return nil, fmt.Errorf("readUnpackInfo: ReadByte error: %w", err)
		}

		return nil, errUnexpectedID
	}

	folders, err := readUint64Bounded(r, true)
	if err != nil {
		return nil, err
	}

	if folders > maxFolders {
		return nil, errTooManyFolders
	}

	external, err := r.ReadByte()
	if err != nil {
		return nil, fmt.Errorf("readUnpackInfo: ReadByte error: %w", err)
	}

	if external > 0 {
		/*
			_, err := readUint64(r)
			if err != nil {
				return nil, err
			}
		*/
		// TODO Apparently we seek to this read offset and read the
		// folder information from there. Not clear if the offset is
		// absolute for the whole file, or relative to some known
		// position in the file. Cowardly waiting for an example
		return nil, errors.New("sevenzip: TODO readUnpackInfo external") //nolint:err113
	}

	u.folder = make([]*folder, 0, min(folders, 1024))

	for range folders {
		folder, err := readFolder(r)
		if err != nil {
			return nil, err
		}

		u.folder = append(u.folder, folder)
	}

	if id, err := r.ReadByte(); err != nil || id != idCodersUnpackSize {
		if err != nil {
			return nil, fmt.Errorf("readUnpackInfo: ReadByte error: %w", err)
		}

		return nil, errUnexpectedID
	}

	for _, f := range u.folder {
		total := uint64(0)
		for _, c := range f.coder {
			total += c.out
		}

		if err := checkUint64(total, true); err != nil {
			return nil, err
		}

		f.size = make([]uint64, total)
		for i := range f.size {
			if f.size[i], err = readUint64(r); err != nil {
				return nil, err
			}
		}
	}

	id, err := r.ReadByte()
	if err != nil {
		return nil, fmt.Errorf("readUnpackInfo: ReadByte error: %w", err)
	}

	if id == idCRC {
		if u.digest, u.digestDefined, err = readCRC(r, folders); err != nil {
			return nil, err
		}

		id, err = r.ReadByte()
		if err != nil {
			return nil, fmt.Errorf("readUnpackInfo: ReadByte error: %w", err)
		}
	}

	if id != idEnd {
		return nil, errUnexpectedID
	}

	return u, nil
}

// readSubStreamSizes appends the sizes of the n streams in a folder of the
// given size to sizes. Only the first n-1 sizes are stored, the last is
// whatever remains of the folder.
func readSubStreamSizes(r util.Reader, sizes []uint64, n, folderSize uint64) ([]uint64, error) {
	if n == 0 {
		return sizes, nil
	}

	var total uint64

	for range n - 1 {
		size, err := readUint64(r)
		if err != nil {
			return nil, err
		}

		// Check the total doesn't overflow
		if total+size < total {
			return nil, errSubStreamSizes
		}

		total += size
		sizes = append(sizes, size)
	}

	if total > folderSize {
		return nil, errSubStreamSizes
	}

	return append(sizes, folderSize-total), nil
}

// countStreams returns the total number of streams in the folders, checking
// each value first so the total can't overflow.
func countStreams(streams []uint64) (uint64, error) {
	var total uint64

	for _, v := range streams {
		if v > maxStreams-total {
			return 0, errTooManyStreams
		}

		total += v
	}

	return total, nil
}

// readSubStreamDigests reads the substream CRCs for folders that do not
// already have a single-stream folder CRC in unpack, returning a per-stream
// slice aligned with all streams across all folders.
func readSubStreamDigests(r util.Reader, streams []uint64, unpack *unpackInfo, files uint64) ([]uint32, error) {
	var count uint64

	for i, n := range streams {
		if n != 1 || !unpack.hasDigest(i) {
			count += n
		}
	}

	subDigests, _, err := readCRC(r, count)
	if err != nil {
		return nil, err
	}

	digests := make([]uint32, 0, min(files, 1024))

	for i, n := range streams {
		if n == 1 && unpack.hasDigest(i) {
			digests = append(digests, unpack.digest[i])
		} else {
			digests = append(digests, subDigests[:n]...)
			subDigests = subDigests[n:]
		}
	}

	return digests, nil
}

//nolint:cyclop,funlen
func readSubStreamsInfo(r util.Reader, unpack *unpackInfo) (*subStreamsInfo, error) {
	s := new(subStreamsInfo)

	id, err := r.ReadByte()
	if err != nil {
		return nil, fmt.Errorf("readSubStreamsInfo: ReadByte error: %w", err)
	}

	s.streams = make([]uint64, len(unpack.folder))
	if id == idNumUnpackStream {
		for i := range s.streams {
			if s.streams[i], err = readUint64(r); err != nil {
				return nil, err
			}
		}

		id, err = r.ReadByte()
		if err != nil {
			return nil, fmt.Errorf("readSubStreamsInfo: ReadByte error: %w", err)
		}
	} else {
		for i := range s.streams {
			s.streams[i] = 1
		}
	}

	files, err := countStreams(s.streams)
	if err != nil {
		return nil, err
	}

	// countStreams has checked the total can't overflow
	s.end = make([]uint64, len(s.streams))
	for i, total := 0, uint64(0); i < len(s.streams); i++ {
		total += s.streams[i]
		s.end[i] = total
	}

	// Sizes are required if any folder has more than one stream
	if id != idSize && slices.ContainsFunc(s.streams, func(v uint64) bool { return v > 1 }) {
		return nil, errMissingSubStreamSizes
	}

	if id == idSize {
		s.size = make([]uint64, 0, min(files, 1024))

		for i := range s.streams {
			if s.size, err = readSubStreamSizes(r, s.size, s.streams[i], unpack.folder[i].unpackSize()); err != nil {
				return nil, err
			}
		}

		id, err = r.ReadByte()
		if err != nil {
			return nil, fmt.Errorf("readSubStreamsInfo: ReadByte error: %w", err)
		}
	}

	if id == idCRC {
		if s.digest, err = readSubStreamDigests(r, s.streams, unpack, files); err != nil {
			return nil, err
		}

		id, err = r.ReadByte()
		if err != nil {
			return nil, fmt.Errorf("readSubStreamsInfo: ReadByte error: %w", err)
		}
	}

	if id != idEnd {
		return nil, errUnexpectedID
	}

	return s, nil
}

//nolint:cyclop
func readStreamsInfo(r util.Reader) (*streamsInfo, error) {
	s := new(streamsInfo)

	id, err := r.ReadByte()
	if err != nil {
		return nil, fmt.Errorf("readStreamsInfo: ReadByte error: %w", err)
	}

	if id == idPackInfo {
		if s.packInfo, err = readPackInfo(r); err != nil {
			return nil, err
		}

		id, err = r.ReadByte()
		if err != nil {
			return nil, fmt.Errorf("readStreamsInfo: ReadByte error: %w", err)
		}
	}

	if id == idUnpackInfo {
		if s.unpackInfo, err = readUnpackInfo(r); err != nil {
			return nil, err
		}

		id, err = r.ReadByte()
		if err != nil {
			return nil, fmt.Errorf("readStreamsInfo: ReadByte error: %w", err)
		}
	}

	if id == idSubStreamsInfo {
		if s.unpackInfo == nil {
			return nil, errMissingUnpackInfo
		}

		if s.subStreamsInfo, err = readSubStreamsInfo(r, s.unpackInfo); err != nil {
			return nil, err
		}

		id, err = r.ReadByte()
		if err != nil {
			return nil, fmt.Errorf("readStreamsInfo: ReadByte error: %w", err)
		}
	}

	if id != idEnd {
		return nil, errUnexpectedID
	}

	if err := s.checkPackStreams(); err != nil {
		return nil, err
	}

	return s, nil
}

// checkPackStreams ensures there is exactly one pack stream with a size for
// each packed stream across all of the folders.
func (si *streamsInfo) checkPackStreams() error {
	if si.unpackInfo == nil {
		return nil
	}

	var streams uint64
	for _, f := range si.unpackInfo.folder {
		streams += f.packedStreams
	}

	if si.packInfo == nil || si.packInfo.size == nil {
		return errMissingPackInfo
	}

	if streams != uint64(len(si.packInfo.size)) {
		return errPackStreamMismatch
	}

	// Work out where each folder's pack streams start, once, rather than
	// adding up the sizes of all of the previous folders on every open
	si.offset = make([]uint64, len(si.unpackInfo.folder))

	var offset, stream uint64

	for i, f := range si.unpackInfo.folder {
		si.offset[i] = offset

		for _, size := range si.packInfo.size[stream : stream+f.packedStreams] {
			offset += size
		}

		stream += f.packedStreams
	}

	return nil
}

// checkPackRange ensures the pack streams lie within the given number of bytes
// between the start header and the header, as 7-Zip does. Otherwise the
// declared sizes aren't backed by any data.
func (si *streamsInfo) checkPackRange(limit uint64) error {
	if si == nil || si.packInfo == nil {
		return nil
	}

	if si.packInfo.position > limit {
		return errPackRange
	}

	// Subtract rather than add so a large size can't overflow
	limit -= si.packInfo.position

	for _, size := range si.packInfo.size {
		if size > limit {
			return errPackRange
		}

		limit -= size
	}

	return nil
}

func readTimes(r util.Reader, count uint64) ([]time.Time, error) {
	if err := checkUint64(count, true); err != nil {
		return nil, err
	}

	defined, err := readOptionalBool(r, count)
	if err != nil {
		return nil, err
	}

	external, err := r.ReadByte()
	if err != nil {
		return nil, fmt.Errorf("readTimes: ReadByte error: %w", err)
	}

	if external > 0 {
		/*
			_, err := readUint64(r)
			if err != nil {
				return nil, err
			}
		*/
		// TODO Apparently we seek to this read offset and read the
		// folder information from there. Not clear if the offset is
		// absolute for the whole file, or relative to some known
		// position in the file. Cowardly waiting for an example
		return nil, errors.New("sevenzip: TODO readTimes external") //nolint:err113
	}

	times := make([]time.Time, 0, min(count, 1024))

	for i := range count {
		var t time.Time

		if defined == nil || defined[i] {
			var ft windows.Filetime
			if err := binary.Read(r, binary.LittleEndian, &ft); err != nil {
				return nil, fmt.Errorf("readTimes: Read error: %w", err)
			}

			t = time.Unix(0, ft.Nanoseconds()).UTC()
		}

		times = append(times, t)
	}

	return times, nil
}

func splitNull(data []byte, atEOF bool) (advance int, token []byte, err error) {
	if atEOF && len(data) == 0 {
		return 0, nil, nil
	}

	if i := bytes.IndexRune(data, rune(0)); i >= 0 {
		return i + 1, data[0:i], nil
	}

	if atEOF {
		return len(data), data, nil
	}

	return
}

func readNames(r util.Reader, count, length uint64) ([]string, error) {
	if err := checkUint64(count, true); err != nil {
		return nil, err
	}

	external, err := r.ReadByte()
	if err != nil {
		return nil, fmt.Errorf("readNames: ReadByte error: %w", err)
	}

	if external > 0 {
		/*
			_, err := readUint64(r)
			if err != nil {
				return nil, err
			}
		*/
		// TODO Apparently we seek to this read offset and read the
		// folder information from there. Not clear if the offset is
		// absolute for the whole file, or relative to some known
		// position in the file. Cowardly waiting for an example
		return nil, errors.New("sevenzip: TODO readNames external") //nolint:err113
	}

	utf16le := unicode.UTF16(unicode.LittleEndian, unicode.IgnoreBOM)
	scanner := bufio.NewScanner(transform.NewReader(io.LimitReader(r, int64(length-1)), utf16le.NewDecoder())) //nolint:gosec,lll
	scanner.Split(splitNull)

	names, i := make([]string, 0, min(count, 1024)), uint64(0)
	for scanner.Scan() {
		names = append(names, scanner.Text())
		i++
	}

	if err = scanner.Err(); err != nil {
		return nil, fmt.Errorf("readNames: Scan error: %w", err)
	}

	if i != count {
		return nil, errWrongNumberOfFilenames
	}

	return names, nil
}

func readAttributes(r util.Reader, count uint64) ([]uint32, error) {
	if err := checkUint64(count, true); err != nil {
		return nil, err
	}

	defined, err := readOptionalBool(r, count)
	if err != nil {
		return nil, err
	}

	external, err := r.ReadByte()
	if err != nil {
		return nil, fmt.Errorf("readAttributes: ReadByte error: %w", err)
	}

	if external > 0 {
		/*
			_, err := readUint64(r)
			if err != nil {
				return nil, err
			}
		*/
		// TODO Apparently we seek to this read offset and read the
		// folder information from there. Not clear if the offset is
		// absolute for the whole file, or relative to some known
		// position in the file. Cowardly waiting for an example
		return nil, errors.New("sevenzip: TODO readAttributes external") //nolint:err113
	}

	attributes := make([]uint32, 0, min(count, 1024))

	for i := range count {
		var a uint32

		if defined == nil || defined[i] {
			if err := binary.Read(r, binary.LittleEndian, &a); err != nil {
				return nil, fmt.Errorf("readAttributes: Read error: %w", err)
			}
		}

		attributes = append(attributes, a)
	}

	return attributes, nil
}

// readFilesInfo reads the file properties for the given number of streams,
// one for each file that isn't empty.
//
//nolint:cyclop,funlen,gocognit,gocyclo
func readFilesInfo(r util.Reader, streams uint64) (*filesInfo, error) {
	files, err := readUint64Bounded(r, true)
	if err != nil {
		return nil, err
	}

	if files > maxFiles {
		return nil, errTooManyFiles
	}

	// The number of files isn't backed by any data so the files can't be
	// allocated until the properties have been read and the number checked
	var (
		emptyStream, emptyFile      []bool
		emptyStreams                uint64
		created, accessed, modified []time.Time
		names                       []string
		attributes                  []uint32
	)

	for {
		property, err := r.ReadByte()
		if err != nil {
			return nil, fmt.Errorf("readFilesInfo: ReadByte error: %w", err)
		}

		if property == idEnd {
			break
		}

		length, err := readUint64Bounded(r, false)
		if err != nil {
			return nil, err
		}

		// Limit each property to its declared length so it can't
		// read into the next one
		r := &propertyReader{r: r, n: length}

		switch property {
		case idEmptyStream:
			if emptyStream, err = readBool(r, files); err != nil {
				return nil, err
			}

			emptyStreams = 0

			for _, empty := range emptyStream {
				if empty {
					emptyStreams++
				}
			}

			// Any empty files were for the previous empty streams
			emptyFile = nil
		case idEmptyFile:
			if emptyFile, err = readBool(r, emptyStreams); err != nil {
				return nil, err
			}
		case idCTime:
			if created, err = readTimes(r, files); err != nil {
				return nil, err
			}
		case idATime:
			if accessed, err = readTimes(r, files); err != nil {
				return nil, err
			}
		case idMTime:
			if modified, err = readTimes(r, files); err != nil {
				return nil, err
			}
		case idName:
			if names, err = readNames(r, files, length); err != nil {
				return nil, err
			}
		case idWinAttributes:
			if attributes, err = readAttributes(r, files); err != nil {
				return nil, err
			}
		default:
			// Skip padding (idDummy), anti-items (idAnti), comments
			// (idComment), start positions (idStartPos) and any
			// properties that aren't recognised, as 7-Zip does
			if err := skipProperty(r, length); err != nil {
				return nil, err
			}
		}

		// As 7-Zip does, reject properties with unused data
		if r.n != 0 {
			return nil, errPropertyLength
		}
	}

	// As 7-Zip does, ensure there is exactly one stream for each file
	// that isn't empty, so they can be safely mapped to each other
	if files-emptyStreams != streams {
		return nil, errStreamMismatch
	}

	// Allocate the files directly so each header isn't copied into a
	// separate File later on
	f := &filesInfo{file: make([]File, files)}

	j := 0

	for i := range f.file {
		fh := &f.file[i].FileHeader

		if emptyStream != nil && emptyStream[i] {
			fh.isEmptyStream = true

			if emptyFile != nil {
				fh.isEmptyFile = emptyFile[j]
			}

			j++
		}

		if created != nil {
			fh.Created = created[i]
		}

		if accessed != nil {
			fh.Accessed = accessed[i]
		}

		if modified != nil {
			fh.Modified = modified[i]
		}

		if names != nil {
			fh.Name = names[i]
		}

		if attributes != nil {
			fh.Attributes = attributes[i]
		}
	}

	return f, nil
}

// propertyReader limits reading to the declared length of a property.
type propertyReader struct {
	r util.Reader
	n uint64
}

func (pr *propertyReader) Read(p []byte) (int, error) {
	if pr.n == 0 {
		return 0, io.EOF
	}

	if uint64(len(p)) > pr.n {
		p = p[:pr.n]
	}

	n, err := pr.r.Read(p)
	pr.n -= uint64(n) //nolint:gosec

	return n, err //nolint:wrapcheck
}

func (pr *propertyReader) ReadByte() (byte, error) {
	if pr.n == 0 {
		return 0, io.EOF
	}

	b, err := pr.r.ReadByte()
	if err != nil {
		return 0, err //nolint:wrapcheck
	}

	pr.n--

	return b, nil
}

// skipProperty discards the data of a property that isn't needed.
func skipProperty(r io.Reader, length uint64) error {
	if err := checkUint64(length, false); err != nil {
		return err
	}

	if _, err := io.CopyN(io.Discard, r, int64(length)); err != nil { //nolint:gosec
		return fmt.Errorf("skipProperty: CopyN error: %w", err)
	}

	return nil
}

// readArchiveProperties skips over the archive properties, none of which are
// currently defined, as 7-Zip does.
func readArchiveProperties(r util.Reader) error {
	for {
		id, err := r.ReadByte()
		if err != nil {
			return fmt.Errorf("readArchiveProperties: ReadByte error: %w", err)
		}

		if id == idEnd {
			return nil
		}

		length, err := readUint64(r)
		if err != nil {
			return err
		}

		if err := skipProperty(r, length); err != nil {
			return err
		}
	}
}

//nolint:cyclop,funlen
func readHeader(r util.Reader) (*header, error) {
	h := new(header)

	id, err := r.ReadByte()
	if err != nil {
		return nil, fmt.Errorf("readHeader: ReadByte error: %w", err)
	}

	if id == idArchiveProperties {
		if err := readArchiveProperties(r); err != nil {
			return nil, err
		}

		id, err = r.ReadByte()
		if err != nil {
			return nil, fmt.Errorf("readHeader: ReadByte error: %w", err)
		}
	}

	if id == idAdditionalStreamsInfo {
		/*
			id, err = r.ReadByte()
			if err != nil {
				return nil, fmt.Errorf("readHeader: ReadByte error: %w", err)
			}
		*/
		return nil, errors.New("sevenzip: TODO idAdditionalStreamsInfo") //nolint:err113
	}

	if id == idMainStreamsInfo {
		if h.streamsInfo, err = readStreamsInfo(r); err != nil {
			return nil, err
		}

		id, err = r.ReadByte()
		if err != nil {
			return nil, fmt.Errorf("readHeader: ReadByte error: %w", err)
		}
	}

	if id == idFilesInfo {
		if h.filesInfo, err = readFilesInfo(r, h.streamsInfo.streams()); err != nil {
			return nil, err
		}

		id, err = r.ReadByte()
		if err != nil {
			return nil, fmt.Errorf("readHeader: ReadByte error: %w", err)
		}
	}

	if id != idEnd {
		return nil, errUnexpectedID
	}

	if h.filesInfo == nil {
		return h, nil
	}

	j := 0

	for i := range h.filesInfo.file {
		if h.filesInfo.file[i].isEmptyStream {
			continue
		}

		_, h.filesInfo.file[i].UncompressedSize, h.filesInfo.file[i].CRC32 = h.streamsInfo.FileFolderAndSize(j)
		j++
	}

	return h, nil
}

// streams returns the number of streams across all of the folders.
func (si *streamsInfo) streams() uint64 {
	switch {
	case si == nil || si.unpackInfo == nil:
		return 0
	case si.subStreamsInfo != nil:
		var streams uint64

		for _, n := range si.subStreamsInfo.streams {
			streams += n
		}

		return streams
	default:
		// Without substreams, each folder is a single stream
		return uint64(len(si.unpackInfo.folder))
	}
}

func readEncodedHeader(r util.Reader) (*header, error) {
	if id, err := r.ReadByte(); err != nil || id != idHeader {
		if err != nil {
			return nil, fmt.Errorf("readEncodedHeader: ReadByte error: %w", err)
		}

		return nil, errUnexpectedID
	}

	header, err := readHeader(r)
	if err != nil {
		return nil, err
	}

	return header, nil
}
