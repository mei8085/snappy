// Copyright 2011 The Snappy-Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package snappy

import (
	"encoding/binary"
	"errors"
	"io"
)

var (
	// ErrCorrupt reports that the input is invalid.
	ErrCorrupt = errors.New("snappy: corrupt input")
	// ErrTooLarge reports that the uncompressed length is too large.
	ErrTooLarge = errors.New("snappy: decoded block is too large")
	// ErrUnsupported reports that the input isn't supported.
	ErrUnsupported = errors.New("snappy: unsupported input")

	errUnsupportedLiteralLength = errors.New("snappy: unsupported literal length")
)

// DecodedLen returns the length of the decoded block.
func DecodedLen(src []byte) (int, error) {
	v, _, err := decodedLen(src)
	return v, err
}

// decodedLen returns the length of the decoded block and the number of bytes
// that the length header occupied.
func decodedLen(src []byte) (blockLen, headerLen int, err error) {
	v, n := binary.Uvarint(src)
	if n <= 0 || n > 5 || v > 0xffffffff {
		return 0, 0, ErrCorrupt
	}

	const wordSize = 32 << (^uint(0) >> 32 & 1)
	if wordSize == 32 && v > 0x7fffffff {
		return 0, 0, ErrTooLarge
	}
	return int(v), n, nil
}

const (
	decodeErrCodeCorrupt                  = 1
	decodeErrCodeUnsupportedLiteralLength = 2
)

// Decode returns the decoded form of src. The returned slice may be a sub-
// slice of dst if dst was large enough to hold the entire decoded block.
// Otherwise, a newly allocated slice will be returned.
//
// The dst and src must not overlap. It is valid to pass a nil dst.
//
// Decode handles the Snappy block format, not the Snappy stream format.
func Decode(dst, src []byte) ([]byte, error) {
	dLen, s, err := decodedLen(src)
	if err != nil {
		return nil, err
	}
	if dLen <= len(dst) {
		dst = dst[:dLen]
	} else {
		dst = make([]byte, dLen)
	}
	switch decode(dst, src[s:]) {
	case 0:
		return dst, nil
	case decodeErrCodeUnsupportedLiteralLength:
		return nil, errUnsupportedLiteralLength
	}
	return nil, ErrCorrupt
}

// NewReader returns a new Reader that decompresses from r, using the framing
// format described at
// https://github.com/google/snappy/blob/master/framing_format.txt
func NewReader(r io.Reader) *Reader {
	return &Reader{
		src:     &countingReader{r: r},
		decoded: make([]byte, maxBlockSize),
		buf:     make([]byte, maxEncodedLenOfMaxBlockSize+checksumSize),
	}
}

// Reader is an io.Reader that can read Snappy-compressed bytes.
//
// Reader handles the Snappy stream format, not the Snappy block format.
type Reader struct {
	// src is the underlying source wrapped so that the number of compressed
	// input bytes consumed is known for first-error diagnostics.
	src *countingReader

	err  error
	diag *DiagnosticError

	decoded []byte
	buf     []byte
	// decoded[i:j] contains decoded bytes that have not yet been passed on.
	i, j       int
	readHeader bool

	// chunkSeq is the number of chunk headers fully parsed so far; it is
	// also the zero-based index of the next chunk to parse (the stream
	// identifier is chunk 0).
	chunkSeq int64
	// blockSeq is the zero-based ordinal assigned to the current or next
	// data block (chunk type 0x00 or 0x01).
	blockSeq int64
	// verifiedBytes is the cumulative number of output bytes from data
	// blocks whose checksums have verified.
	verifiedBytes int64
}

// countingReader counts the bytes read from the underlying io.Reader,
// including bytes returned together with an error. The counter is the only
// per-stream diagnostic state besides a few scalars; it never buffers the
// stream.
type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// Reset discards any buffered data, resets all state, and switches the Snappy
// reader to read from r. This permits reusing a Reader rather than allocating
// a new one.
func (r *Reader) Reset(reader io.Reader) {
	r.src = &countingReader{r: reader}
	r.err = nil
	r.diag = nil
	r.i = 0
	r.j = 0
	r.readHeader = false
	r.chunkSeq = 0
	r.blockSeq = 0
	r.verifiedBytes = 0
}

// Err returns the terminal error from the most recent Read or ReadByte call.
// It is nil before the first read and returns io.EOF once the stream has been
// consumed completely. After a framing failure it returns the same
// *DiagnosticError that Read and ReadByte return; use Diagnostic for the
// structured first-error diagnosis.
func (r *Reader) Err() error {
	return r.err
}

// Diagnostic returns the first framing error diagnostic recorded by this
// Reader, or nil if no frame failure has occurred. The returned value is the
// same *DiagnosticError returned by Read/ReadByte after the first failure and
// remains stable across subsequent reads until Reset is called.
func (r *Reader) Diagnostic() *DiagnosticError {
	return r.diag
}

// readFull reads exactly len(p) bytes from the compressed input. It returns
// the error from io.ReadFull unchanged: io.EOF only when no bytes were read
// and io.ErrUnexpectedEOF when a read was cut short.
func (r *Reader) readFull(p []byte) error {
	_, err := io.ReadFull(r.src, p)
	return err
}

// fail records the first framing diagnostic and makes it the Reader's
// terminal error. Existing diagnostics are never overwritten, so the first
// failure stays the reported one. chunkIndex is the zero-based index of the
// chunk being parsed (the stream identifier is chunk 0).
func (r *Reader) fail(kind FrameErrorKind, chunkStart, declaredEnd int64, chunkType byte, block, chunkIndex int64, cause error) *DiagnosticError {
	if r.diag != nil {
		return r.diag
	}
	d := &DiagnosticError{
		Kind:          kind,
		Type:          kind,
		Offset:        chunkStart,
		Position:      chunkStart,
		End:           declaredEnd,
		BlockIndex:    block,
		ChunkIndex:    chunkIndex,
		VerifiedBytes: r.verifiedBytes,
		Consumed:      r.src.n,
		ChunkType:     chunkType,
		Err:           cause,

		Start:       chunkStart,
		ChunkOffset: chunkStart,
		Block:       block,
		BlockNum:    block,
		ValidBytes:  r.verifiedBytes,
		OutputBytes: r.verifiedBytes,
	}
	r.diag = d
	r.err = d
	return d
}

// failRead classifies a failed fixed-length read of a chunk header, checksum
// or payload and records the corresponding diagnostic. The original read
// error is retained in the error chain so callers can still match
// io.EOF / io.ErrUnexpectedEOF with errors.Is.
func (r *Reader) failRead(readErr error, chunkStart, declaredEnd int64, chunkType byte, block, chunkIndex int64) *DiagnosticError {
	if errors.Is(readErr, io.EOF) || errors.Is(readErr, io.ErrUnexpectedEOF) {
		cause := error(ErrTruncated)
		if readErr != nil {
			cause = errors.Join(ErrTruncated, readErr)
		}
		return r.fail(FrameErrorTruncated, chunkStart, declaredEnd, chunkType, block, chunkIndex, cause)
	}
	return r.fail(FrameErrorIO, chunkStart, declaredEnd, chunkType, block, chunkIndex, readErr)
}

func (r *Reader) fill() error {
	for r.i >= r.j {
		// chunkIndex is the zero-based ordinal of the chunk about to be
		// parsed (the stream identifier is chunk 0). chunkStart is the
		// compressed-input offset of this chunk's 4-byte header, i.e. the
		// beginning of the segment being parsed.
		chunkIndex := r.chunkSeq
		chunkStart := r.src.n
		if err := r.readFull(r.buf[:chunkHeaderSize]); err != nil {
			// A bare io.EOF with no bytes consumed marks a clean end of
			// the stream at a chunk boundary.
			if errors.Is(err, io.EOF) && r.src.n == chunkStart {
				r.err = io.EOF
				return r.err
			}
			// A partial or otherwise short header read is a truncated
			// segment; the header type/length are unknown.
			return r.failRead(err, chunkStart, chunkStart+chunkHeaderSize, 0, r.blockSeq, chunkIndex)
		}
		chunkType := r.buf[0]

		if !r.readHeader {
			if chunkType != chunkTypeStreamIdentifier {
				chunkLen := int(r.buf[1]) | int(r.buf[2])<<8 | int(r.buf[3])<<16
				return r.fail(FrameErrorCorrupt, chunkStart, chunkStart+chunkHeaderSize+int64(chunkLen), chunkType, r.blockSeq, chunkIndex, ErrCorrupt)
			}
			r.readHeader = true
		}
		r.chunkSeq++

		chunkLen := int(r.buf[1]) | int(r.buf[2])<<8 | int(r.buf[3])<<16
		declaredEnd := chunkStart + chunkHeaderSize + int64(chunkLen)
		if chunkLen > len(r.buf) {
			return r.fail(FrameErrorUnsupported, chunkStart, declaredEnd, chunkType, r.blockSeq, chunkIndex, ErrUnsupported)
		}

		// The chunk types are specified at
		// https://github.com/google/snappy/blob/master/framing_format.txt
		switch chunkType {
		case chunkTypeCompressedData:
			// Section 4.2. Compressed data (chunk type 0x00).
			block := r.blockSeq
			r.blockSeq++
			if chunkLen < checksumSize {
				return r.fail(FrameErrorTruncated, chunkStart, declaredEnd, chunkType, block, chunkIndex, ErrTruncated)
			}
			buf := r.buf[:chunkLen]
			if err := r.readFull(buf); err != nil {
				return r.failRead(err, chunkStart, declaredEnd, chunkType, block, chunkIndex)
			}
			checksum := uint32(buf[0]) | uint32(buf[1])<<8 | uint32(buf[2])<<16 | uint32(buf[3])<<24
			buf = buf[checksumSize:]

			n, err := DecodedLen(buf)
			if err != nil {
				return r.fail(FrameErrorCorrupt, chunkStart, declaredEnd, chunkType, block, chunkIndex, err)
			}
			if n > len(r.decoded) {
				return r.fail(FrameErrorCorrupt, chunkStart, declaredEnd, chunkType, block, chunkIndex, ErrCorrupt)
			}
			if _, err := Decode(r.decoded, buf); err != nil {
				return r.fail(FrameErrorCorrupt, chunkStart, declaredEnd, chunkType, block, chunkIndex, err)
			}
			if crc(r.decoded[:n]) != checksum {
				return r.fail(FrameErrorChecksum, chunkStart, declaredEnd, chunkType, block, chunkIndex, ErrChecksum)
			}
			r.verifiedBytes += int64(n)
			r.i, r.j = 0, n
			continue

		case chunkTypeUncompressedData:
			// Section 4.3. Uncompressed data (chunk type 0x01).
			block := r.blockSeq
			r.blockSeq++
			if chunkLen < checksumSize {
				return r.fail(FrameErrorTruncated, chunkStart, declaredEnd, chunkType, block, chunkIndex, ErrTruncated)
			}
			buf := r.buf[:checksumSize]
			if err := r.readFull(buf); err != nil {
				return r.failRead(err, chunkStart, declaredEnd, chunkType, block, chunkIndex)
			}
			checksum := uint32(buf[0]) | uint32(buf[1])<<8 | uint32(buf[2])<<16 | uint32(buf[3])<<24
			// Read directly into r.decoded instead of via r.buf.
			n := chunkLen - checksumSize
			if n > len(r.decoded) {
				return r.fail(FrameErrorCorrupt, chunkStart, declaredEnd, chunkType, block, chunkIndex, ErrCorrupt)
			}
			if err := r.readFull(r.decoded[:n]); err != nil {
				return r.failRead(err, chunkStart, declaredEnd, chunkType, block, chunkIndex)
			}
			if crc(r.decoded[:n]) != checksum {
				return r.fail(FrameErrorChecksum, chunkStart, declaredEnd, chunkType, block, chunkIndex, ErrChecksum)
			}
			r.verifiedBytes += int64(n)
			r.i, r.j = 0, n
			continue

		case chunkTypeStreamIdentifier:
			// Section 4.1. Stream identifier (chunk type 0xff).
			if chunkLen != len(magicBody) {
				return r.fail(FrameErrorCorrupt, chunkStart, declaredEnd, chunkType, r.blockSeq, chunkIndex, ErrCorrupt)
			}
			if err := r.readFull(r.buf[:len(magicBody)]); err != nil {
				return r.failRead(err, chunkStart, declaredEnd, chunkType, r.blockSeq, chunkIndex)
			}
			for i := 0; i < len(magicBody); i++ {
				if r.buf[i] != magicBody[i] {
					return r.fail(FrameErrorCorrupt, chunkStart, declaredEnd, chunkType, r.blockSeq, chunkIndex, ErrCorrupt)
				}
			}
			continue
		}

		if chunkType <= 0x7f {
			// Section 4.5. Reserved unskippable chunks (chunk types 0x02-0x7f).
			return r.fail(FrameErrorUnsupported, chunkStart, declaredEnd, chunkType, r.blockSeq, chunkIndex, ErrUnsupported)
		}
		// Section 4.4 Padding (chunk type 0xfe).
		// Section 4.6. Reserved skippable chunks (chunk types 0x80-0xfd).
		if err := r.readFull(r.buf[:chunkLen]); err != nil {
			return r.failRead(err, chunkStart, declaredEnd, chunkType, r.blockSeq, chunkIndex)
		}
	}

	return nil
}

// Read satisfies the io.Reader interface.
func (r *Reader) Read(p []byte) (int, error) {
	if r.err != nil {
		return 0, r.err
	}

	if err := r.fill(); err != nil {
		return 0, err
	}

	n := copy(p, r.decoded[r.i:r.j])
	r.i += n
	return n, nil
}

// ReadByte satisfies the io.ByteReader interface.
func (r *Reader) ReadByte() (byte, error) {
	if r.err != nil {
		return 0, r.err
	}

	if err := r.fill(); err != nil {
		return 0, err
	}

	c := r.decoded[r.i]
	r.i++
	return c, nil
}
