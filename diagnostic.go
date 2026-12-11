// Copyright 2026 The Snappy-Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package snappy

import (
	"fmt"
	"strings"
)

// FrameErrorKind classifies the first error encountered while reading a
// Snappy framed stream.
type FrameErrorKind uint8

const (
	// FrameErrorCorrupt is a malformed-frame failure that is neither a
	// checksum mismatch nor a truncated read: an unexpected stream
	// identifier, an invalid chunk length or block varint, a decompression
	// failure, a decoded block larger than the framing limit, and so on.
	FrameErrorCorrupt FrameErrorKind = iota

	// FrameErrorChecksum means a data chunk (chunk type 0x00 or 0x01) was
	// read completely and decompressed, but its masked CRC-32C checksum
	// did not match the decoded bytes. The block's output is rejected and
	// is never delivered to the caller.
	FrameErrorChecksum

	// FrameErrorTruncated means the compressed input ended before a chunk
	// header, a chunk body or a declared payload could be read in full
	// (io.EOF / io.ErrUnexpectedEOF while filling a fixed-length buffer).
	FrameErrorTruncated

	// FrameErrorUnsupported means the stream uses a chunk type or chunk
	// size that this Reader does not support (for example a reserved
	// unskippable chunk type 0x02-0x7f).
	FrameErrorUnsupported

	// FrameErrorIO means the underlying io.Reader returned an error other
	// than a clean end of stream (for example a network connection reset).
	FrameErrorIO
)

// String returns a short, stable name for the kind.
func (k FrameErrorKind) String() string {
	switch k {
	case FrameErrorChecksum:
		return "checksum"
	case FrameErrorTruncated:
		return "truncated"
	case FrameErrorUnsupported:
		return "unsupported"
	case FrameErrorIO:
		return "io"
	case FrameErrorCorrupt:
		fallthrough
	default:
		return "corrupt"
	}
}

// Short aliases for the frame error kinds.
const (
	KindCorrupt     = FrameErrorCorrupt
	KindChecksum    = FrameErrorChecksum
	KindTruncated   = FrameErrorTruncated
	KindUnsupported = FrameErrorUnsupported
	KindIO          = FrameErrorIO
)

// Sentinel errors that let callers distinguish the two headline failure
// modes with errors.Is. Both wrap ErrCorrupt, so existing code that only
// checks for ErrCorrupt keeps working through errors.Is.
var (
	// ErrChecksum reports that a data block failed its checksum verification.
	ErrChecksum = fmt.Errorf("snappy: block checksum mismatch: %w", ErrCorrupt)

	// ErrTruncated reports that a framed chunk, its checksum or its payload
	// ended before the length declared in the chunk header.
	ErrTruncated = fmt.Errorf("snappy: truncated frame: %w", ErrCorrupt)
)

// Alternative names for the diagnostic sentinels.
var (
	ErrChecksumMismatch = ErrChecksum
	ErrPayloadTruncated = ErrTruncated
	ErrFrameTruncated   = ErrTruncated
)

// DiagnosticError is the first error encountered while decoding a Snappy
// framed stream, annotated with enough location information for the receiver
// to identify the bad segment and the output that can still be trusted.
//
// A *DiagnosticError is returned by Reader.Read and Reader.ReadByte once the
// first frame failure has occurred, and the same value is available from
// Reader.Diagnostic. It is also reachable from any error returned by those
// methods via errors.As. The error is sticky: later reads return the same
// value and do not inspect the underlying reader again, until Reset is
// called.
//
// All offsets are relative to the start of the compressed input handed to
// NewReader (or to the most recent Reset). The diagnostic keeps only scalar
// counters and a single small struct; it never accumulates decoded prefixes
// or per-block history, so its resident size is independent of the stream
// length.
type DiagnosticError struct {
	// Kind is the classified failure mode.
	Kind FrameErrorKind

	// Type is an alias for Kind, provided for callers that prefer that name.
	Type FrameErrorKind

	// Offset is the compressed-input byte offset of the first byte of the
	// failing chunk's 4-byte header: the start of the compressed input
	// segment that contains the first error.
	Offset int64

	// Position is an alias for Offset (the segment start in the compressed
	// input).
	Position int64

	// End is the exclusive offset of the failing chunk's declared end,
	// i.e. Offset + 4 (chunk header) + the 24-bit chunk length. For a
	// truncated chunk this can lie beyond the bytes actually available;
	// Consumed gives how many bytes were really read.
	End int64

	// BlockIndex is the zero-based sequence number of the failing data
	// block, counting only data chunks (chunk type 0x00 compressed and
	// 0x01 uncompressed). The stream identifier (0xff), padding (0xfe)
	// and skippable/reserved chunks are not numbered as blocks. For a
	// failure outside a data chunk it is the number of data blocks already
	// seen (the index the next data block would have).
	BlockIndex int64

	// ChunkIndex is the zero-based index of the failing framing chunk among
	// all chunks in the stream, including the stream identifier, padding
	// and skippable chunks. It is the index of the chunk whose header is
	// being parsed when the failure occurs (0 when the header itself is
	// truncated before its type/length are available).
	ChunkIndex int64

	// VerifiedBytes is the total number of uncompressed output bytes
	// produced by data blocks whose checksums verified before this
	// failure. These bytes are the trusted prefix: they have already been
	// (or will be) delivered to the caller exactly once.
	VerifiedBytes int64

	// Consumed is the number of compressed-input bytes actually read from
	// the underlying reader when the failure was observed. It equals End
	// for failures detected after the whole declared chunk was read (for
	// example a checksum mismatch) and is smaller than End for truncation.
	Consumed int64

	// ChunkType is the framing chunk type byte of the failing segment
	// (0x00 compressed data, 0x01 uncompressed data, 0xff stream
	// identifier, 0xfe padding, 0x80-0xfd skippable, 0x02-0x7f reserved).
	// It is zero when the 4-byte chunk header itself could not be read.
	ChunkType byte

	// Err is the underlying error, typically one of ErrCorrupt,
	// ErrChecksum, ErrTruncated or ErrUnsupported, or the raw error from
	// the underlying io.Reader for FrameErrorIO.
	Err error

	// Start is an alias for Offset (segment start).
	Start int64

	// ChunkOffset is an alias for Offset.
	ChunkOffset int64

	// Block is an alias for BlockIndex.
	Block int64

	// BlockNum is an alias for BlockIndex.
	BlockNum int64

	// ValidBytes is an alias for VerifiedBytes.
	ValidBytes int64

	// OutputBytes is an alias for VerifiedBytes.
	OutputBytes int64
}

// FrameError is an alternative name for DiagnosticError.
type FrameError = DiagnosticError

// FrameDiagnostic is an alternative name for DiagnosticError.
type FrameDiagnostic = DiagnosticError

// ReadError is an alternative name for DiagnosticError.
type ReadError = DiagnosticError

// Error implements the error interface with a human-readable first-error
// diagnosis.
func (e *DiagnosticError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "snappy: first frame error (%s) at compressed input segment [%d,%d)", e.Kind, e.Offset, e.End)
	fmt.Fprintf(&b, " (block %d, %d verified output bytes before failure", e.BlockIndex, e.VerifiedBytes)
	if e.ChunkType != 0 {
		fmt.Fprintf(&b, ", chunk type 0x%02x", e.ChunkType)
	}
	if e.Kind == FrameErrorTruncated && e.Consumed < e.End {
		fmt.Fprintf(&b, "; %d of %d declared segment bytes were read", e.Consumed-e.Offset, e.End-e.Offset)
	}
	b.WriteString(")")
	if e.Err != nil {
		fmt.Fprintf(&b, ": %v", e.Err)
	}
	return b.String()
}

// Unwrap returns the underlying sentinel or I/O error so that errors.Is and
// errors.As work across the diagnostic.
func (e *DiagnosticError) Unwrap() error {
	return e.Err
}

// IsChecksum reports whether the first failure was a block checksum mismatch.
func (e *DiagnosticError) IsChecksum() bool {
	return e != nil && e.Kind == FrameErrorChecksum
}

// IsTruncated reports whether the first failure was a truncated frame or
// payload.
func (e *DiagnosticError) IsTruncated() bool {
	return e != nil && e.Kind == FrameErrorTruncated
}
