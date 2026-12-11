// Copyright 2026 The Snappy-Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package snappy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
)

// ---- framing builders for diagnostic tests ----

// frameChunk wraps a chunk body in a 4-byte framing header. The declared
// chunk length includes the body (and, for data chunks, the checksum).
func dxFrameChunk(chunkType byte, body []byte) []byte {
	chunk := make([]byte, chunkHeaderSize+len(body))
	chunk[0] = chunkType
	n := len(body)
	chunk[1] = byte(n)
	chunk[2] = byte(n >> 8)
	chunk[3] = byte(n >> 16)
	copy(chunk[chunkHeaderSize:], body)
	return chunk
}

// dxUncompressedChunk builds a type 0x01 data chunk whose checksum is the
// masked CRC-32C of content.
func dxUncompressedChunk(content []byte) []byte {
	body := make([]byte, checksumSize+len(content))
	cs := crc(content)
	body[0] = byte(cs)
	body[1] = byte(cs >> 8)
	body[2] = byte(cs >> 16)
	body[3] = byte(cs >> 24)
	copy(body[checksumSize:], content)
	return dxFrameChunk(chunkTypeUncompressedData, body)
}

// dxCompressedChunk builds a type 0x00 data chunk with a valid checksum
// over the decoded content and a valid Snappy block payload.
func dxCompressedChunk(decoded []byte) []byte {
	payload := Encode(nil, decoded)
	body := make([]byte, checksumSize+len(payload))
	cs := crc(decoded)
	body[0] = byte(cs)
	body[1] = byte(cs >> 8)
	body[2] = byte(cs >> 16)
	body[3] = byte(cs >> 24)
	copy(body[checksumSize:], payload)
	return dxFrameChunk(chunkTypeCompressedData, body)
}

// dxStreamPrefix is the stream identifier chunk (10 bytes).
var dxStreamPrefix = []byte(magicChunk)

// dxOneByteReader delivers at most one byte per Read call, simulating a
// byte-at-a-time compressed input source.
type dxOneByteReader struct {
	data []byte
	pos  int
}

func (r *dxOneByteReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, io.EOF
	}
	p[0] = r.data[r.pos]
	r.pos++
	return 1, nil
}

// dxFailingReader returns data first and then a fixed error.
type dxFailingReader struct {
	data []byte
	pos  int
	err  error
}

func (r *dxFailingReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, r.err
	}
	n := copy(p, r.data[r.pos:])
	r.pos += n
	return n, nil
}

// dxFingerprint is the location/accounting subset of a DiagnosticError
// that must be identical regardless of how the reader is driven.
type dxFingerprint struct {
	Kind          FrameErrorKind
	Offset        int64
	End           int64
	BlockIndex    int64
	ChunkIndex    int64
	VerifiedBytes int64
	Consumed      int64
	ChunkType     byte
}

func dxFingerprintOf(d *DiagnosticError) dxFingerprint {
	if d == nil {
		return dxFingerprint{}
	}
	return dxFingerprint{
		Kind:          d.Kind,
		Offset:        d.Offset,
		End:           d.End,
		BlockIndex:    d.BlockIndex,
		ChunkIndex:    d.ChunkIndex,
		VerifiedBytes: d.VerifiedBytes,
		Consumed:      d.Consumed,
		ChunkType:     d.ChunkType,
	}
}

// dxDrainMode drives a fresh Reader over data in one of the supported read
// styles and returns the delivered output and the first diagnostic.
func dxDrainMode(t *testing.T, data []byte, mode string) ([]byte, *DiagnosticError, *Reader) {
	t.Helper()
	var src io.Reader = bytes.NewReader(data)
	if mode == "slow-input" {
		src = &dxOneByteReader{data: data}
	}
	r := NewReader(src)
	var out []byte
	var err error

	switch mode {
	case "bulk":
		out, err = io.ReadAll(r)
	case "byte-readbyte":
		for {
			var b byte
			b, err = r.ReadByte()
			if err != nil {
				break
			}
			out = append(out, b)
		}
	case "byte-read":
		buf := make([]byte, 1)
		for {
			var n int
			n, err = r.Read(buf)
			out = append(out, buf[:n]...)
			if err != nil {
				break
			}
		}
	case "slow-input":
		out, err = io.ReadAll(r)
	default:
		t.Fatalf("unknown mode %q", mode)
	}

	if err != nil && !errors.Is(err, io.EOF) {
		d := r.Diagnostic()
		if d == nil {
			var de *DiagnosticError
			if errors.As(err, &de) {
				d = de
			}
		}
		return out, d, r
	}
	return out, nil, r
}

func dxRequireDiagnostic(t *testing.T, d *DiagnosticError, want dxFingerprint) {
	t.Helper()
	if d == nil {
		t.Fatalf("expected a DiagnosticError, got nil")
	}
	if got := dxFingerprintOf(d); got != want {
		t.Fatalf("diagnostic dxFingerprintOf mismatch:\n got %+v\nwant %+v\nfull: %v", got, want, d)
	}
}

// dxBuildChecksumStream builds a stream with two good data blocks followed by a
// third data block whose checksum byte is corrupted. It returns the stream
// and the expected dxFingerprintOf and trusted prefix.
func dxBuildChecksumStream(t *testing.T) ([]byte, dxFingerprint, []byte) {
	t.Helper()
	good0 := []byte("block-zero: the quick brown fox")
	good1 := bytes.Repeat([]byte("A"), 100)
	bad := []byte("block-two: corrupted payload")

	var stream []byte
	stream = append(stream, dxStreamPrefix...)
	stream = append(stream, dxUncompressedChunk(good0)...)
	stream = append(stream, dxCompressedChunk(good1)...)
	offBad := len(stream)
	badChunk := dxUncompressedChunk(bad)
	// Flip the first checksum byte (checksum lives right after the header).
	badChunk[chunkHeaderSize] ^= 0xff
	stream = append(stream, badChunk...)

	want := dxFingerprint{
		Kind:          FrameErrorChecksum,
		Offset:        int64(offBad),
		End:           int64(offBad + len(badChunk)),
		BlockIndex:    2,
		ChunkIndex:    3, // magic(0), block0(1), block1(2), bad(3)
		VerifiedBytes: int64(len(good0) + len(good1)),
		Consumed:      int64(len(stream)),
		ChunkType:     chunkTypeUncompressedData,
	}
	prefix := append(append([]byte{}, good0...), good1...)
	return stream, want, prefix
}

func TestDiagnosticChecksumFailure(t *testing.T) {
	stream, want, prefix := dxBuildChecksumStream(t)

	out, d, r := dxDrainMode(t, stream, "bulk")
	dxRequireDiagnostic(t, d, want)

	if !bytes.Equal(out, prefix) {
		t.Fatalf("delivered prefix (%d bytes) does not match trusted prefix (%d bytes)", len(out), len(prefix))
	}
	if d.VerifiedBytes != int64(len(prefix)) {
		t.Fatalf("VerifiedBytes=%d, want %d", d.VerifiedBytes, len(prefix))
	}
	if bytes.Contains(out, []byte("corrupted payload")) {
		t.Fatalf("rejected block payload was delivered")
	}
	if !d.IsChecksum() || d.IsTruncated() {
		t.Fatalf("kind predicates wrong: IsChecksum=%v IsTruncated=%v", d.IsChecksum(), d.IsTruncated())
	}
	if !errors.Is(r.Err(), ErrChecksum) || !errors.Is(r.Err(), ErrCorrupt) {
		t.Fatalf("r.Err()=%v does not wrap ErrChecksum and ErrCorrupt", r.Err())
	}
	var asDE *DiagnosticError
	if !errors.As(r.Err(), &asDE) || asDE != d {
		t.Fatalf("errors.As did not recover the same diagnostic: %v", r.Err())
	}
	if d.Error() == "" || !strings.Contains(d.Error(), "block 2") {
		t.Fatalf("unexpected diagnostic message: %q", d.Error())
	}
}

func TestDiagnosticReadModesSameLocation(t *testing.T) {
	checksumStream, checksumWant, checksumPrefix := dxBuildChecksumStream(t)

	// Truncated uncompressed payload after one good block.
	good := []byte("trusted-before-truncation")
	fullChunk := dxUncompressedChunk(bytes.Repeat([]byte("Z"), 100))
	var truncStream []byte
	truncStream = append(truncStream, dxStreamPrefix...)
	truncStream = append(truncStream, dxUncompressedChunk(good)...)
	offBad := len(truncStream)
	// Keep header + checksum + only 40 of the 100 payload bytes.
	truncChunk := fullChunk[:chunkHeaderSize+checksumSize+40]
	truncStream = append(truncStream, truncChunk...)
	truncWant := dxFingerprint{
		Kind:          FrameErrorTruncated,
		Offset:        int64(offBad),
		End:           int64(offBad + len(fullChunk)), // declared length, not cut length
		BlockIndex:    1,
		ChunkIndex:    2, // magic(0), good(1), truncated(2)
		VerifiedBytes: int64(len(good)),
		Consumed:      int64(offBad + len(truncChunk)),
		ChunkType:     chunkTypeUncompressedData,
	}

	// Truncated 4-byte chunk header right after the stream identifier.
	headerTrunc := append(append([]byte{}, dxStreamPrefix...), []byte{chunkTypeCompressedData, 0x10, 0x00}...)
	headerWant := dxFingerprint{
		Kind:          FrameErrorTruncated,
		Offset:        int64(len(dxStreamPrefix)),
		End:           int64(len(dxStreamPrefix) + chunkHeaderSize),
		BlockIndex:    0,
		ChunkIndex:    1,
		VerifiedBytes: 0,
		Consumed:      int64(len(headerTrunc)),
		ChunkType:     0,
	}

	cases := []struct {
		name   string
		data   []byte
		want   dxFingerprint
		prefix []byte
	}{
		{"checksum", checksumStream, checksumWant, checksumPrefix},
		{"payload-truncation", truncStream, truncWant, good},
		{"header-truncation", headerTrunc, headerWant, nil},
	}
	modes := []string{"bulk", "byte-readbyte", "byte-read", "slow-input"}

	for _, tc := range cases {
		for _, mode := range modes {
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				out, d, r := dxDrainMode(t, tc.data, mode)
				dxRequireDiagnostic(t, d, tc.want)
				if !bytes.Equal(out, tc.prefix) {
					t.Fatalf("output mismatch: got %d bytes %q..., want %d bytes %q...",
						len(out), dxPreview(out), len(tc.prefix), dxPreview(tc.prefix))
				}
				if r.Diagnostic() != d {
					t.Fatalf("Reader.Diagnostic() did not return the reported diagnostic")
				}
			})
		}
	}
}

func dxPreview(b []byte) string {
	if len(b) > 32 {
		return fmt.Sprintf("%x", b[:32]) + "..."
	}
	return fmt.Sprintf("%x", b)
}

func TestDiagnosticStableAndPrefixDeliveredOnce(t *testing.T) {
	stream, want, prefix := dxBuildChecksumStream(t)
	r := NewReader(bytes.NewReader(stream))

	// Drain with a deliberately mixed read pattern.
	var got []byte
	nextRead := 0
	sizes := []int{1, 3, 1, 4096, 7, 1, 100, 2}
	var first *DiagnosticError
	for {
		if nextRead%2 == 0 {
			b, err := r.ReadByte()
			if err != nil {
				if errors.Is(err, io.EOF) {
					t.Fatalf("unexpected clean EOF before the corrupt block")
				}
				var d *DiagnosticError
				if !errors.As(err, &d) {
					t.Fatalf("ReadByte returned non-diagnostic error %v", err)
				}
				first = d
				break
			}
			got = append(got, b)
		} else {
			p := make([]byte, sizes[nextRead%len(sizes)])
			n, err := r.Read(p)
			got = append(got, p[:n]...)
			if err != nil {
				var d *DiagnosticError
				if !errors.As(err, &d) {
					t.Fatalf("Read returned non-diagnostic error %v", err)
				}
				first = d
				break
			}
		}
		nextRead++
	}

	dxRequireDiagnostic(t, first, want)
	if !bytes.Equal(got, prefix) {
		t.Fatalf("mixed drain delivered %d bytes, want trusted prefix %d", len(got), len(prefix))
	}
	if len(got) != int(first.VerifiedBytes) {
		t.Fatalf("delivered %d bytes but VerifiedBytes=%d", len(got), first.VerifiedBytes)
	}

	// Every subsequent read, in any style, must return the identical first
	// failure and no further bytes.
	for i := 0; i < 5; i++ {
		p := make([]byte, 64)
		n, err := r.Read(p)
		if n != 0 || err != first {
			t.Fatalf("post-failure Read #%d: n=%d err=%v (want 0, same diagnostic)", i, n, err)
		}
		b, err := r.ReadByte()
		if b != 0 || err != first {
			t.Fatalf("post-failure ReadByte #%d: b=%d err=%v (want 0, same diagnostic)", i, b, err)
		}
	}
	if r.Err() != first || r.Diagnostic() != first {
		t.Fatalf("accessors did not retain the first diagnostic")
	}
}

func TestDiagnosticOffsetsAcrossSkipAndPadding(t *testing.T) {
	var stream []byte
	stream = append(stream, dxStreamPrefix...)
	stream = append(stream, dxFrameChunk(chunkTypePadding, make([]byte, 10))...)
	skipBody := []byte("skippable-bytes")
	stream = append(stream, dxFrameChunk(0x80, skipBody)...)

	good := []byte("after-skip-chunks")
	offGood := len(stream)
	stream = append(stream, dxUncompressedChunk(good)...)

	offBad := len(stream)
	bad := dxUncompressedChunk([]byte("bad-after-skip"))
	bad[chunkHeaderSize+2] ^= 0x01 // corrupt a checksum byte
	stream = append(stream, bad...)

	out, d, _ := dxDrainMode(t, stream, "bulk")
	want := dxFingerprint{
		Kind:          FrameErrorChecksum,
		Offset:        int64(offBad),
		End:           int64(offBad + len(bad)),
		BlockIndex:    1, // good is block 0, bad is block 1
		ChunkIndex:    4, // magic, padding, skip, good, bad
		VerifiedBytes: int64(len(good)),
		Consumed:      int64(len(stream)),
		ChunkType:     chunkTypeUncompressedData,
	}
	dxRequireDiagnostic(t, d, want)
	if !bytes.Equal(out, good) {
		t.Fatalf("output = %q, want %q", out, good)
	}
	_ = offGood
}

func TestDiagnosticOtherFailureKinds(t *testing.T) {
	t.Run("bad-stream-identifier", func(t *testing.T) {
		data := []byte{0x00, 0x00, 0x00, 0x00}
		out, d, _ := dxDrainMode(t, data, "bulk")
		if len(out) != 0 {
			t.Fatalf("unexpected output %q", out)
		}
		dxRequireDiagnostic(t, d, dxFingerprint{
			Kind:       FrameErrorCorrupt,
			Offset:     0,
			End:        4,
			BlockIndex: 0,
			ChunkIndex: 0,
			Consumed:   4,
			ChunkType:  0x00,
		})
		if !errors.Is(d, ErrCorrupt) {
			t.Fatalf("diagnostic does not wrap ErrCorrupt: %v", d)
		}
	})

	t.Run("bad-magic-body", func(t *testing.T) {
		data := dxFrameChunk(chunkTypeStreamIdentifier, []byte("sNaPpX"))
		out, d, _ := dxDrainMode(t, data, "bulk")
		if len(out) != 0 {
			t.Fatalf("unexpected output %q", out)
		}
		dxRequireDiagnostic(t, d, dxFingerprint{
			Kind:       FrameErrorCorrupt,
			Offset:     0,
			End:        10,
			BlockIndex: 0,
			ChunkIndex: 0, // this single chunk is the stream identifier
			Consumed:   10,
			ChunkType:  chunkTypeStreamIdentifier,
		})
	})

	t.Run("reserved-unskippable", func(t *testing.T) {
		data := append(append([]byte{}, dxStreamPrefix...), dxFrameChunk(0x02, []byte{1, 2, 3})...)
		out, d, _ := dxDrainMode(t, data, "bulk")
		if len(out) != 0 {
			t.Fatalf("unexpected output %q", out)
		}
		dxRequireDiagnostic(t, d, dxFingerprint{
			Kind:       FrameErrorUnsupported,
			Offset:     int64(len(dxStreamPrefix)),
			End:        int64(len(dxStreamPrefix) + 4 + 3),
			BlockIndex: 0,
			ChunkIndex: 1,
			Consumed:   int64(len(dxStreamPrefix) + 4), // body not consumed
			ChunkType:  0x02,
		})
		if !errors.Is(d, ErrUnsupported) {
			t.Fatalf("diagnostic does not wrap ErrUnsupported: %v", d)
		}
	})

	t.Run("chunk-length-too-large", func(t *testing.T) {
		// chunkLen = 0xffffff exceeds the Reader's fixed chunk buffer.
		hdr := []byte{chunkTypeCompressedData, 0xff, 0xff, 0xff}
		data := append(append([]byte{}, dxStreamPrefix...), hdr...)
		_, d, _ := dxDrainMode(t, data, "bulk")
		dxRequireDiagnostic(t, d, dxFingerprint{
			Kind:       FrameErrorUnsupported,
			Offset:     int64(len(dxStreamPrefix)),
			End:        int64(len(dxStreamPrefix)) + 4 + 0xffffff,
			BlockIndex: 0, // block ordinal is assigned only after the length guard
			ChunkIndex: 1,
			Consumed:   int64(len(data)),
			ChunkType:  chunkTypeCompressedData,
		})
	})

	t.Run("underlying-io-error", func(t *testing.T) {
		boom := errors.New("boom: connection reset")
		r := NewReader(&dxFailingReader{data: dxStreamPrefix, err: boom})
		_, err := io.ReadAll(r)
		if err == nil {
			t.Fatalf("expected error")
		}
		d := r.Diagnostic()
		dxRequireDiagnostic(t, d, dxFingerprint{
			Kind:       FrameErrorIO,
			Offset:     int64(len(dxStreamPrefix)),
			End:        int64(len(dxStreamPrefix) + chunkHeaderSize),
			BlockIndex: 0,
			ChunkIndex: 1, // the failed header is the second chunk (index 1)
			Consumed:   int64(len(dxStreamPrefix)),
			ChunkType:  0,
		})
		if !errors.Is(d, boom) {
			t.Fatalf("diagnostic does not wrap underlying error %v: %v", boom, d)
		}
	})
}

func TestDiagnosticCompressedTruncationAndBlockNumbering(t *testing.T) {
	good := bytes.Repeat([]byte("compressible-good-"), 20)
	var stream []byte
	stream = append(stream, dxStreamPrefix...)
	stream = append(stream, dxCompressedChunk(good)...)

	badDecoded := bytes.Repeat([]byte("x"), 500)
	full := dxCompressedChunk(badDecoded)
	// Cut the compressed chunk somewhere inside its payload (after header +
	// checksum + a few compressed bytes).
	cut := full[:chunkHeaderSize+checksumSize+5]
	offBad := len(stream)
	stream = append(stream, cut...)

	out, d, _ := dxDrainMode(t, stream, "byte-read")
	dxRequireDiagnostic(t, d, dxFingerprint{
		Kind:          FrameErrorTruncated,
		Offset:        int64(offBad),
		End:           int64(offBad + len(full)),
		BlockIndex:    1,
		ChunkIndex:    2,
		VerifiedBytes: int64(len(good)),
		Consumed:      int64(offBad + len(cut)),
		ChunkType:     chunkTypeCompressedData,
	})
	if !bytes.Equal(out, good) {
		t.Fatalf("delivered %d bytes, want %d good bytes", len(out), len(good))
	}
	if !errors.Is(d, ErrTruncated) || !errors.Is(d, ErrCorrupt) {
		t.Fatalf("truncation diagnostic should wrap ErrTruncated and ErrCorrupt: %v", d)
	}
	if !errors.Is(d, io.ErrUnexpectedEOF) {
		t.Fatalf("truncation diagnostic should retain io.ErrUnexpectedEOF in the chain: %v", d)
	}
	if d.Type != d.Kind || d.Position != d.Offset {
		t.Fatalf("Type/Position alias fields mismatch: Kind=%v Type=%v Offset=%d Position=%d", d.Kind, d.Type, d.Offset, d.Position)
	}
}

func TestDiagnosticResetClearsState(t *testing.T) {
	stream, want, _ := dxBuildChecksumStream(t)
	r := NewReader(bytes.NewReader(stream))
	if _, err := io.ReadAll(r); err == nil {
		t.Fatalf("expected first stream to fail")
	}
	if r.Diagnostic() == nil {
		t.Fatalf("expected diagnostic after failure")
	}

	good := []byte("fresh-stream-after-reset")
	valid := append(append([]byte{}, dxStreamPrefix...), dxUncompressedChunk(good)...)
	r.Reset(bytes.NewReader(valid))
	if d := r.Diagnostic(); d != nil {
		t.Fatalf("Diagnostic after Reset = %v, want nil", d)
	}
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("after Reset ReadAll: %v", err)
	}
	if !bytes.Equal(out, good) {
		t.Fatalf("after Reset output = %q, want %q", out, good)
	}

	// A new failure must restart block/byte accounting at the new stream.
	bad := dxUncompressedChunk([]byte("again-bad"))
	bad[chunkHeaderSize] ^= 0xff
	badStream := append(append([]byte{}, dxStreamPrefix...), bad...)
	r.Reset(bytes.NewReader(badStream))
	_, err = io.ReadAll(r)
	if err == nil {
		t.Fatalf("expected second stream to fail")
	}
	d := r.Diagnostic()
	if d.BlockIndex != 0 || d.VerifiedBytes != 0 {
		t.Fatalf("counters not reset: block=%d verified=%d", d.BlockIndex, d.VerifiedBytes)
	}
	if dxFingerprintOf(d) != (dxFingerprint{
		Kind:          FrameErrorChecksum,
		Offset:        int64(len(dxStreamPrefix)),
		End:           int64(len(dxStreamPrefix) + len(bad)),
		BlockIndex:    0,
		ChunkIndex:    1,
		VerifiedBytes: 0,
		Consumed:      int64(len(badStream)),
		ChunkType:     chunkTypeUncompressedData,
	}) {
		t.Fatalf("unexpected post-reset diagnostic: %+v", dxFingerprintOf(d))
	}
	_ = want
}

func TestDiagnosticLongStreamCountersScaleWithBlocks(t *testing.T) {
	const blocks = 64
	block := bytes.Repeat([]byte{'A'}, maxBlockSize) // exactly one max-size block

	var stream []byte
	stream = append(stream, dxStreamPrefix...)
	for i := 0; i < blocks; i++ {
		stream = append(stream, dxCompressedChunk(block)...)
	}
	bad := dxCompressedChunk(block)
	bad[chunkHeaderSize] ^= 0xff // corrupt the first checksum byte; payload stays valid
	offBad := len(stream)
	stream = append(stream, bad...)

	out, d, r := dxDrainMode(t, stream, "bulk")
	wantVerified := int64(blocks * maxBlockSize)
	dxRequireDiagnostic(t, d, dxFingerprint{
		Kind:          FrameErrorChecksum,
		Offset:        int64(offBad),
		End:           int64(offBad + len(bad)),
		BlockIndex:    blocks,
		ChunkIndex:    blocks + 1, // magic + blocks good + bad
		VerifiedBytes: wantVerified,
		Consumed:      int64(len(stream)),
		ChunkType:     chunkTypeCompressedData,
	})
	if int64(len(out)) != wantVerified {
		t.Fatalf("delivered %d bytes, want %d", len(out), wantVerified)
	}
	// The Reader still holds only its fixed-size decode/encode buffers; the
	// diagnostic path added one small struct and scalar counters. Sanity
	// check that the reader is usable and the error is sticky.
	if _, err := r.Read(make([]byte, 16)); err != d {
		t.Fatalf("post-failure read error = %v, want stable diagnostic", err)
	}
}

func TestDiagnosticWriterGeneratedStream(t *testing.T) {
	// End-to-end: produce a real framed stream with the Writer (multiple
	// 64KiB blocks), corrupt the checksum of the third data block by walking
	// the framing headers, and check the diagnosis against the walk.
	payload := bytes.Repeat([]byte("snappy-diagnostic-"), 20000) // > 64KiB
	var buf bytes.Buffer
	w := NewWriter(&buf)
	if _, err := w.Write(payload); err != nil {
		t.Fatalf("Write: %v", err)
	}
	data := buf.Bytes()

	// Walk chunks; record the header offset of every data chunk.
	var dataOffsets []int
	pos := 0
	for pos+chunkHeaderSize <= len(data) {
		typ := data[pos]
		chunkLen := int(data[pos+1]) | int(data[pos+2])<<8 | int(data[pos+3])<<16
		if typ == chunkTypeCompressedData || typ == chunkTypeUncompressedData {
			dataOffsets = append(dataOffsets, pos)
		}
		pos += chunkHeaderSize + chunkLen
		if pos == len(data) {
			break
		}
	}
	if len(dataOffsets) < 3 {
		t.Fatalf("expected at least 3 data blocks, got %d", len(dataOffsets))
	}
	badBlock := 2
	badOff := dataOffsets[badBlock]
	corruptAt := badOff + chunkHeaderSize // first checksum byte
	data[corruptAt] ^= 0xff

	out, d, _ := dxDrainMode(t, data, "byte-read")
	if d == nil || d.Kind != FrameErrorChecksum {
		t.Fatalf("expected checksum diagnostic, got %v", d)
	}
	if d.Offset != int64(badOff) {
		t.Fatalf("Offset=%d, want corrupted block header %d", d.Offset, badOff)
	}
	if d.BlockIndex != int64(badBlock) {
		t.Fatalf("BlockIndex=%d, want %d", d.BlockIndex, badBlock)
	}
	// The trusted prefix is everything in the first two blocks. We cannot
	// easily know their decoded lengths from the walk, but the delivered
	// output must equal d.VerifiedBytes and be a prefix of payload.
	if int64(len(out)) != d.VerifiedBytes {
		t.Fatalf("delivered %d bytes but VerifiedBytes=%d", len(out), d.VerifiedBytes)
	}
	if !bytes.HasPrefix(payload, out) {
		t.Fatalf("delivered prefix is not a prefix of the original payload")
	}
	if len(out) <= 2*maxBlockSize-1 {
		t.Fatalf("expected roughly two full 64KiB blocks before block %d, got %d", badBlock, len(out))
	}
}

func TestDiagnosticAPIAliases(t *testing.T) {
	// Type aliases must keep errors.As/assertions working under alternate
	// names a caller might use.
	var d *DiagnosticError = &DiagnosticError{Kind: FrameErrorChecksum}
	var asFrame *FrameError = d
	var asDiag *FrameDiagnostic = d
	var asReadErr *ReadError = d
	if asFrame != d || asDiag != d || asReadErr != d {
		t.Fatalf("type aliases do not share the concrete type")
	}
	var err error = d
	var target *FrameError
	if !errors.As(err, &target) || target != d {
		t.Fatalf("errors.As through FrameError alias failed")
	}
	var readTarget *ReadError
	if !errors.As(err, &readTarget) || readTarget != d {
		t.Fatalf("errors.As through ReadError alias failed")
	}
	if !errors.Is(ErrChecksum, ErrChecksumMismatch) {
		t.Fatalf("ErrChecksumMismatch alias should be the same sentinel")
	}
	if !errors.Is(ErrTruncated, ErrPayloadTruncated) || !errors.Is(ErrTruncated, ErrFrameTruncated) {
		t.Fatalf("truncated sentinel aliases should be identical")
	}
	// Kind constants are stable strings.
	if got := FrameErrorChecksum.String(); got != "checksum" {
		t.Fatalf("checksum kind string = %q", got)
	}
	if got := FrameErrorTruncated.String(); got != "truncated" {
		t.Fatalf("truncated kind string = %q", got)
	}
	// A Reader-produced diagnostic populates the alternate field names with
	// the same values as the canonical fields.
	stream, _, _ := dxBuildChecksumStream(t)
	_, d2, _ := dxDrainMode(t, stream, "bulk")
	if d2 == nil {
		t.Fatalf("expected a Reader diagnostic")
	}
	if d2.Start != d2.Offset || d2.ChunkOffset != d2.Offset || d2.Position != d2.Offset {
		t.Fatalf("location alias fields mismatch: %+v", d2)
	}
	if d2.Type != d2.Kind {
		t.Fatalf("Type alias %v != Kind %v", d2.Type, d2.Kind)
	}
	if d2.Block != d2.BlockIndex || d2.BlockNum != d2.BlockIndex {
		t.Fatalf("block alias fields mismatch: %+v", d2)
	}
	if d2.ValidBytes != d2.VerifiedBytes || d2.OutputBytes != d2.VerifiedBytes {
		t.Fatalf("verified-bytes alias fields mismatch: %+v", d2)
	}
}
