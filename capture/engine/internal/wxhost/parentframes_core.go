package wxhost

import (
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// Errors a caller has to be able to tell apart.
var (
	// ErrNoChannel means the instance has no platform channel at all, which happens when it was
	// launched with NoMojo. It is not the same as "the channel is silent".
	ErrNoChannel = errors.New("wxhost: instance has no platform channel")
	// ErrNoCrossProcessEnds means every named pipe in the instance tree has both ends in one
	// process. A frame written into such a pair can never reach anyone else, so treating this as
	// "nothing to read yet" hides a structural mistake behind a timeout.
	ErrNoCrossProcessEnds = errors.New("wxhost: no named pipe in the instance tree has its ends in different processes")
	// ErrFrameTooShort means fewer bytes arrived than a frame header needs.
	ErrFrameTooShort = errors.New("wxhost: short frame")
	// ErrFrameLengthMismatch means a frame's declared total disagrees with what it carries. Such a
	// frame is dropped by the peer without any error visible to the writer, so it must be caught
	// before writing rather than after.
	ErrFrameLengthMismatch = errors.New("wxhost: frame length mismatch")
	// ErrFrameTooLarge means a frame declared more bytes than the reader's ceiling.
	ErrFrameTooLarge = errors.New("wxhost: frame exceeds the reader ceiling")
)

// frameHeaderSize is the length of the fixed header every frame starts with: a size word, a total
// word, and an eight-byte identifier.
const frameHeaderSize = 16

// ParseParentFrame validates the two length fields and copies the bytes.
//
// The copy is not defensive style: callers reuse one read buffer, and a frame that aliases it changes
// under the transcript as soon as the next frame arrives.
func ParseParentFrame(raw []byte, at time.Time) (ParentFrame, error) {
	_ = at
	if len(raw) < frameHeaderSize {
		return ParentFrame{}, fmt.Errorf("%w: %d bytes, need at least %d", ErrFrameTooShort, len(raw), frameHeaderSize)
	}
	head := le32(raw[0:4])
	total := le32(raw[4:8])
	if head != frameHeaderSize {
		return ParentFrame{}, fmt.Errorf("%w: header size is %d, want %d", ErrFrameLengthMismatch, head, frameHeaderSize)
	}
	if int(total) != len(raw) {
		return ParentFrame{}, fmt.Errorf("%w: frame declares %d bytes but carries %d", ErrFrameLengthMismatch, total, len(raw))
	}
	f := ParentFrame{
		Total: total,
		Name:  le32(raw[8:12]),
		Seq:   le32(raw[0x0c:0x10]),
		ID:    le64(raw[8:16]),
		Raw:   append([]byte(nil), raw...),
		Hex:   hex.EncodeToString(raw),
	}
	if len(raw) >= 0x14 {
		f.Word10 = le32(raw[0x10:0x14])
	}
	if len(raw) >= 0x18 {
		f.Word14 = le32(raw[0x14:0x18])
	}
	if len(raw) >= 0x1c {
		f.Word18 = le32(raw[0x18:0x1c])
	}
	return f, nil
}

// SplitParentFrames cuts as many whole frames out of buf as it holds and returns the remainder. It is
// exported because a reader driven by IOCP completions gets arbitrary chunk boundaries: one completion
// can carry two frames, and one frame can arrive in three.
func SplitParentFrames(buf []byte, ceiling int, at time.Time) ([]ParentFrame, []byte, error) {
	var out []ParentFrame
	for {
		if len(buf) < frameHeaderSize {
			return out, buf, nil
		}
		total := int(le32(buf[4:8]))
		if total < frameHeaderSize {
			return out, nil, fmt.Errorf("%w: declared total %d is below the header size", ErrFrameLengthMismatch, total)
		}
		if ceiling > 0 && total > ceiling {
			return out, nil, fmt.Errorf("%w: declared %d bytes, ceiling is %d", ErrFrameTooLarge, total, ceiling)
		}
		if len(buf) < total {
			return out, buf, nil
		}
		f, err := ParseParentFrame(buf[:total], at)
		if err != nil {
			return out, nil, err
		}
		out = append(out, f)
		buf = buf[total:]
	}
}

func le32(b []byte) uint32 {
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
}

func le64(b []byte) uint64 {
	return uint64(le32(b[0:4])) | uint64(le32(b[4:8]))<<32
}
