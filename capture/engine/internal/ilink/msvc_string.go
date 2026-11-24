//go:build windows

package ilink

import "unsafe"

// msvcString mirrors the 64-bit MSVC std::string layout:
//
//	+0   union { char buf[16]; char *ptr; }   <- SSO bytes or heap pointer
//	+16  size_t size
//	+24  size_t capacity
//
// When capacity <= 15 the characters live inline at offset 0; otherwise offset 0
// holds a heap pointer. The ilink NoPB API takes and returns these by reference,
// so both cases have to be reproduced exactly — writing a pointer into the union
// for a short string would make the callee read the pointer's own bytes as text.
type msvcString struct {
	union [16]byte
	size  uintptr
	cap   uintptr
}

const msvcSSOCap = 15

// msvcBuf owns the backing storage of an msvcString together with the struct, so
// the Go garbage collector can see the memory the C++ side will read. Always
// hold the buffer until the call returns; the keep slice is what pins it.
type msvcBuf struct {
	s    msvcString
	keep []byte
}

// newMsvcBuf builds a std::string parameter from b. The caller must keep the
// returned buffer alive until the native call returns (it does so naturally by
// using the variable), and may call release afterwards.
func newMsvcBuf(b []byte) *msvcBuf {
	buf := &msvcBuf{}
	if len(b) <= msvcSSOCap {
		// Inline storage: the bytes belong inside the struct itself.
		copy(buf.s.union[:], b)
		buf.s.size = uintptr(len(b))
		buf.s.cap = msvcSSOCap
		return buf
	}
	heap := make([]byte, len(b)+1) // NUL terminator, as c_str() expects
	copy(heap, b)
	buf.keep = heap
	*(*unsafe.Pointer)(unsafe.Pointer(&buf.s.union[0])) = unsafe.Pointer(&heap[0])
	buf.s.size = uintptr(len(b))
	buf.s.cap = uintptr(len(heap) - 1)
	return buf
}

// ptr returns the address to pass as `std::string const&`.
func (b *msvcBuf) ptr() uintptr { return uintptr(unsafe.Pointer(&b.s)) }

// release drops the backing storage. It must run only after the native call.
func (b *msvcBuf) release() {
	b.keep = nil
	*(*unsafe.Pointer)(unsafe.Pointer(&b.s.union[0])) = nil
	b.s.size = 0
	b.s.cap = 0
}

// msvcStringBytes copies out the bytes a callee returned in a std::string. The
// C++ side owns that allocation, so nothing is freed here: releasing it through
// the Go allocator would corrupt the heap.
func msvcStringBytes(s *msvcString) []byte {
	if s == nil || s.size == 0 {
		return nil
	}
	var p unsafe.Pointer
	if s.cap <= msvcSSOCap {
		p = unsafe.Pointer(&s.union[0])
	} else {
		p = *(*unsafe.Pointer)(unsafe.Pointer(&s.union[0]))
		if p == nil {
			return nil
		}
	}
	out := make([]byte, s.size)
	copy(out, unsafe.Slice((*byte)(p), s.size))
	return out
}
