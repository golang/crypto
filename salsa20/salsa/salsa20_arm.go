// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build arm && !purego && gc

package salsa

import (
	"unsafe"

	"golang.org/x/sys/cpu"
)

// xorKeyStreamNEON is implemented in salsa20_arm.s. n must be a non-zero
// multiple of 128 and out and in 4-byte aligned; the block counter in
// counter is advanced by n/64.
//
//go:noescape
func xorKeyStreamNEON(out, in *byte, n uint32, counter *[16]byte, key *[32]byte)

// XORKeyStream crypts bytes from in to out using the given key and counters.
// In and out must overlap entirely or not at all. Counter
// contains the raw salsa20 counter bytes (both nonce and block counter).
func XORKeyStream(out, in []byte, counter *[16]byte, key *[32]byte) {
	if len(in) == 0 {
		return
	}
	_ = out[len(in)-1]
	c := *counter
	aligned := (uintptr(unsafe.Pointer(&out[0]))|uintptr(unsafe.Pointer(&in[0])))&3 == 0
	if n := len(in) &^ 127; n > 0 && aligned && cpu.ARM.HasNEON {
		xorKeyStreamNEON(&out[0], &in[0], uint32(n), &c, key)
		in, out = in[n:], out[n:]
	}
	if len(in) > 0 {
		genericXORKeyStream(out, in, &c, key)
	}
}
