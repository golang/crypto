// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build gc && !purego && (amd64 || arm64 || loong64 || ppc64 || ppc64le || riscv64)

package poly1305

import (
	"bytes"
	"math/rand"
	"testing"
)

// TestUpdateMatchesGeneric compares update with updateGeneric on random and
// extreme keys and messages, for every length around the assembly paths'
// thresholds, with an accumulator carried over from earlier calls.
func TestUpdateMatchesGeneric(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	keys := [][32]byte{}
	var maxKey [32]byte
	for i := range maxKey {
		maxKey[i] = 0xff // r is clamped: its largest value
	}
	keys = append(keys, maxKey, [32]byte{1}) // largest r, r = 1
	for range 8 {
		var k [32]byte
		rng.Read(k[:])
		keys = append(keys, k)
	}
	msgs := map[string]func([]byte){
		"random": func(b []byte) { rng.Read(b) },
		"ones": func(b []byte) {
			for i := range b {
				b[i] = 0xff
			}
		},
		"zeros": func(b []byte) { clear(b) },
	}
	lengths := []int{}
	for n := 0; n <= 600; n++ {
		lengths = append(lengths, n)
	}
	lengths = append(lengths, 1024, 1280, 4096+7, 65535)

	for ki, key := range keys {
		for name, fill := range msgs {
			for _, n := range lengths {
				msg := make([]byte, n)
				fill(msg)
				var a, g macState
				initialize(&key, &a)
				initialize(&key, &g)
				// A large accumulator from an earlier call.
				pre := bytes.Repeat([]byte{0xff}, 48)
				update(&a, pre)
				updateGeneric(&g, pre)
				update(&a, msg)
				updateGeneric(&g, msg)
				if a.h != g.h {
					// update may leave h less reduced: compare the tags.
					var ta, tg [16]byte
					finalize(&ta, &a.h, &a.s)
					finalize(&tg, &g.h, &g.s)
					if ta != tg {
						t.Fatalf("key %d, %s, len %d: tag %x, want %x", ki, name, n, ta, tg)
					}
				}
				for _, v := range a.h[2:] {
					if v > 7 {
						t.Fatalf("key %d, %s, len %d: h2 = %d, above 7", ki, name, n, v)
					}
				}
			}
		}
	}
}

// TestUpdateInPieces feeds one message through Write in pieces of every
// size, so update starts from many different accumulators.
func TestUpdateInPieces(t *testing.T) {
	rng := rand.New(rand.NewSource(2))
	var key [32]byte
	rng.Read(key[:])
	msg := make([]byte, 3000)
	rng.Read(msg)
	var want [16]byte
	Sum(&want, msg, &key)
	for piece := 1; piece <= 700; piece += 13 {
		h := New(&key)
		for b := msg; len(b) > 0; {
			n := min(piece, len(b))
			h.Write(b[:n])
			b = b[n:]
		}
		if got := h.Sum(nil); !bytes.Equal(got, want[:]) {
			t.Fatalf("pieces of %d: %x, want %x", piece, got, want)
		}
	}
}
