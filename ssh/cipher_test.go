// Copyright 2011 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ssh

import (
	"bytes"
	"crypto"
	"crypto/cipher"
	"crypto/des"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"testing"

	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/internal/poly1305"
)

func TestDefaultCiphersExist(t *testing.T) {
	for _, cipherAlgo := range supportedCiphers {
		if _, ok := cipherModes[cipherAlgo]; !ok {
			t.Errorf("supported cipher %q is unknown", cipherAlgo)
		}
	}
	for _, cipherAlgo := range defaultCiphers {
		if _, ok := cipherModes[cipherAlgo]; !ok {
			t.Errorf("preferred cipher %q is unknown", cipherAlgo)
		}
	}
}

func TestPacketCiphers(t *testing.T) {
	defaultMac := HMACSHA256
	defaultCipher := CipherAES128CTR
	for cipher := range cipherModes {
		t.Run("cipher="+cipher,
			func(t *testing.T) { testPacketCipher(t, cipher, defaultMac) })
	}
	for mac := range macModes {
		t.Run("mac="+mac,
			func(t *testing.T) { testPacketCipher(t, defaultCipher, mac) })
	}
}

// TestCBCEtMMinimalPacket checks that a packet as small as the ones OpenSSH
// sends is accepted. OpenSSH computes the padding for EtM MACs so that the
// encrypted portion alone is block aligned, and does not enforce the 16 bytes
// minimum packet size, so with a 8 bytes block size a single byte payload is
// sent as a 12 bytes packet.
func TestCBCEtMMinimalPacket(t *testing.T) {
	kr := &kexResult{Hash: crypto.SHA1}
	algs := DirectionAlgorithms{Cipher: InsecureCipherTripleDESCBC, MAC: HMACSHA256ETM, compression: compressionNone}
	writer, err := newPacketCipher(clientKeys, algs, kr)
	if err != nil {
		t.Fatalf("newPacketCipher: %v", err)
	}
	reader, err := newPacketCipher(clientKeys, algs, kr)
	if err != nil {
		t.Fatalf("newPacketCipher: %v", err)
	}
	cbc := writer.(*cbcCipher)

	payload := []byte{msgRequestFailure}
	// blockSize - (padding length byte + payload) % blockSize
	paddingLength := des.BlockSize - (1+len(payload))%des.BlockSize
	length := 1 + len(payload) + paddingLength
	packet := make([]byte, 4+length)
	binary.BigEndian.PutUint32(packet, uint32(length))
	packet[4] = byte(paddingLength)
	copy(packet[5:], payload)
	if _, err := io.ReadFull(rand.Reader, packet[5+len(payload):]); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	cbc.encrypter.CryptBlocks(packet[4:], packet[4:])
	cbc.mac.Reset()
	cbc.mac.Write(make([]byte, 4)) // sequence number 0
	cbc.mac.Write(packet)
	packet = cbc.mac.Sum(packet)

	got, err := reader.readCipherPacket(0, bytes.NewReader(packet))
	if err != nil {
		t.Fatalf("readCipherPacket: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Errorf("got payload %v, want %v", got, payload)
	}
}

func testPacketCipher(t *testing.T, cipher, mac string) {
	kr := &kexResult{Hash: crypto.SHA1}
	algs := DirectionAlgorithms{
		Cipher:      cipher,
		MAC:         mac,
		compression: compressionNone,
	}
	client, err := newPacketCipher(clientKeys, algs, kr)
	if err != nil {
		t.Fatalf("newPacketCipher(client, %q, %q): %v", cipher, mac, err)
	}
	server, err := newPacketCipher(clientKeys, algs, kr)
	if err != nil {
		t.Fatalf("newPacketCipher(client, %q, %q): %v", cipher, mac, err)
	}

	want := "bla bla"
	input := []byte(want)
	buf := &bytes.Buffer{}
	if err := client.writeCipherPacket(0, buf, rand.Reader, input); err != nil {
		t.Fatalf("writeCipherPacket(%q, %q): %v", cipher, mac, err)
	}

	packet, err := server.readCipherPacket(0, buf)
	if err != nil {
		t.Fatalf("readCipherPacket(%q, %q): %v", cipher, mac, err)
	}

	if string(packet) != want {
		t.Errorf("roundtrip(%q, %q): got %q, want %q", cipher, mac, packet, want)
	}
}

func TestCBCOracleCounterMeasure(t *testing.T) {
	kr := &kexResult{Hash: crypto.SHA1}
	algs := DirectionAlgorithms{
		Cipher:      InsecureCipherAES128CBC,
		MAC:         HMACSHA1,
		compression: compressionNone,
	}
	client, err := newPacketCipher(clientKeys, algs, kr)
	if err != nil {
		t.Fatalf("newPacketCipher(client): %v", err)
	}

	want := "bla bla"
	input := []byte(want)
	buf := &bytes.Buffer{}
	if err := client.writeCipherPacket(0, buf, rand.Reader, input); err != nil {
		t.Errorf("writeCipherPacket: %v", err)
	}

	packetSize := buf.Len()
	buf.Write(make([]byte, 2*maxPacket))

	// We corrupt each byte, but this usually will only test the
	// 'packet too large' or 'MAC failure' cases.
	lastRead := -1
	for i := 0; i < packetSize; i++ {
		server, err := newPacketCipher(clientKeys, algs, kr)
		if err != nil {
			t.Fatalf("newPacketCipher(client): %v", err)
		}

		fresh := &bytes.Buffer{}
		fresh.Write(buf.Bytes())
		fresh.Bytes()[i] ^= 0x01

		before := fresh.Len()
		_, err = server.readCipherPacket(0, fresh)
		if err == nil {
			t.Errorf("corrupt byte %d: readCipherPacket succeeded ", i)
			continue
		}
		if _, ok := err.(cbcError); !ok {
			t.Errorf("corrupt byte %d: got %v (%T), want cbcError", i, err, err)
			continue
		}

		after := fresh.Len()
		bytesRead := before - after
		if bytesRead < maxPacket {
			t.Errorf("corrupt byte %d: read %d bytes, want more than %d", i, bytesRead, maxPacket)
			continue
		}

		if i > 0 && bytesRead != lastRead {
			t.Errorf("corrupt byte %d: read %d bytes, want %d bytes read", i, bytesRead, lastRead)
		}
		lastRead = bytesRead
	}
}

func TestCVE202143565(t *testing.T) {
	tests := []struct {
		cipher          string
		constructPacket func(packetCipher) io.Reader
	}{
		{
			cipher: CipherAES128GCM,
			constructPacket: func(client packetCipher) io.Reader {
				internalCipher := client.(*gcmCipher)
				b := &bytes.Buffer{}
				prefix := [4]byte{}
				if _, err := b.Write(prefix[:]); err != nil {
					t.Fatal(err)
				}
				internalCipher.buf = internalCipher.aead.Seal(internalCipher.buf[:0], internalCipher.iv, []byte{}, prefix[:])
				if _, err := b.Write(internalCipher.buf); err != nil {
					t.Fatal(err)
				}
				internalCipher.incIV()

				return b
			},
		},
		{
			cipher: CipherChaCha20Poly1305,
			constructPacket: func(client packetCipher) io.Reader {
				internalCipher := client.(*chacha20Poly1305Cipher)
				b := &bytes.Buffer{}

				nonce := make([]byte, 12)
				s, err := chacha20.NewUnauthenticatedCipher(internalCipher.contentKey[:], nonce)
				if err != nil {
					t.Fatal(err)
				}
				var polyKey, discardBuf [32]byte
				s.XORKeyStream(polyKey[:], polyKey[:])
				s.XORKeyStream(discardBuf[:], discardBuf[:]) // skip the next 32 bytes

				internalCipher.buf = make([]byte, 4+poly1305.TagSize)
				binary.BigEndian.PutUint32(internalCipher.buf, 0)
				ls, err := chacha20.NewUnauthenticatedCipher(internalCipher.lengthKey[:], nonce)
				if err != nil {
					t.Fatal(err)
				}
				ls.XORKeyStream(internalCipher.buf, internalCipher.buf[:4])
				if _, err := io.ReadFull(rand.Reader, internalCipher.buf[4:4]); err != nil {
					t.Fatal(err)
				}

				s.XORKeyStream(internalCipher.buf[4:], internalCipher.buf[4:4])

				var tag [poly1305.TagSize]byte
				poly1305.Sum(&tag, internalCipher.buf[:4], &polyKey)

				copy(internalCipher.buf[4:], tag[:])

				if _, err := b.Write(internalCipher.buf); err != nil {
					t.Fatal(err)
				}

				return b
			},
		},
	}

	for _, tc := range tests {
		mac := HMACSHA256

		kr := &kexResult{Hash: crypto.SHA1}
		algs := DirectionAlgorithms{
			Cipher:      tc.cipher,
			MAC:         mac,
			compression: compressionNone,
		}
		client, err := newPacketCipher(clientKeys, algs, kr)
		if err != nil {
			t.Fatalf("newPacketCipher(client, %q, %q): %v", tc.cipher, mac, err)
		}
		server, err := newPacketCipher(clientKeys, algs, kr)
		if err != nil {
			t.Fatalf("newPacketCipher(client, %q, %q): %v", tc.cipher, mac, err)
		}

		b := tc.constructPacket(client)

		wantErr := "ssh: empty packet"
		_, err = server.readCipherPacket(0, b)
		if err == nil {
			t.Fatalf("readCipherPacket(%q, %q): didn't fail with empty packet", tc.cipher, mac)
		} else if err.Error() != wantErr {
			t.Fatalf("readCipherPacket(%q, %q): unexpected error, got %q, want %q", tc.cipher, mac, err, wantErr)
		}
	}
}

// countingStream counts how often the wrapped stream is used.
type countingStream struct {
	cipher.Stream
	calls int
}

func (c *countingStream) XORKeyStream(dst, src []byte) {
	c.calls++
	c.Stream.XORKeyStream(dst, src)
}

// countingBlockMode counts how often the wrapped block mode is used.
type countingBlockMode struct {
	cipher.BlockMode
	calls int
}

func (c *countingBlockMode) CryptBlocks(dst, src []byte) {
	c.calls++
	c.BlockMode.CryptBlocks(dst, src)
}

// etmCipherTests are the ciphers using EtM MACs that are not AEADs.
var etmCipherTests = []DirectionAlgorithms{
	{Cipher: CipherAES128CTR, MAC: HMACSHA256ETM, compression: compressionNone},
	{Cipher: CipherAES256CTR, MAC: HMACSHA512ETM, compression: compressionNone},
	{Cipher: InsecureCipherAES128CBC, MAC: HMACSHA256ETM, compression: compressionNone},
	{Cipher: InsecureCipherTripleDESCBC, MAC: HMACSHA256ETM, compression: compressionNone},
}

// decryptCalls replaces the cipher of c with one that counts its uses and
// returns the counter.
func decryptCalls(t *testing.T, c packetCipher) *int {
	t.Helper()
	switch c := c.(type) {
	case *streamPacketCipher:
		cs := &countingStream{Stream: c.cipher}
		c.cipher = cs
		return &cs.calls
	case *cbcCipher:
		cb := &countingBlockMode{BlockMode: c.decrypter}
		c.decrypter = cb
		return &cb.calls
	}
	t.Fatalf("unexpected packet cipher %T", c)
	return nil
}

// TestEtMVerifyBeforeDecrypt checks that, with EtM MACs, nothing is decrypted
// before the MAC has been verified.
func TestEtMVerifyBeforeDecrypt(t *testing.T) {
	kr := &kexResult{Hash: crypto.SHA1}
	payload := []byte("encrypt-then-mac")
	for _, algs := range etmCipherTests {
		t.Run(algs.Cipher+"+"+algs.MAC, func(t *testing.T) {
			writer, err := newPacketCipher(clientKeys, algs, kr)
			if err != nil {
				t.Fatalf("newPacketCipher: %v", err)
			}
			buf := &bytes.Buffer{}
			if err := writer.writeCipherPacket(0, buf, rand.Reader, bytes.Clone(payload)); err != nil {
				t.Fatalf("writeCipherPacket: %v", err)
			}
			packet := buf.Bytes()

			// A packet with a valid MAC is decrypted.
			reader, err := newPacketCipher(clientKeys, algs, kr)
			if err != nil {
				t.Fatalf("newPacketCipher: %v", err)
			}
			calls := decryptCalls(t, reader)
			got, err := reader.readCipherPacket(0, bytes.NewReader(packet))
			if err != nil {
				t.Fatalf("readCipherPacket: %v", err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("got payload %q, want %q", got, payload)
			}
			if *calls == 0 {
				t.Fatal("a valid packet was not decrypted")
			}

			// Flipping any bit after the length field, in the ciphertext or in
			// the MAC, must be detected without decrypting anything.
			for i := 4; i < len(packet); i++ {
				bad := bytes.Clone(packet)
				bad[i] ^= 1
				// Trailing data in case the reader wants more than the
				// packet holds.
				bad = append(bad, make([]byte, 2*maxPacket)...)

				reader, err := newPacketCipher(clientKeys, algs, kr)
				if err != nil {
					t.Fatalf("newPacketCipher: %v", err)
				}
				calls := decryptCalls(t, reader)
				_, err = reader.readCipherPacket(0, bytes.NewReader(bad))
				if err == nil || !strings.HasSuffix(err.Error(), "MAC failure") {
					t.Errorf("corrupt byte %d: got error %v, want MAC failure", i, err)
				}
				if *calls != 0 {
					t.Errorf("corrupt byte %d: decrypted %d times before verifying the MAC", i, *calls)
				}
			}
		})
	}
}

// craftPacket returns a packet that c would accept as the packet with the
// sequence number 0, except that its padding length byte is claimed and not
// the length of the padding, which is padding bytes. The MAC is valid unless
// corruptMAC is set.
func craftPacket(t *testing.T, c packetCipher, payload []byte, padding int, claimed byte, corruptMAC bool) []byte {
	t.Helper()
	length := 1 + len(payload) + padding
	packet := make([]byte, 4+length)
	binary.BigEndian.PutUint32(packet, uint32(length))
	packet[4] = claimed
	copy(packet[5:], payload)

	switch c := c.(type) {
	case *streamPacketCipher:
		c.mac.Reset()
		c.mac.Write(make([]byte, 4)) // sequence number 0
		if c.etm {
			c.cipher.XORKeyStream(packet[4:], packet[4:])
			c.mac.Write(packet)
		} else {
			c.mac.Write(packet)
			c.cipher.XORKeyStream(packet, packet)
		}
		packet = c.mac.Sum(packet)
	case *cbcCipher:
		c.mac.Reset()
		c.mac.Write(make([]byte, 4)) // sequence number 0
		if c.etm {
			if length%16 != 0 {
				t.Fatalf("length %d is not a multiple of 16", length)
			}
			c.mac.Write(packet[:4])
			c.encrypter.CryptBlocks(packet[4:], packet[4:])
			c.mac.Write(packet[4:])
		} else {
			if (4+length)%16 != 0 {
				t.Fatalf("packet size %d is not a multiple of 16", 4+length)
			}
			c.mac.Write(packet)
			c.encrypter.CryptBlocks(packet, packet)
		}
		packet = c.mac.Sum(packet)
	default:
		t.Fatalf("unexpected packet cipher %T", c)
	}
	if corruptMAC {
		packet[len(packet)-1] ^= 1
	}
	return packet
}

// TestStreamPaddingLengthOracle checks that the outcome of reading a packet
// whose length field was changed does not depend on the padding length, which
// is encrypted and not yet authenticated when the length is read.
func TestStreamPaddingLengthOracle(t *testing.T) {
	kr := &kexResult{Hash: crypto.SHA1}
	for _, mac := range []string{HMACSHA256, HMACSHA256ETM} {
		algs := DirectionAlgorithms{Cipher: CipherAES128CTR, MAC: mac, compression: compressionNone}
		t.Run(algs.Cipher+"+"+algs.MAC, func(t *testing.T) {
			writer, err := newPacketCipher(clientKeys, algs, kr)
			if err != nil {
				t.Fatalf("newPacketCipher: %v", err)
			}
			payload := []byte("padding length oracle")
			const paddingLength = 10
			packet := craftPacket(t, writer, payload, paddingLength, paddingLength, false)
			origLength := uint32(1 + len(payload) + paddingLength)

			for length := uint32(0); length < origLength+8; length++ {
				if length == origLength {
					continue
				}
				bad := bytes.Clone(packet)
				if macModes[mac].etm {
					binary.BigEndian.PutUint32(bad, length)
				} else {
					// The length is encrypted with a stream cipher, so it can
					// be changed by flipping bits of the ciphertext.
					delta := make([]byte, 4)
					binary.BigEndian.PutUint32(delta, origLength^length)
					for i := range delta {
						bad[i] ^= delta[i]
					}
				}
				// Trailing data in case the reader wants more than the
				// packet holds.
				bad = append(bad, make([]byte, 64)...)

				reader, err := newPacketCipher(clientKeys, algs, kr)
				if err != nil {
					t.Fatalf("newPacketCipher: %v", err)
				}
				_, err = reader.readCipherPacket(0, bytes.NewReader(bad))
				want := "ssh: MAC failure"
				if length < 5 {
					// A length that can't hold the padding length and 4 bytes
					// of padding is rejected whatever the padding length is.
					want = "ssh: invalid packet length, packet too small"
				}
				if err == nil || err.Error() != want {
					t.Errorf("length %d (padding length %d): got error %v, want %s", length, paddingLength, err, want)
				}
			}
		})
	}
}

// TestPaddingLengthAfterMAC checks that an invalid padding length is only
// reported after the MAC has been verified, as OpenSSH does, so that it does
// not tell anything about a packet that was not authenticated.
func TestPaddingLengthAfterMAC(t *testing.T) {
	kr := &kexResult{Hash: crypto.SHA1}
	tests := []DirectionAlgorithms{
		{Cipher: CipherAES128CTR, MAC: HMACSHA256, compression: compressionNone},
		{Cipher: CipherAES128CTR, MAC: HMACSHA256ETM, compression: compressionNone},
		{Cipher: InsecureCipherAES128CBC, MAC: HMACSHA256, compression: compressionNone},
		{Cipher: InsecureCipherAES128CBC, MAC: HMACSHA256ETM, compression: compressionNone},
		{Cipher: InsecureCipherTripleDESCBC, MAC: HMACSHA256, compression: compressionNone},
		{Cipher: InsecureCipherTripleDESCBC, MAC: HMACSHA256ETM, compression: compressionNone},
	}
	payload := []byte("padding length")
	for _, algs := range tests {
		t.Run(algs.Cipher+"+"+algs.MAC, func(t *testing.T) {
			newCipher := func() packetCipher {
				c, err := newPacketCipher(clientKeys, algs, kr)
				if err != nil {
					t.Fatalf("newPacketCipher: %v", err)
				}
				return c
			}

			// The smallest padding of at least 4 bytes that makes the packet
			// a multiple of 16 bytes, without the length field if it is not
			// encrypted.
			encrypted := 1 + len(payload)
			if !macModes[algs.MAC].etm {
				encrypted += 4
			}
			padding := 4
			for (encrypted+padding)%16 != 0 {
				padding++
			}

			// The padding length byte holds the actual padding length.
			packet := craftPacket(t, newCipher(), payload, padding, byte(padding), false)
			got, err := newCipher().readCipherPacket(0, bytes.NewReader(packet))
			if err != nil || !bytes.Equal(got, payload) {
				t.Fatalf("readCipherPacket: got %q, %v, want %q", got, err, payload)
			}

			length := 1 + len(payload) + padding
			for _, claimed := range []byte{0, 1, 2, 3, byte(length - 1), byte(length), 255} {
				// With a valid MAC the packet is rejected.
				packet := craftPacket(t, newCipher(), payload, padding, claimed, false)
				got, err := newCipher().readCipherPacket(0, bytes.NewReader(packet))
				if err == nil {
					t.Errorf("padding length %d: packet accepted, payload %q", claimed, got)
				} else if strings.HasSuffix(err.Error(), "MAC failure") {
					t.Errorf("padding length %d: valid MAC reported as a failure", claimed)
				}

				// With an invalid MAC the padding length must not be looked at.
				packet = craftPacket(t, newCipher(), payload, padding, claimed, true)
				// Trailing data in case the reader wants more than the packet
				// holds.
				packet = append(packet, make([]byte, 2*maxPacket)...)
				_, err = newCipher().readCipherPacket(0, bytes.NewReader(packet))
				if err == nil || !strings.HasSuffix(err.Error(), "MAC failure") {
					t.Errorf("padding length %d, corrupt MAC: got error %v, want MAC failure", claimed, err)
				}
			}
		})
	}
}

// TestStreamCipherMinPadding checks that packets with less than 4 bytes of
// padding, which RFC 4253, Section 6 forbids, are rejected, even if the MAC is
// valid.
func TestStreamCipherMinPadding(t *testing.T) {
	kr := &kexResult{Hash: crypto.SHA1}
	payload := []byte("minimum padding")
	for _, mac := range []string{HMACSHA256, HMACSHA256ETM} {
		algs := DirectionAlgorithms{Cipher: CipherAES128CTR, MAC: mac, compression: compressionNone}
		for paddingLength := 0; paddingLength <= 8; paddingLength++ {
			t.Run(fmt.Sprintf("%s/padding=%d", mac, paddingLength), func(t *testing.T) {
				w, err := newPacketCipher(clientKeys, algs, kr)
				if err != nil {
					t.Fatalf("newPacketCipher: %v", err)
				}
				packet := craftPacket(t, w, payload, paddingLength, byte(paddingLength), false)

				reader, err := newPacketCipher(clientKeys, algs, kr)
				if err != nil {
					t.Fatalf("newPacketCipher: %v", err)
				}
				got, err := reader.readCipherPacket(0, bytes.NewReader(packet))
				if paddingLength < 4 {
					if err == nil {
						t.Fatalf("packet with %d bytes of padding was accepted", paddingLength)
					}
					return
				}
				if err != nil {
					t.Fatalf("readCipherPacket: %v", err)
				}
				if !bytes.Equal(got, payload) {
					t.Errorf("got payload %q, want %q", got, payload)
				}
			})
		}
	}
}

// TestEtMPacketSizes checks that EtM packets of various sizes, which include
// ones larger than the initial packet buffer, round trip.
func TestEtMPacketSizes(t *testing.T) {
	kr := &kexResult{Hash: crypto.SHA1}
	for _, algs := range etmCipherTests {
		t.Run(algs.Cipher+"+"+algs.MAC, func(t *testing.T) {
			writer, err := newPacketCipher(clientKeys, algs, kr)
			if err != nil {
				t.Fatalf("newPacketCipher: %v", err)
			}
			reader, err := newPacketCipher(clientKeys, algs, kr)
			if err != nil {
				t.Fatalf("newPacketCipher: %v", err)
			}
			for seqNum, size := range []int{1, 15, 16, 17, 100, 2048, 5, 70000, 1} {
				payload := bytes.Repeat([]byte{byte(size)}, size)
				buf := &bytes.Buffer{}
				if err := writer.writeCipherPacket(uint32(seqNum), buf, rand.Reader, bytes.Clone(payload)); err != nil {
					t.Fatalf("writeCipherPacket(%d bytes): %v", size, err)
				}
				got, err := reader.readCipherPacket(uint32(seqNum), buf)
				if err != nil {
					t.Fatalf("readCipherPacket(%d bytes): %v", size, err)
				}
				if !bytes.Equal(got, payload) {
					t.Fatalf("payload of %d bytes: got %d bytes back", size, len(got))
				}
			}
		})
	}
}
