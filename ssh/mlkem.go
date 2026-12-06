// Copyright 2024 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ssh

import (
	"crypto"
	cryptoecdh "crypto/ecdh"
	"crypto/mlkem"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/curve25519"
)

// mlkem768WithCurve25519sha256 implements the hybrid ML-KEM768 with
// curve25519-sha256 key exchange method, as described by
// draft-kampanakis-curdle-ssh-pq-ke-05 section 2.3.3.
type mlkem768WithCurve25519sha256 struct{}

func (kex *mlkem768WithCurve25519sha256) Client(c packetConn, rand io.Reader, magics *handshakeMagics) (*kexResult, error) {
	var c25519kp curve25519KeyPair
	if err := c25519kp.generate(rand); err != nil {
		return nil, err
	}

	seed := make([]byte, mlkem.SeedSize)
	if _, err := io.ReadFull(rand, seed); err != nil {
		return nil, err
	}

	mlkemDk, err := mlkem.NewDecapsulationKey768(seed)
	if err != nil {
		return nil, err
	}

	hybridKey := append(mlkemDk.EncapsulationKey().Bytes(), c25519kp.pub[:]...)
	if err := c.writePacket(Marshal(&kexECDHInitMsg{hybridKey})); err != nil {
		return nil, err
	}

	packet, err := c.readPacket()
	if err != nil {
		return nil, err
	}

	var reply kexECDHReplyMsg
	if err = Unmarshal(packet, &reply); err != nil {
		return nil, err
	}

	if len(reply.EphemeralPubKey) != mlkem.CiphertextSize768+32 {
		return nil, errors.New("ssh: peer's mlkem768x25519 public value has wrong length")
	}

	// Perform KEM decapsulate operation to obtain shared key from ML-KEM.
	mlkem768Secret, err := mlkemDk.Decapsulate(reply.EphemeralPubKey[:mlkem.CiphertextSize768])
	if err != nil {
		return nil, err
	}

	// Complete Curve25519 ECDH to obtain its shared key.
	c25519Secret, err := curve25519.X25519(c25519kp.priv[:], reply.EphemeralPubKey[mlkem.CiphertextSize768:])
	if err != nil {
		return nil, fmt.Errorf("ssh: peer's mlkem768x25519 public value is not valid: %w", err)
	}
	// Compute actual shared key.
	h := sha256.New()
	h.Write(mlkem768Secret)
	h.Write(c25519Secret)
	secret := h.Sum(nil)

	h.Reset()
	magics.write(h)
	writeString(h, reply.HostKey)
	writeString(h, hybridKey)
	writeString(h, reply.EphemeralPubKey)

	K := make([]byte, stringLength(len(secret)))
	marshalString(K, secret)
	h.Write(K)

	return &kexResult{
		H:         h.Sum(nil),
		K:         K,
		HostKey:   reply.HostKey,
		Signature: reply.Signature,
		Hash:      crypto.SHA256,
	}, nil
}

func (kex *mlkem768WithCurve25519sha256) Server(c packetConn, rand io.Reader, magics *handshakeMagics, priv AlgorithmSigner, algo string) (*kexResult, error) {
	packet, err := c.readPacket()
	if err != nil {
		return nil, err
	}

	var kexInit kexECDHInitMsg
	if err = Unmarshal(packet, &kexInit); err != nil {
		return nil, err
	}

	if len(kexInit.ClientPubKey) != mlkem.EncapsulationKeySize768+32 {
		return nil, errors.New("ssh: peer's ML-KEM768/curve25519 public value has wrong length")
	}

	encapsulationKey, err := mlkem.NewEncapsulationKey768(kexInit.ClientPubKey[:mlkem.EncapsulationKeySize768])
	if err != nil {
		return nil, fmt.Errorf("ssh: peer's ML-KEM768 encapsulation key is not valid: %w", err)
	}
	// Perform KEM encapsulate operation to obtain ciphertext and shared key.
	mlkem768Secret, mlkem768Ciphertext := encapsulationKey.Encapsulate()

	// Perform server side of Curve25519 ECDH to obtain server public value and
	// shared key.
	var c25519kp curve25519KeyPair
	if err := c25519kp.generate(rand); err != nil {
		return nil, err
	}
	c25519Secret, err := curve25519.X25519(c25519kp.priv[:], kexInit.ClientPubKey[mlkem.EncapsulationKeySize768:])
	if err != nil {
		return nil, fmt.Errorf("ssh: peer's ML-KEM768/curve25519 public value is not valid: %w", err)
	}
	hybridKey := append(mlkem768Ciphertext, c25519kp.pub[:]...)

	// Compute actual shared key.
	h := sha256.New()
	h.Write(mlkem768Secret)
	h.Write(c25519Secret)
	secret := h.Sum(nil)

	hostKeyBytes := priv.PublicKey().Marshal()

	h.Reset()
	magics.write(h)
	writeString(h, hostKeyBytes)
	writeString(h, kexInit.ClientPubKey)
	writeString(h, hybridKey)

	K := make([]byte, stringLength(len(secret)))
	marshalString(K, secret)
	h.Write(K)

	H := h.Sum(nil)

	sig, err := signAndMarshal(priv, rand, H, algo)
	if err != nil {
		return nil, err
	}

	reply := kexECDHReplyMsg{
		EphemeralPubKey: hybridKey,
		HostKey:         hostKeyBytes,
		Signature:       sig,
	}
	if err := c.writePacket(Marshal(&reply)); err != nil {
		return nil, err
	}
	return &kexResult{
		H:         H,
		K:         K,
		HostKey:   hostKeyBytes,
		Signature: sig,
		Hash:      crypto.SHA256,
	}, nil
}

// mlkemParams describes an ML-KEM parameter set.
type mlkemParams struct {
	encapsulationKeySize int
	ciphertextSize       int
	// generate returns a new encapsulation key and the function that
	// decapsulates a ciphertext with its decapsulation key.
	generate    func() (encapsulationKey []byte, decapsulate func(ciphertext []byte) ([]byte, error), err error)
	encapsulate func(encapsulationKey []byte) (sharedKey, ciphertext []byte, err error)
}

var mlkem768Params = mlkemParams{
	encapsulationKeySize: mlkem.EncapsulationKeySize768,
	ciphertextSize:       mlkem.CiphertextSize768,
	generate: func() ([]byte, func([]byte) ([]byte, error), error) {
		dk, err := mlkem.GenerateKey768()
		if err != nil {
			return nil, nil, err
		}
		return dk.EncapsulationKey().Bytes(), dk.Decapsulate, nil
	},
	encapsulate: func(encapsulationKey []byte) ([]byte, []byte, error) {
		ek, err := mlkem.NewEncapsulationKey768(encapsulationKey)
		if err != nil {
			return nil, nil, err
		}
		sharedKey, ciphertext := ek.Encapsulate()
		return sharedKey, ciphertext, nil
	},
}

var mlkem1024Params = mlkemParams{
	encapsulationKeySize: mlkem.EncapsulationKeySize1024,
	ciphertextSize:       mlkem.CiphertextSize1024,
	generate: func() ([]byte, func([]byte) ([]byte, error), error) {
		dk, err := mlkem.GenerateKey1024()
		if err != nil {
			return nil, nil, err
		}
		return dk.EncapsulationKey().Bytes(), dk.Decapsulate, nil
	},
	encapsulate: func(encapsulationKey []byte) ([]byte, []byte, error) {
		ek, err := mlkem.NewEncapsulationKey1024(encapsulationKey)
		if err != nil {
			return nil, nil, err
		}
		sharedKey, ciphertext := ek.Encapsulate()
		return sharedKey, ciphertext, nil
	},
}

// mlkemWithECDH implements the hybrid ML-KEM with NIST curve ECDH key exchange
// methods described by RFC 10042: the ECDH public keys are uncompressed points
// and the ECDH shared secret enters the hash as a fixed size byte array.
type mlkemWithECDH struct {
	name  string
	kem   mlkemParams
	curve cryptoecdh.Curve
	// pointSize is the size of an uncompressed point of curve.
	pointSize int
	hash      crypto.Hash
}

var (
	mlkem768WithP256sha256 = &mlkemWithECDH{
		name:      KeyExchangeMLKEM768P256,
		kem:       mlkem768Params,
		curve:     cryptoecdh.P256(),
		pointSize: 65,
		hash:      crypto.SHA256,
	}
	mlkem1024WithP384sha384 = &mlkemWithECDH{
		name:      KeyExchangeMLKEM1024P384,
		kem:       mlkem1024Params,
		curve:     cryptoecdh.P384(),
		pointSize: 97,
		hash:      crypto.SHA384,
	}
)

// sharedSecret returns the shared secret K, encoded as a string.
func (kex *mlkemWithECDH) sharedSecret(kemSecret, ecdhSecret []byte) []byte {
	h := kex.hash.New()
	h.Write(kemSecret)
	h.Write(ecdhSecret)
	secret := h.Sum(nil)
	K := make([]byte, stringLength(len(secret)))
	marshalString(K, secret)
	return K
}

func (kex *mlkemWithECDH) exchangeHash(magics *handshakeMagics, hostKey, clientInit, serverReply, K []byte) []byte {
	h := kex.hash.New()
	magics.write(h)
	writeString(h, hostKey)
	writeString(h, clientInit)
	writeString(h, serverReply)
	h.Write(K)
	return h.Sum(nil)
}

func (kex *mlkemWithECDH) Client(c packetConn, rand io.Reader, magics *handshakeMagics) (*kexResult, error) {
	ecdhKey, err := kex.curve.GenerateKey(rand)
	if err != nil {
		return nil, err
	}
	encapsulationKey, decapsulate, err := kex.kem.generate()
	if err != nil {
		return nil, err
	}
	clientInit := append(encapsulationKey, ecdhKey.PublicKey().Bytes()...)
	if err := c.writePacket(Marshal(&kexECDHInitMsg{clientInit})); err != nil {
		return nil, err
	}

	packet, err := c.readPacket()
	if err != nil {
		return nil, err
	}
	var reply kexECDHReplyMsg
	if err = Unmarshal(packet, &reply); err != nil {
		return nil, err
	}
	if len(reply.EphemeralPubKey) != kex.kem.ciphertextSize+kex.pointSize {
		return nil, fmt.Errorf("ssh: peer's %s public value has wrong length", kex.name)
	}
	kemSecret, err := decapsulate(reply.EphemeralPubKey[:kex.kem.ciphertextSize])
	if err != nil {
		return nil, err
	}
	serverKey, err := kex.curve.NewPublicKey(reply.EphemeralPubKey[kex.kem.ciphertextSize:])
	if err != nil {
		return nil, fmt.Errorf("ssh: peer's %s public value is not valid: %w", kex.name, err)
	}
	ecdhSecret, err := ecdhKey.ECDH(serverKey)
	if err != nil {
		return nil, fmt.Errorf("ssh: peer's %s public value is not valid: %w", kex.name, err)
	}

	K := kex.sharedSecret(kemSecret, ecdhSecret)
	return &kexResult{
		H:         kex.exchangeHash(magics, reply.HostKey, clientInit, reply.EphemeralPubKey, K),
		K:         K,
		HostKey:   reply.HostKey,
		Signature: reply.Signature,
		Hash:      kex.hash,
	}, nil
}

func (kex *mlkemWithECDH) Server(c packetConn, rand io.Reader, magics *handshakeMagics, priv AlgorithmSigner, algo string) (*kexResult, error) {
	packet, err := c.readPacket()
	if err != nil {
		return nil, err
	}
	var kexInit kexECDHInitMsg
	if err = Unmarshal(packet, &kexInit); err != nil {
		return nil, err
	}
	clientInit := kexInit.ClientPubKey
	if len(clientInit) != kex.kem.encapsulationKeySize+kex.pointSize {
		return nil, fmt.Errorf("ssh: peer's %s public value has wrong length", kex.name)
	}
	kemSecret, ciphertext, err := kex.kem.encapsulate(clientInit[:kex.kem.encapsulationKeySize])
	if err != nil {
		return nil, fmt.Errorf("ssh: peer's %s encapsulation key is not valid: %w", kex.name, err)
	}
	clientKey, err := kex.curve.NewPublicKey(clientInit[kex.kem.encapsulationKeySize:])
	if err != nil {
		return nil, fmt.Errorf("ssh: peer's %s public value is not valid: %w", kex.name, err)
	}
	ecdhKey, err := kex.curve.GenerateKey(rand)
	if err != nil {
		return nil, err
	}
	ecdhSecret, err := ecdhKey.ECDH(clientKey)
	if err != nil {
		return nil, fmt.Errorf("ssh: peer's %s public value is not valid: %w", kex.name, err)
	}
	serverReply := append(ciphertext, ecdhKey.PublicKey().Bytes()...)

	K := kex.sharedSecret(kemSecret, ecdhSecret)
	hostKeyBytes := priv.PublicKey().Marshal()
	H := kex.exchangeHash(magics, hostKeyBytes, clientInit, serverReply, K)
	sig, err := signAndMarshal(priv, rand, H, algo)
	if err != nil {
		return nil, err
	}
	reply := kexECDHReplyMsg{
		EphemeralPubKey: serverReply,
		HostKey:         hostKeyBytes,
		Signature:       sig,
	}
	if err := c.writePacket(Marshal(&reply)); err != nil {
		return nil, err
	}
	return &kexResult{
		H:         H,
		K:         K,
		HostKey:   hostKeyBytes,
		Signature: sig,
		Hash:      kex.hash,
	}, nil
}
