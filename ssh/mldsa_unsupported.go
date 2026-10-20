// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build !go1.27 || fips140v1.0

package ssh

import (
	"crypto"
	"errors"
	"fmt"
	"io"
)

var mldsaKeyAlgos, mldsaCertAlgos []string

var errMLDSAUnsupported = fmt.Errorf("ssh: ML-DSA is not available in this build: %w",
	errors.ErrUnsupported)

var errNotMLDSAKey = errors.New("ssh: not an ML-DSA key")

func parseMLDSA(in []byte, algo string) (out PublicKey, rest []byte, err error) {
	return nil, nil, errMLDSAUnsupported
}

func parseComposite(in []byte, algo string) (out PublicKey, rest []byte, err error) {
	return nil, nil, errMLDSAUnsupported
}

func parseOpenSSHCompositePrivateKey(algo string, in []byte) (crypto.PrivateKey, error) {
	return nil, errMLDSAUnsupported
}

func marshalOpenSSHCompositePrivateKey(key crypto.PrivateKey, comment string) (keyType string, pubKey, rest []byte, err error) {
	if _, ok := key.(*CompositePrivateKey); ok {
		return "", nil, nil, errMLDSAUnsupported
	}
	return "", nil, nil, fmt.Errorf("ssh: unsupported key type %T", key)
}

func newMLDSAPublicKey(key crypto.PublicKey) (PublicKey, error) {
	if _, ok := key.(*CompositePublicKey); ok {
		return nil, errMLDSAUnsupported
	}
	return nil, errNotMLDSAKey
}

// CompositePrivateKey is a private key of a composite algorithm of
// [SSH-COMPOSITE-SIGS], such as [KeyAlgoMLDSA44Ed25519]. It implements
// crypto.Signer.
//
// A CompositePrivateKey is safe for concurrent use.
type CompositePrivateKey struct{}

// CompositePublicKey is a public key of a composite algorithm of
// [SSH-COMPOSITE-SIGS].
//
// A CompositePublicKey is safe for concurrent use.
type CompositePublicKey struct{}

// GenerateCompositeKey generates a new private key for the composite
// algorithm algo, drawing random bytes from a secure source.
//
// It returns an error wrapping errors.ErrUnsupported if algo is not a
// supported composite algorithm, before Go 1.27, or when using the FIPS 140-3
// Go Cryptographic Module v1.0.0.
func GenerateCompositeKey(algo string) (*CompositePrivateKey, error) {
	return nil, errMLDSAUnsupported
}

// NewCompositePrivateKey decodes a private key of the composite algorithm
// algo from its encoding in [SSH-COMPOSITE-SIGS]. For [KeyAlgoMLDSA44Ed25519]
// it is the 32-byte ML-DSA-44 seed followed by the 32-byte Ed25519 seed.
//
// It returns an error wrapping errors.ErrUnsupported if algo is not a
// supported composite algorithm, before Go 1.27, or when using the FIPS 140-3
// Go Cryptographic Module v1.0.0.
func NewCompositePrivateKey(algo string, key []byte) (*CompositePrivateKey, error) {
	return nil, errMLDSAUnsupported
}

// Algorithm returns the public key algorithm of k, such as
// [KeyAlgoMLDSA44Ed25519].
func (k *CompositePrivateKey) Algorithm() string {
	return ""
}

// Bytes returns the encoding of k in [SSH-COMPOSITE-SIGS].
func (k *CompositePrivateKey) Bytes() []byte {
	return nil
}

// Public returns the corresponding *CompositePublicKey.
func (k *CompositePrivateKey) Public() crypto.PublicKey {
	return &CompositePublicKey{}
}

// Equal reports whether k and x are the same key.
func (k *CompositePrivateKey) Equal(x crypto.PrivateKey) bool {
	return false
}

// Sign returns the composite signature of message, with an empty context.
// The message is signed directly and must not be pre-hashed: opts.HashFunc
// must return zero. rand is ignored.
func (k *CompositePrivateKey) Sign(rand io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	return nil, errMLDSAUnsupported
}

// Algorithm returns the public key algorithm of k, such as
// [KeyAlgoMLDSA44Ed25519].
func (k *CompositePublicKey) Algorithm() string {
	return ""
}

// Equal reports whether k and x are the same key.
func (k *CompositePublicKey) Equal(x crypto.PublicKey) bool {
	return false
}
