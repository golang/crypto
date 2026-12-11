// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build go1.27 && !fips140v1.0

package ssh

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"errors"
	"fmt"
	"io"
	"math/big"
)

// mldsaKeyAlgos are the public key algorithms based on ML-DSA implemented by
// this package.
var mldsaKeyAlgos = []string{
	KeyAlgoMLDSA44,
	KeyAlgoMLDSA65,
	KeyAlgoMLDSA87,
	KeyAlgoMLDSA44Ed25519,
	KeyAlgoMLDSA87P384,
}

// mldsaCertAlgos are the certificate algorithms for the keys in mldsaKeyAlgos.
var mldsaCertAlgos = []string{
	CertAlgoMLDSA44v01Go,
	CertAlgoMLDSA65v01Go,
	CertAlgoMLDSA87v01Go,
	CertAlgoMLDSA44Ed25519,
	CertAlgoMLDSA87P384,
}

var errNotMLDSAKey = errors.New("ssh: not an ML-DSA key")

// mldsaParameters returns the ML-DSA parameter set for the given public key
// algorithm name.
func mldsaParameters(algo string) (mldsa.Parameters, error) {
	switch algo {
	case KeyAlgoMLDSA44:
		return mldsa.MLDSA44(), nil
	case KeyAlgoMLDSA65:
		return mldsa.MLDSA65(), nil
	case KeyAlgoMLDSA87:
		return mldsa.MLDSA87(), nil
	default:
		return mldsa.Parameters{}, fmt.Errorf("ssh: not an ML-DSA algorithm: %q", algo)
	}
}

// mldsaKeyAlgo returns the public key algorithm name for the given ML-DSA
// parameter set.
func mldsaKeyAlgo(params mldsa.Parameters) string {
	switch params {
	case mldsa.MLDSA44():
		return KeyAlgoMLDSA44
	case mldsa.MLDSA65():
		return KeyAlgoMLDSA65
	case mldsa.MLDSA87():
		return KeyAlgoMLDSA87
	default:
		panic("ssh: internal error: unknown ML-DSA parameter set: " + params.String())
	}
}

// mldsaPublicKey implements PublicKey for the ML-DSA algorithms of [SSH-MLDSA].
type mldsaPublicKey struct {
	key *mldsa.PublicKey
}

func (k *mldsaPublicKey) Type() string {
	return mldsaKeyAlgo(k.key.Parameters())
}

func parseMLDSA(in []byte, algo string) (out PublicKey, rest []byte, err error) {
	params, err := mldsaParameters(algo)
	if err != nil {
		return nil, nil, err
	}

	var w struct {
		KeyBytes []byte
		Rest     []byte `ssh:"rest"`
	}

	if err := Unmarshal(in, &w); err != nil {
		return nil, nil, err
	}

	key, err := mldsa.NewPublicKey(params, w.KeyBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("ssh: invalid %s public key: %v", params, err)
	}

	return &mldsaPublicKey{key: key}, w.Rest, nil
}

func (k *mldsaPublicKey) Marshal() []byte {
	w := struct {
		Name     string
		KeyBytes []byte
	}{
		k.Type(),
		k.key.Bytes(),
	}
	return Marshal(&w)
}

func (k *mldsaPublicKey) Verify(b []byte, sig *Signature) error {
	if sig.Format != k.Type() {
		return fmt.Errorf("ssh: signature type %q for key type %q", sig.Format, k.Type())
	}
	// nil options select pure ML-DSA with an empty context, as required by
	// [SSH-MLDSA], Sections 6 and 8.
	if err := mldsa.Verify(k.key, b, sig.Blob, nil); err != nil {
		return errors.New("ssh: signature did not verify")
	}

	return nil
}

func (k *mldsaPublicKey) CryptoPublicKey() crypto.PublicKey {
	return k.key
}

// newMLDSAPublicKey returns a PublicKey wrapping key.
func newMLDSAPublicKey(key crypto.PublicKey) (PublicKey, error) {
	switch k := key.(type) {
	case *mldsa.PublicKey:
		if k == nil || *k == (mldsa.PublicKey{}) {
			return nil, errors.New("ssh: invalid ML-DSA public key")
		}
		return &mldsaPublicKey{key: k}, nil
	default:
		return nil, errNotMLDSAKey
	}
}

// newSSHCompositePublicKey returns a PublicKey wrapping key.
func newSSHCompositePublicKey(key *CompositePublicKey) (PublicKey, error) {
	if key == nil || key.mldsa == nil {
		return nil, errors.New("ssh: invalid composite public key")
	}
	return &sshCompositePublicKey{key: key}, nil
}

// sshCompositePublicKey implements PublicKey for the composite algorithms of
// [SSH-COMPOSITE-SIGS].
type sshCompositePublicKey struct {
	key *CompositePublicKey
}

func (k *sshCompositePublicKey) Type() string {
	return k.key.params.algo
}

func parseComposite(in []byte, algo string) (out PublicKey, rest []byte, err error) {
	var w struct {
		KeyBytes []byte
		Rest     []byte `ssh:"rest"`
	}

	if err := Unmarshal(in, &w); err != nil {
		return nil, nil, err
	}

	key, err := newCompositePublicKey(algo, w.KeyBytes)
	if err != nil {
		return nil, nil, err
	}

	return &sshCompositePublicKey{key: key}, w.Rest, nil
}

func (k *sshCompositePublicKey) Marshal() []byte {
	w := struct {
		Name     string
		KeyBytes []byte
	}{
		k.Type(),
		k.key.bytes(),
	}
	return Marshal(&w)
}

func (k *sshCompositePublicKey) Verify(b []byte, sig *Signature) error {
	if sig.Format != k.Type() {
		return fmt.Errorf("ssh: signature type %q for key type %q", sig.Format, k.Type())
	}
	return k.key.verify(b, nil, sig.Blob)
}

func (k *sshCompositePublicKey) CryptoPublicKey() crypto.PublicKey {
	return k.key
}

type openSSHCompositePrivateKey struct {
	Pub     []byte
	Priv    []byte
	Comment string
	Pad     []byte `ssh:"rest"`
}

// parseOpenSSHCompositePrivateKey parses the key fields of an OpenSSH private
// key of the composite algorithm algo.
func parseOpenSSHCompositePrivateKey(algo string, in []byte) (crypto.PrivateKey, error) {
	var key openSSHCompositePrivateKey
	if err := Unmarshal(in, &key); err != nil {
		return nil, err
	}

	if err := checkOpenSSHKeyPadding(key.Pad); err != nil {
		return nil, err
	}

	pk, err := NewCompositePrivateKey(algo, key.Priv)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(pk.publicKey().bytes(), key.Pub) {
		return nil, errors.New("ssh: public key does not match private key")
	}
	return pk, nil
}

// marshalOpenSSHCompositePrivateKey returns the key type, the public key blob
// and the key fields of an OpenSSH private key for key.
func marshalOpenSSHCompositePrivateKey(k *CompositePrivateKey, comment string) (keyType string, pubKey, rest []byte, err error) {
	if k == nil || k.mldsa == nil {
		return "", nil, nil, errors.New("ssh: invalid composite private key")
	}
	keyType = k.Algorithm()
	pub := k.publicKey().bytes()
	pubKey = Marshal(struct {
		KeyType string
		Pub     []byte
	}{keyType, pub})
	rest = Marshal(openSSHCompositePrivateKey{
		Pub:     pub,
		Priv:    k.Bytes(),
		Comment: comment,
	})
	return keyType, pubKey, rest, nil
}

// compositePrefix is the prefix of the message representative M' of
// [SSH-COMPOSITE-SIGS], Section 4.2.2.
const compositePrefix = "CompositeAlgorithmSignatures2025"

// compositeParams describes a composite algorithm of [SSH-COMPOSITE-SIGS].
// The traditional component is ECDSA on curve, with hash, if curve is set,
// and Ed25519 otherwise.
type compositeParams struct {
	algo  string
	label string
	mldsa mldsa.Parameters
	curve elliptic.Curve
	hash  crypto.Hash
}

var compositeAlgos = map[string]*compositeParams{
	KeyAlgoMLDSA44Ed25519: {
		algo:  KeyAlgoMLDSA44Ed25519,
		label: "COMPSIG-MLDSA44-Ed25519-SHA512",
		mldsa: mldsa.MLDSA44(),
	},
	KeyAlgoMLDSA87P384: {
		algo:  KeyAlgoMLDSA87P384,
		label: "COMPSIG-MLDSA87-ECDSA-P384-SHA512",
		mldsa: mldsa.MLDSA87(),
		curve: elliptic.P384(),
		hash:  crypto.SHA384,
	},
}

func compositeParamsForAlgo(algo string) (*compositeParams, error) {
	p, ok := compositeAlgos[algo]
	if !ok {
		return nil, fmt.Errorf("ssh: unsupported composite algorithm %q: %w", algo, errors.ErrUnsupported)
	}
	return p, nil
}

// ecdsaPointSize returns the size of an uncompressed point on p.curve.
func (p *compositeParams) ecdsaPointSize() int {
	return 1 + 2*((p.curve.Params().BitSize+7)/8)
}

// publicKeySize returns the size of the composite raw public key: an ECDSA
// point is encoded as a string.
func (p *compositeParams) publicKeySize() int {
	if p.curve != nil {
		return p.mldsa.PublicKeySize() + 4 + p.ecdsaPointSize()
	}
	return p.mldsa.PublicKeySize() + ed25519.PublicKeySize
}

// message returns the message representative M' of [SSH-COMPOSITE-SIGS],
// Section 4.2.2.
func (p *compositeParams) message(message, ctx []byte) ([]byte, error) {
	if len(ctx) > 255 {
		return nil, errors.New("ssh: context too long")
	}
	h := sha512.Sum512(message)
	m := make([]byte, 0, len(compositePrefix)+len(p.label)+1+len(ctx)+len(h))
	m = append(m, compositePrefix...)
	m = append(m, p.label...)
	m = append(m, byte(len(ctx)))
	m = append(m, ctx...)
	return append(m, h[:]...), nil
}

// CompositePrivateKey is a private key of a composite algorithm of
// [SSH-COMPOSITE-SIGS], such as [KeyAlgoMLDSA44Ed25519]. It implements
// [crypto.Signer].
//
// A CompositePrivateKey is safe for concurrent use.
type CompositePrivateKey struct {
	params  *compositeParams
	mldsa   *mldsa.PrivateKey
	ed25519 ed25519.PrivateKey
	ecdsa   *ecdsa.PrivateKey
}

// CompositePublicKey is a public key of a composite algorithm of
// [SSH-COMPOSITE-SIGS].
//
// A CompositePublicKey is safe for concurrent use.
type CompositePublicKey struct {
	params  *compositeParams
	mldsa   *mldsa.PublicKey
	ed25519 ed25519.PublicKey
	ecdsa   *ecdsa.PublicKey
}

// GenerateCompositeKey generates a new private key for the composite
// algorithm algo, drawing random bytes from a secure source. The supported
// algorithms are [KeyAlgoMLDSA44Ed25519] and [KeyAlgoMLDSA87P384].
//
// It returns an error wrapping [errors.ErrUnsupported] if algo is not a
// supported composite algorithm, before Go 1.27, or when using the FIPS 140-3
// Go Cryptographic Module v1.0.0.
func GenerateCompositeKey(algo string) (*CompositePrivateKey, error) {
	p, err := compositeParamsForAlgo(algo)
	if err != nil {
		return nil, err
	}
	mk, err := mldsa.GenerateKey(p.mldsa)
	if err != nil {
		return nil, err
	}
	k := &CompositePrivateKey{params: p, mldsa: mk}
	if p.curve != nil {
		if k.ecdsa, err = ecdsa.GenerateKey(p.curve, rand.Reader); err != nil {
			return nil, err
		}
		return k, nil
	}
	if _, k.ed25519, err = ed25519.GenerateKey(nil); err != nil {
		return nil, err
	}
	return k, nil
}

// NewCompositePrivateKey decodes a private key of the composite algorithm
// algo from its composite raw private key, defined in [SSH-COMPOSITE-SIGS],
// Section 4.1. For [KeyAlgoMLDSA44Ed25519], that is the 32-byte ML-DSA-44
// seed followed by the 32-byte Ed25519 seed. For [KeyAlgoMLDSA87P384], that
// is the 32-byte ML-DSA-87 seed followed by the ECDSA P-384 private key as
// an mpint. The component private keys must not be reused in a standalone
// key or in another composite key.
//
// It returns an error wrapping [errors.ErrUnsupported] if algo is not a
// supported composite algorithm, before Go 1.27, or when using the FIPS 140-3
// Go Cryptographic Module v1.0.0.
func NewCompositePrivateKey(algo string, key []byte) (*CompositePrivateKey, error) {
	p, err := compositeParamsForAlgo(algo)
	if err != nil {
		return nil, err
	}
	if len(key) < mldsa.PrivateKeySize {
		return nil, fmt.Errorf("ssh: invalid %s private key size %d", algo, len(key))
	}
	mk, err := mldsa.NewPrivateKey(p.mldsa, key[:mldsa.PrivateKeySize])
	if err != nil {
		return nil, err
	}
	k := &CompositePrivateKey{params: p, mldsa: mk}
	rest := key[mldsa.PrivateKeySize:]
	if p.curve != nil {
		if k.ecdsa, err = parseCompositeECDSAPrivateKey(p.curve, rest); err != nil {
			return nil, fmt.Errorf("ssh: invalid %s private key: %w", algo, err)
		}
		return k, nil
	}
	if len(rest) != ed25519.SeedSize {
		return nil, fmt.Errorf("ssh: invalid %s private key size %d", algo, len(key))
	}
	k.ed25519 = ed25519.NewKeyFromSeed(rest)
	return k, nil
}

// parseCompositeECDSAPrivateKey parses the ECDSA private key encoded as an
// mpint that fills in.
func parseCompositeECDSAPrivateKey(curve elliptic.Curve, in []byte) (*ecdsa.PrivateKey, error) {
	d, rest, ok := parseInt(in)
	if !ok || len(rest) != 0 {
		return nil, errors.New("malformed ECDSA private key")
	}
	size := (curve.Params().BitSize + 7) / 8
	if d.Sign() <= 0 || d.BitLen() > 8*size {
		return nil, errors.New("ECDSA private key out of range")
	}
	return ecdsa.ParseRawPrivateKey(curve, d.FillBytes(make([]byte, size)))
}

// Algorithm returns the public key algorithm of k, such as
// [KeyAlgoMLDSA44Ed25519].
func (k *CompositePrivateKey) Algorithm() string {
	if k.params == nil {
		return ""
	}
	return k.params.algo
}

// Bytes returns the composite raw private key of k, as accepted by
// [NewCompositePrivateKey].
func (k *CompositePrivateKey) Bytes() []byte {
	if k.mldsa == nil {
		return nil
	}
	b := bytes.Clone(k.mldsa.Bytes())
	if k.ecdsa != nil {
		d, err := k.ecdsa.Bytes()
		if err != nil {
			return nil
		}
		return append(b, Marshal(struct{ D *big.Int }{new(big.Int).SetBytes(d)})...)
	}
	return append(b, k.ed25519.Seed()...)
}

// Public returns the corresponding [*CompositePublicKey].
func (k *CompositePrivateKey) Public() crypto.PublicKey {
	return k.publicKey()
}

func (k *CompositePrivateKey) publicKey() *CompositePublicKey {
	if k == nil || k.mldsa == nil {
		return &CompositePublicKey{}
	}
	pub := &CompositePublicKey{params: k.params, mldsa: k.mldsa.PublicKey()}
	if k.ecdsa != nil {
		pub.ecdsa = &k.ecdsa.PublicKey
	} else {
		pub.ed25519 = k.ed25519.Public().(ed25519.PublicKey)
	}
	return pub
}

// Equal reports whether k and x are the same key.
func (k *CompositePrivateKey) Equal(x crypto.PrivateKey) bool {
	xk, ok := x.(*CompositePrivateKey)
	if !ok || xk == nil || k.mldsa == nil || xk.params != k.params {
		return false
	}
	if k.ecdsa != nil {
		return k.mldsa.Equal(xk.mldsa) && k.ecdsa.Equal(xk.ecdsa)
	}
	return k.mldsa.Equal(xk.mldsa) && k.ed25519.Equal(xk.ed25519)
}

// Sign returns the composite signature of message with an empty context,
// defined in [SSH-COMPOSITE-SIGS], Section 4.2.2, not encoded in the SSH
// signature format. For [KeyAlgoMLDSA44Ed25519], that is the 2420-byte
// ML-DSA-44 signature followed by the 64-byte Ed25519 signature. For
// [KeyAlgoMLDSA87P384], that is the 4627-byte ML-DSA-87 signature followed by
// the ECDSA r and s as mpints. The message is signed directly and must not be
// pre-hashed: opts.HashFunc must return zero. rand is ignored.
func (k *CompositePrivateKey) Sign(rand io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts != nil && opts.HashFunc() != 0 {
		return nil, errors.New("ssh: composite keys cannot sign hashed messages")
	}
	var ctx string
	switch o := opts.(type) {
	case *mldsa.Options:
		if o != nil {
			ctx = o.Context
		}
	case *ed25519.Options:
		ctx = o.Context
	}
	if ctx != "" {
		return nil, errors.New("ssh: composite keys don't support signature contexts")
	}
	if k.mldsa == nil {
		return nil, errors.New("ssh: invalid composite private key")
	}
	return k.sign(message, nil)
}

func (k *CompositePrivateKey) sign(message, ctx []byte) ([]byte, error) {
	m, err := k.params.message(message, ctx)
	if err != nil {
		return nil, err
	}
	sig, err := k.mldsa.Sign(nil, m, &mldsa.Options{Context: k.params.label})
	if err != nil {
		return nil, err
	}
	if k.ecdsa != nil {
		h := k.params.hash.New()
		h.Write(m)
		r, s, err := ecdsa.Sign(rand.Reader, k.ecdsa, h.Sum(nil))
		if err != nil {
			return nil, err
		}
		return append(sig, Marshal(struct{ R, S *big.Int }{r, s})...), nil
	}
	return append(sig, ed25519.Sign(k.ed25519, m)...), nil
}

// newCompositePublicKey decodes a public key of the composite algorithm algo
// from its encoding in [SSH-COMPOSITE-SIGS].
func newCompositePublicKey(algo string, encoding []byte) (*CompositePublicKey, error) {
	p, err := compositeParamsForAlgo(algo)
	if err != nil {
		return nil, err
	}
	if len(encoding) != p.publicKeySize() {
		return nil, fmt.Errorf("ssh: invalid %s public key size %d", algo, len(encoding))
	}
	n := p.mldsa.PublicKeySize()
	mk, err := mldsa.NewPublicKey(p.mldsa, encoding[:n])
	if err != nil {
		return nil, err
	}
	k := &CompositePublicKey{params: p, mldsa: mk}
	if p.curve != nil {
		point, rest, ok := parseString(encoding[n:])
		if !ok || len(rest) != 0 {
			return nil, fmt.Errorf("ssh: invalid %s public key", algo)
		}
		if k.ecdsa, err = ecdsa.ParseUncompressedPublicKey(p.curve, point); err != nil {
			return nil, fmt.Errorf("ssh: invalid %s public key: %w", algo, err)
		}
		return k, nil
	}
	k.ed25519 = bytes.Clone(encoding[n:])
	return k, nil
}

// Algorithm returns the public key algorithm of k, such as
// [KeyAlgoMLDSA44Ed25519].
func (k *CompositePublicKey) Algorithm() string {
	if k.params == nil {
		return ""
	}
	return k.params.algo
}

func (k *CompositePublicKey) bytes() []byte {
	b := bytes.Clone(k.mldsa.Bytes())
	if k.ecdsa != nil {
		point, err := k.ecdsa.Bytes()
		if err != nil {
			return nil
		}
		return append(b, Marshal(struct{ Q []byte }{point})...)
	}
	return append(b, k.ed25519...)
}

// Equal reports whether k and x are the same key.
func (k *CompositePublicKey) Equal(x crypto.PublicKey) bool {
	xk, ok := x.(*CompositePublicKey)
	if !ok || xk == nil || k.mldsa == nil || xk.params != k.params {
		return false
	}
	if k.ecdsa != nil {
		return k.mldsa.Equal(xk.mldsa) && k.ecdsa.Equal(xk.ecdsa)
	}
	return k.mldsa.Equal(xk.mldsa) && k.ed25519.Equal(xk.ed25519)
}

func (k *CompositePublicKey) verify(message, ctx, sig []byte) error {
	n := k.params.mldsa.SignatureSize()
	if len(sig) < n {
		return errors.New("ssh: signature did not verify")
	}
	m, err := k.params.message(message, ctx)
	if err != nil {
		return err
	}
	mldsaErr := mldsa.Verify(k.mldsa, m, sig[:n], &mldsa.Options{Context: k.params.label})
	var traditionalOK bool
	if k.ecdsa != nil {
		var rs struct {
			R, S *big.Int
			Rest []byte `ssh:"rest"`
		}
		if err := Unmarshal(sig[n:], &rs); err == nil && len(rs.Rest) == 0 {
			h := k.params.hash.New()
			h.Write(m)
			traditionalOK = ecdsa.Verify(k.ecdsa, h.Sum(nil), rs.R, rs.S)
		}
	} else {
		traditionalOK = len(sig) == n+ed25519.SignatureSize && ed25519.Verify(k.ed25519, m, sig[n:])
	}
	if mldsaErr != nil || !traditionalOK {
		return errors.New("ssh: signature did not verify")
	}
	return nil
}
