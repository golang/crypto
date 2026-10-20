// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build !go1.27 || fips140v1.0

package ssh

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// The public key sizes, from [SSH-MLDSA], Section 3, and [SSH-COMPOSITE-SIGS],
// Section 4.1.1.1, spelled out because crypto/mldsa is not available in this
// build.
var mldsaPublicKeySizes = map[string]int{
	KeyAlgoMLDSA44:        1312,
	KeyAlgoMLDSA65:        1952,
	KeyAlgoMLDSA87:        2592,
	KeyAlgoMLDSA44Ed25519: 1344,
}

func TestMLDSAUnsupported(t *testing.T) {
	if len(mldsaKeyAlgos) != 0 || len(mldsaCertAlgos) != 0 {
		t.Errorf("mldsaKeyAlgos = %v, mldsaCertAlgos = %v, want empty", mldsaKeyAlgos, mldsaCertAlgos)
	}

	supported := SupportedAlgorithms()
	insecure := InsecureAlgorithms()
	for algo := range mldsaPublicKeySizes {
		t.Run(algo, func(t *testing.T) {
			certAlgo, ok := certificateAlgo(algo)
			if !ok {
				t.Fatalf("no certificate algorithm for %s", algo)
			}
			for _, tt := range []struct {
				name  string
				algos []string
			}{
				{"SupportedAlgorithms.HostKeys", supported.HostKeys},
				{"SupportedAlgorithms.PublicKeyAuths", supported.PublicKeyAuths},
				{"InsecureAlgorithms.HostKeys", insecure.HostKeys},
				{"InsecureAlgorithms.PublicKeyAuths", insecure.PublicKeyAuths},
				{"defaultHostKeyAlgos", defaultHostKeyAlgos},
				{"defaultPubKeyAuthAlgos", defaultPubKeyAuthAlgos},
			} {
				for _, a := range []string{algo, certAlgo} {
					if slices.Contains(tt.algos, a) {
						t.Errorf("%s contains %s, but this build can't use it", tt.name, a)
					}
				}
			}

			keyBytes := make([]byte, mldsaPublicKeySizes[algo])
			blob := Marshal(struct {
				Name     string
				KeyBytes []byte
			}{algo, keyBytes})
			if _, err := ParsePublicKey(blob); !errors.Is(err, errors.ErrUnsupported) {
				t.Errorf("ParsePublicKey: got %v, want %v", err, errors.ErrUnsupported)
			}
			certBlob := Marshal(struct {
				Name     string
				Nonce    []byte
				KeyBytes []byte
			}{certAlgo, make([]byte, 32), keyBytes})
			if _, err := ParsePublicKey(certBlob); !errors.Is(err, errors.ErrUnsupported) {
				t.Errorf("ParsePublicKey(certificate): got %v, want %v", err, errors.ErrUnsupported)
			}

			// A configuration with only unavailable algorithms is rejected.
			c1, c2, err := netPipe()
			if err != nil {
				t.Fatalf("netPipe: %v", err)
			}
			defer c1.Close()
			defer c2.Close()
			conf := &ServerConfig{
				PublicKeyAuthAlgorithms: []string{algo},
				PublicKeyCallback: func(ConnMetadata, PublicKey) (*Permissions, error) {
					return nil, nil
				},
			}
			conf.AddHostKey(testSigners["ed25519"])
			if _, _, _, err := NewServerConn(c1, conf); err == nil ||
				!strings.Contains(err.Error(), "no supported public key authentication algorithms") {
				t.Errorf("NewServerConn: got %v, want a no supported algorithms error", err)
			}
		})
	}
}

func TestCompositeUnsupportedPrivateKey(t *testing.T) {
	pk1 := openSSHPrivateKey{
		Check1:  1,
		Check2:  1,
		Keytype: KeyAlgoMLDSA44Ed25519,
		Rest: Marshal(struct {
			Pub, Priv []byte
			Comment   string
		}{make([]byte, mldsaPublicKeySizes[KeyAlgoMLDSA44Ed25519]), make([]byte, 64), ""}),
	}
	key := append([]byte(privateKeyAuthMagic), Marshal(openSSHEncryptedPrivateKey{
		CipherName:   "none",
		KdfName:      "none",
		NumKeys:      1,
		PrivKeyBlock: Marshal(pk1),
	})...)
	if _, err := parseOpenSSHPrivateKey(key, unencryptedOpenSSHKey); !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("parseOpenSSHPrivateKey: got %v, want %v", err, errors.ErrUnsupported)
	}
}

func TestMLDSAUnsupportedKeyTypes(t *testing.T) {
	if _, err := NewPublicKey("not a key"); err == nil || !strings.Contains(err.Error(), "unsupported key type") {
		t.Errorf("NewPublicKey: %v", err)
	}
	if _, err := MarshalPrivateKey("not a key", "comment"); err == nil || !strings.Contains(err.Error(), "unsupported key type") {
		t.Errorf("MarshalPrivateKey: %v", err)
	}
}

func TestCompositeUnsupported(t *testing.T) {
	if _, err := GenerateCompositeKey(KeyAlgoMLDSA44Ed25519); !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("GenerateCompositeKey: got %v, want %v", err, errors.ErrUnsupported)
	}
	if _, err := NewCompositePrivateKey(KeyAlgoMLDSA44Ed25519, make([]byte, 64)); !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("NewCompositePrivateKey: got %v, want %v", err, errors.ErrUnsupported)
	}
	if _, err := (&CompositePrivateKey{}).Sign(nil, []byte("message"), nil); !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("Sign: got %v, want %v", err, errors.ErrUnsupported)
	}
	if _, err := NewPublicKey(&CompositePublicKey{}); !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("NewPublicKey: got %v, want %v", err, errors.ErrUnsupported)
	}
	if _, err := NewSignerFromKey(&CompositePrivateKey{}); !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("NewSignerFromKey: got %v, want %v", err, errors.ErrUnsupported)
	}
	if _, err := MarshalPrivateKey(&CompositePrivateKey{}, ""); !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("MarshalPrivateKey: got %v, want %v", err, errors.ErrUnsupported)
	}
}
