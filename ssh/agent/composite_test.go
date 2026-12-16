// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build go1.27 && !fips140v1.0

package agent

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/testdata"
)

type compositeTestKey struct {
	algo, certAlgo          string
	privateKey, certificate string
}

var compositeTestKeys = []compositeTestKey{
	{ssh.KeyAlgoMLDSA44Ed25519, ssh.CertAlgoMLDSA44Ed25519, testdata.MLDSA44Ed25519OpenSSHKey.PrivateKey, testdata.MLDSA44Ed25519OpenSSHKey.Certificate},
	{ssh.KeyAlgoMLDSA87P384, ssh.CertAlgoMLDSA87P384, testdata.MLDSA87P384OpenSSHKey.PrivateKey, testdata.MLDSA87P384OpenSSHKey.Certificate},
}

func TestCompositeAddIdentityFormat(t *testing.T) {
	for _, tk := range compositeTestKeys {
		t.Run(tk.algo, func(t *testing.T) {
			testCompositeAddIdentityFormat(t, tk)
		})
	}
}

func testCompositeAddIdentityFormat(t *testing.T, tk compositeTestKey) {
	raw, err := ssh.ParseRawPrivateKey([]byte(tk.privateKey))
	if err != nil {
		t.Fatal(err)
	}
	priv, ok := raw.(*ssh.CompositePrivateKey)
	if !ok {
		t.Fatalf("got %T, want *ssh.CompositePrivateKey", raw)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(tk.certificate))
	if err != nil {
		t.Fatal(err)
	}
	cert, ok := pub.(*ssh.Certificate)
	if !ok {
		t.Fatalf("got %T, want *ssh.Certificate", pub)
	}
	var keyBlob struct {
		Name     string
		KeyBytes []byte
	}
	if err := ssh.Unmarshal(cert.Key.Marshal(), &keyBlob); err != nil {
		t.Fatal(err)
	}

	for _, lifetime := range []uint32{0, 60} {
		t.Run(fmt.Sprintf("lifetime=%d", lifetime), func(t *testing.T) {
			msgType := byte(agentAddIdentity)
			var constraints []byte
			if lifetime != 0 {
				msgType = agentAddIDConstrained
				constraints = ssh.Marshal(constrainLifetimeAgentMsg{lifetime})
			}
			keyMsg := append([]byte{msgType}, ssh.Marshal(struct {
				Name      string
				Pub, Priv []byte
				Comment   string
			}{tk.algo, keyBlob.KeyBytes, priv.Bytes(), "key"})...)
			keyMsg = append(keyMsg, constraints...)
			certMsg := append([]byte{msgType}, ssh.Marshal(struct {
				Name            string
				CertBytes, Priv []byte
				Comment         string
			}{tk.certAlgo, cert.Marshal(), priv.Bytes(), "cert"})...)
			certMsg = append(certMsg, constraints...)

			// The client sets the message type of constrained keys.
			got, err := marshalCompositeKey(priv, "key", constraints)
			if err == nil {
				got[0] = msgType
			}
			if err != nil || !bytes.Equal(got, keyMsg) {
				t.Errorf("marshalCompositeKey: %v, message differs: %v", err, !bytes.Equal(got, keyMsg))
			}
			got, err = marshalCompositeCert(priv, cert, "cert", constraints)
			if err == nil {
				got[0] = msgType
			}
			if err != nil || !bytes.Equal(got, certMsg) {
				t.Errorf("marshalCompositeCert: %v, message differs: %v", err, !bytes.Equal(got, certMsg))
			}

			if k, err := parseCompositeKey(keyMsg); err != nil {
				t.Errorf("parseCompositeKey: %v", err)
			} else if k.LifetimeSecs != lifetime {
				t.Errorf("parseCompositeKey: lifetime %d, want %d", k.LifetimeSecs, lifetime)
			}
			if k, err := parseCompositeCert(certMsg); err != nil {
				t.Errorf("parseCompositeCert: %v", err)
			} else if k.LifetimeSecs != lifetime {
				t.Errorf("parseCompositeCert: lifetime %d, want %d", k.LifetimeSecs, lifetime)
			}

			keyring := NewKeyring()
			s := &server{keyring}
			for _, req := range [][]byte{keyMsg, certMsg} {
				if err := s.insertIdentity(req); err != nil {
					t.Fatalf("insertIdentity: %v", err)
				}
			}
			keys, err := keyring.List()
			if err != nil {
				t.Fatal(err)
			}
			if len(keys) != 2 || !bytes.Equal(keys[0].Blob, cert.Key.Marshal()) || !bytes.Equal(keys[1].Blob, cert.Marshal()) ||
				keys[0].Comment != "key" || keys[1].Comment != "cert" {
				t.Fatalf("List returned %v", keys)
			}
			data := []byte("sign me")
			for _, k := range keys {
				sig, err := keyring.Sign(k, data)
				if err != nil {
					t.Fatalf("Sign(%s): %v", k.Type(), err)
				}
				if err := k.Verify(data, sig); err != nil {
					t.Errorf("Verify(%s): %v", k.Type(), err)
				}
			}
		})
	}
}

func TestCompositeAgent(t *testing.T) {
	for _, tk := range compositeTestKeys {
		t.Run(tk.algo, func(t *testing.T) {
			testCompositeAgent(t, tk.algo, tk.privateKey)
		})
	}
}

func testCompositeAgent(t *testing.T, algo, privateKey string) {
	key, err := ssh.ParseRawPrivateKey([]byte(privateKey))
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cert := &ssh.Certificate{
		Key:             signer.PublicKey(),
		ValidPrincipals: []string{"gopher1"},
		ValidBefore:     ssh.CertTimeInfinity,
		CertType:        ssh.UserCert,
	}
	if err := cert.SignCert(rand.Reader, testSigners["ed25519"]); err != nil {
		t.Fatal(err)
	}

	testKeyringAgent(t, key, nil, 0)
	testKeyringAgent(t, key, cert, 0)

	// ssh-agent supports ssh-mldsa44-ed25519 since OpenSSH 10.6, and
	// ssh-mldsa87-p384 since the release after it. Ask the ssh next to it
	// which key types it supports.
	bin, err := exec.LookPath("ssh-agent")
	if err != nil {
		t.Skip("could not find ssh-agent")
	}
	out, err := exec.Command(filepath.Join(filepath.Dir(bin), "ssh"), "-Q", "key").Output()
	if err != nil || !slices.Contains(strings.Fields(string(out)), algo) {
		t.Skipf("%s doesn't support %s", bin, algo)
	}
	testOpenSSHAgent(t, key, nil, 0)
	testOpenSSHAgent(t, key, cert, 0)
}

func TestCompositeAddInvalid(t *testing.T) {
	key, err := ssh.GenerateCompositeKey(ssh.KeyAlgoMLDSA44Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ssh.GenerateCompositeKey(ssh.KeyAlgoMLDSA44Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	otherSigner, err := ssh.NewSignerFromKey(other)
	if err != nil {
		t.Fatal(err)
	}
	cert := &ssh.Certificate{
		Key:             otherSigner.PublicKey(),
		CertType:        ssh.UserCert,
		ValidPrincipals: []string{"testuser"},
		ValidBefore:     ssh.CertTimeInfinity,
	}
	if err := cert.SignCert(rand.Reader, testSigners["ed25519"]); err != nil {
		t.Fatal(err)
	}

	agent, cleanup := startAgent(t, NewKeyring())
	defer cleanup()
	for _, tt := range []struct {
		name string
		key  AddedKey
	}{
		{"zero key", AddedKey{PrivateKey: &ssh.CompositePrivateKey{}}},
		{"nil key", AddedKey{PrivateKey: (*ssh.CompositePrivateKey)(nil)}},
		{"zero key with certificate", AddedKey{PrivateKey: &ssh.CompositePrivateKey{}, Certificate: cert}},
		{"certificate for another key", AddedKey{PrivateKey: key, Certificate: cert}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if err := agent.Add(tt.key); err == nil {
				t.Error("Add succeeded")
			}
		})
	}

	ed25519Cert := &ssh.Certificate{
		Key:             testPublicKeys["ed25519"],
		CertType:        ssh.UserCert,
		ValidPrincipals: []string{"testuser"},
		ValidBefore:     ssh.CertTimeInfinity,
	}
	if err := ed25519Cert.SignCert(rand.Reader, testSigners["ed25519"]); err != nil {
		t.Fatal(err)
	}
	keyPub, err := compositePublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	otherPub, err := compositePublicKey(other)
	if err != nil {
		t.Fatal(err)
	}
	keyMsg := func(pub, priv []byte) []byte {
		return append([]byte{agentAddIdentity}, ssh.Marshal(struct {
			Name      string
			Pub, Priv []byte
			Comment   string
		}{ssh.KeyAlgoMLDSA44Ed25519, pub, priv, ""})...)
	}
	certMsg := func(blob, priv []byte) []byte {
		return append([]byte{agentAddIdentity}, ssh.Marshal(struct {
			Name            string
			CertBytes, Priv []byte
			Comment         string
		}{ssh.CertAlgoMLDSA44Ed25519, blob, priv, ""})...)
	}
	s := &server{NewKeyring()}
	for _, tt := range []struct {
		name string
		req  []byte
		want string
	}{
		{"short seed", keyMsg(keyPub, key.Bytes()[:63]), "private key size"},
		{"public key of another key", keyMsg(otherPub, key.Bytes()), "public key does not match"},
		{"empty public key", keyMsg(nil, key.Bytes()), "public key does not match"},
		{"certificate with a short seed", certMsg(cert.Marshal(), other.Bytes()[:63]), "private key size"},
		{"certificate blob that is not a certificate", certMsg(otherSigner.PublicKey().Marshal(), other.Bytes()), "bad composite certificate"},
		{"certificate of another key type", certMsg(ed25519Cert.Marshal(), other.Bytes()), "certificate type does not match"},
		{"certificate with another private key", certMsg(cert.Marshal(), key.Bytes()), "certificate does not match private key"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if err := s.insertIdentity(tt.req); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("insertIdentity: got %v, want an error containing %q", err, tt.want)
			}
		})
	}
}
