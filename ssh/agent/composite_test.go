// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build go1.27 && !fips140v1.0

package agent

import (
	"bytes"
	"crypto/rand"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/testdata"
)

func TestCompositeAddIdentityFormat(t *testing.T) {
	raw, err := ssh.ParseRawPrivateKey([]byte(testdata.MLDSA44Ed25519OpenSSHKey.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	priv, ok := raw.(*ssh.CompositePrivateKey)
	if !ok {
		t.Fatalf("got %T, want *ssh.CompositePrivateKey", raw)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(testdata.MLDSA44Ed25519OpenSSHKey.Certificate))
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

	keyMsg := append([]byte{agentAddIdentity}, ssh.Marshal(struct {
		Name      string
		Pub, Priv []byte
		Comment   string
	}{ssh.KeyAlgoMLDSA44Ed25519, keyBlob.KeyBytes, priv.Bytes(), "key"})...)
	certMsg := append([]byte{agentAddIdentity}, ssh.Marshal(struct {
		Name            string
		CertBytes, Priv []byte
		Comment         string
	}{ssh.CertAlgoMLDSA44Ed25519, cert.Marshal(), priv.Bytes(), "cert"})...)

	if got, err := marshalCompositeKey(priv, "key", nil); err != nil || !bytes.Equal(got, keyMsg) {
		t.Errorf("marshalCompositeKey: %v, message differs: %v", err, !bytes.Equal(got, keyMsg))
	}
	if got, err := marshalCompositeCert(priv, cert, "cert", nil); err != nil || !bytes.Equal(got, certMsg) {
		t.Errorf("marshalCompositeCert: %v, message differs: %v", err, !bytes.Equal(got, certMsg))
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
	} {
		t.Run(tt.name, func(t *testing.T) {
			if err := s.insertIdentity(tt.req); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("insertIdentity: got %v, want an error containing %q", err, tt.want)
			}
		})
	}
}
