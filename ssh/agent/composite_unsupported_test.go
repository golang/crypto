// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build !go1.27 || fips140v1.0

package agent

import (
	"errors"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestCompositeAddUnsupported(t *testing.T) {
	pub := make([]byte, 1344)
	certBlob := ssh.Marshal(struct {
		Name     string
		Nonce    []byte
		KeyBytes []byte
	}{ssh.CertAlgoMLDSA44Ed25519, make([]byte, 32), pub})
	s := &server{NewKeyring()}
	for _, tt := range []struct {
		algo string
		key  []byte
	}{
		{ssh.KeyAlgoMLDSA44Ed25519, pub},
		{ssh.CertAlgoMLDSA44Ed25519, certBlob},
	} {
		req := append([]byte{agentAddIdentity}, ssh.Marshal(struct {
			Name      string
			Key, Priv []byte
			Comment   string
		}{tt.algo, tt.key, make([]byte, 64), ""})...)
		if err := s.insertIdentity(req); !errors.Is(err, errors.ErrUnsupported) {
			t.Errorf("insertIdentity(%s): got %v, want %v", tt.algo, err, errors.ErrUnsupported)
		}
	}

	agent, cleanup := startAgent(t, NewKeyring())
	defer cleanup()
	if err := agent.Add(AddedKey{PrivateKey: &ssh.CompositePrivateKey{}}); !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("Add: got %v, want %v", err, errors.ErrUnsupported)
	}
}
