// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package agent

import (
	"crypto"
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"io"
	"math/big"
	pseudorand "math/rand"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestServer(t *testing.T) {
	c1, c2, err := netPipe()
	if err != nil {
		t.Fatalf("netPipe: %v", err)
	}
	defer c1.Close()
	defer c2.Close()
	client := NewClient(c1)

	go ServeAgent(NewKeyring(), c2)

	testAgentInterface(t, client, testPrivateKeys["rsa"], nil, 0)
}

func TestLockServer(t *testing.T) {
	testLockAgent(NewKeyring(), t)
}

func TestSetupForwardAgent(t *testing.T) {
	a, b, err := netPipe()
	if err != nil {
		t.Fatalf("netPipe: %v", err)
	}

	defer a.Close()
	defer b.Close()

	_, socket, cleanup := startOpenSSHAgent(t)
	defer cleanup()

	serverConf := ssh.ServerConfig{
		NoClientAuth: true,
	}
	serverConf.AddHostKey(testSigners["rsa"])
	incoming := make(chan *ssh.ServerConn, 1)
	go func() {
		conn, _, _, err := ssh.NewServerConn(a, &serverConf)
		incoming <- conn
		if err != nil {
			t.Errorf("NewServerConn error: %v", err)
			return
		}
	}()

	conf := ssh.ClientConfig{
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	}
	conn, chans, reqs, err := ssh.NewClientConn(b, "", &conf)
	if err != nil {
		t.Fatalf("NewClientConn: %v", err)
	}
	client := ssh.NewClient(conn, chans, reqs)

	if err := ForwardToRemote(client, socket); err != nil {
		t.Fatalf("SetupForwardAgent: %v", err)
	}
	server := <-incoming
	if server == nil {
		t.Fatal("Unable to get server")
	}
	ch, reqs, err := server.OpenChannel(channelType, nil)
	if err != nil {
		t.Fatalf("OpenChannel(%q): %v", channelType, err)
	}
	go ssh.DiscardRequests(reqs)

	agentClient := NewClient(ch)
	testAgentInterface(t, agentClient, testPrivateKeys["rsa"], nil, 0)
	conn.Close()
}

func TestForwardAgentDiscardsStderr(t *testing.T) {
	a, b, err := netPipe()
	if err != nil {
		t.Fatalf("netPipe: %v", err)
	}
	defer a.Close()
	defer b.Close()

	serverConf := ssh.ServerConfig{
		NoClientAuth: true,
	}
	serverConf.AddHostKey(testSigners["rsa"])
	incoming := make(chan *ssh.ServerConn, 1)
	go func() {
		conn, _, _, err := ssh.NewServerConn(a, &serverConf)
		incoming <- conn
		if err != nil {
			t.Errorf("NewServerConn error: %v", err)
			return
		}
	}()

	conf := ssh.ClientConfig{
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	}
	conn, chans, reqs, err := ssh.NewClientConn(b, "", &conf)
	if err != nil {
		t.Fatalf("NewClientConn: %v", err)
	}
	client := ssh.NewClient(conn, chans, reqs)
	defer client.Close()

	if err := ForwardToAgent(client, NewKeyring()); err != nil {
		t.Fatalf("ForwardToAgent: %v", err)
	}

	server := <-incoming
	if server == nil {
		t.Fatal("Unable to get server")
	}
	defer server.Close()

	ch, chanReqs, err := server.OpenChannel(channelType, nil)
	if err != nil {
		t.Fatalf("OpenChannel(%q): %v", channelType, err)
	}
	go ssh.DiscardRequests(chanReqs)
	defer ch.Close()

	// Write more than the default channel receive window (2 MiB) on the
	// stderr stream. If the forwarder did not drain it the remote window
	// would be exhausted and this write would block forever, because no
	// window-adjust messages are emitted for an extended stream that is
	// never read.
	const payload = 4 * 1024 * 1024
	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 32*1024)
		remaining := payload
		for remaining > 0 {
			n := len(buf)
			if remaining < n {
				n = remaining
			}
			w, err := ch.Stderr().Write(buf[:n])
			if err != nil {
				done <- err
				return
			}
			remaining -= w
		}
		done <- nil
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("write to stderr: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("write to stderr blocked: ForwardToAgent is not draining channel.Stderr()")
	}

	// The agent must still be reachable on the main stream after the
	// stderr traffic.
	if _, err := NewClient(ch).List(); err != nil {
		t.Fatalf("List after stderr flood: %v", err)
	}
}

func TestV1ProtocolMessages(t *testing.T) {
	c1, c2, err := netPipe()
	if err != nil {
		t.Fatalf("netPipe: %v", err)
	}
	defer c1.Close()
	defer c2.Close()
	c := NewClient(c1)

	go ServeAgent(NewKeyring(), c2)

	testV1ProtocolMessages(t, c.(*client))
}

func testV1ProtocolMessages(t *testing.T, c *client) {
	reply, err := c.call([]byte{agentRequestV1Identities})
	if err != nil {
		t.Fatalf("v1 request all failed: %v", err)
	}
	if msg, ok := reply.(*agentV1IdentityMsg); !ok || msg.Numkeys != 0 {
		t.Fatalf("invalid request all response: %#v", reply)
	}

	reply, err = c.call([]byte{agentRemoveAllV1Identities})
	if err != nil {
		t.Fatalf("v1 remove all failed: %v", err)
	}
	if _, ok := reply.(*successAgentMsg); !ok {
		t.Fatalf("invalid remove all response: %#v", reply)
	}
}

func verifyKey(sshAgent Agent) error {
	keys, err := sshAgent.List()
	if err != nil {
		return fmt.Errorf("listing keys: %v", err)
	}

	if len(keys) != 1 {
		return fmt.Errorf("bad number of keys found. expected 1, got %d", len(keys))
	}

	buf := make([]byte, 128)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Errorf("rand: %v", err)
	}

	sig, err := sshAgent.Sign(keys[0], buf)
	if err != nil {
		return fmt.Errorf("sign: %v", err)
	}

	if err := keys[0].Verify(buf, sig); err != nil {
		return fmt.Errorf("verify: %v", err)
	}
	return nil
}

func addKeyToAgent(key crypto.PrivateKey) error {
	sshAgent := NewKeyring()
	if err := sshAgent.Add(AddedKey{PrivateKey: key}); err != nil {
		return fmt.Errorf("add: %v", err)
	}
	return verifyKey(sshAgent)
}

func TestDSAKeyUnsupported(t *testing.T) {
	s := &server{NewKeyring()}
	for _, algo := range []string{ssh.InsecureKeyAlgoDSA, ssh.InsecureCertAlgoDSAv01} {
		req := ssh.Marshal(struct {
			Type string `sshtype:"17|25"`
			Rest []byte `ssh:"rest"`
		}{Type: algo})
		if err := s.insertIdentity(req); err == nil {
			t.Errorf("server accepted a %s key", algo)
		}
	}

	priv := &dsa.PrivateKey{}
	if err := NewKeyring().Add(AddedKey{PrivateKey: priv}); err == nil {
		t.Error("keyring accepted a DSA key")
	}

	agent, cleanup := startKeyringAgent(t)
	defer cleanup()
	if err := agent.Add(AddedKey{PrivateKey: priv}); err == nil {
		t.Error("client sent a DSA key")
	}
}

func TestKeyTypes(t *testing.T) {
	for k, v := range testPrivateKeys {
		if err := addKeyToAgent(v); err != nil {
			t.Errorf("error adding key type %s, %v", k, err)
		}
		if err := addCertToAgentSock(v, nil); err != nil {
			t.Errorf("error adding key type %s, %v", k, err)
		}
	}
}

func addCertToAgentSock(key crypto.PrivateKey, cert *ssh.Certificate) error {
	a, b, err := netPipe()
	if err != nil {
		return err
	}
	agentServer := NewKeyring()
	go ServeAgent(agentServer, a)

	agentClient := NewClient(b)
	if err := agentClient.Add(AddedKey{PrivateKey: key, Certificate: cert}); err != nil {
		return fmt.Errorf("add: %v", err)
	}
	return verifyKey(agentClient)
}

func addCertToAgent(key crypto.PrivateKey, cert *ssh.Certificate) error {
	sshAgent := NewKeyring()
	if err := sshAgent.Add(AddedKey{PrivateKey: key, Certificate: cert}); err != nil {
		return fmt.Errorf("add: %v", err)
	}
	return verifyKey(sshAgent)
}

func TestCertTypes(t *testing.T) {
	for keyType, key := range testPublicKeys {
		cert := &ssh.Certificate{
			ValidPrincipals: []string{"gopher1"},
			ValidAfter:      0,
			ValidBefore:     ssh.CertTimeInfinity,
			Key:             key,
			Serial:          1,
			CertType:        ssh.UserCert,
			SignatureKey:    testPublicKeys["rsa"],
			Permissions: ssh.Permissions{
				CriticalOptions: map[string]string{},
				Extensions:      map[string]string{},
			},
		}
		if err := cert.SignCert(rand.Reader, testSigners["rsa"]); err != nil {
			t.Fatalf("signcert: %v", err)
		}
		if err := addCertToAgent(testPrivateKeys[keyType], cert); err != nil {
			t.Fatalf("%v", err)
		}
		if err := addCertToAgentSock(testPrivateKeys[keyType], cert); err != nil {
			t.Fatalf("%v", err)
		}
	}
}

func TestParseConstraints(t *testing.T) {
	// Test LifetimeSecs
	var msg = constrainLifetimeAgentMsg{pseudorand.Uint32()}
	lifetimeSecs, _, _, err := parseConstraints(ssh.Marshal(msg))
	if err != nil {
		t.Fatalf("parseConstraints: %v", err)
	}
	if lifetimeSecs != msg.LifetimeSecs {
		t.Errorf("got lifetime %v, want %v", lifetimeSecs, msg.LifetimeSecs)
	}

	// Test ConfirmBeforeUse
	_, confirmBeforeUse, _, err := parseConstraints([]byte{agentConstrainConfirm})
	if err != nil {
		t.Fatalf("%v", err)
	}
	if !confirmBeforeUse {
		t.Error("got comfirmBeforeUse == false")
	}

	// Test ConstraintExtensions
	var data []byte
	var expect []ConstraintExtension
	for i := 0; i < 10; i++ {
		var ext = ConstraintExtension{
			ExtensionName:    fmt.Sprintf("name%d", i),
			ExtensionDetails: []byte(fmt.Sprintf("details: %d", i)),
		}
		expect = append(expect, ext)
		if i%2 == 0 {
			data = append(data, agentConstrainExtension)
		} else {
			data = append(data, agentConstrainExtensionV00)
		}
		data = append(data, ssh.Marshal(ext)...)
	}
	_, _, extensions, err := parseConstraints(data)
	if err != nil {
		t.Fatalf("%v", err)
	}
	if !reflect.DeepEqual(expect, extensions) {
		t.Errorf("got extension %v, want %v", extensions, expect)
	}

	// Test Malformed Constraint
	_, _, _, err = parseConstraints([]byte{1})
	if err != io.ErrUnexpectedEOF {
		t.Errorf("got %v, want %v", err, io.ErrUnexpectedEOF)
	}

	// Test Unknown Constraint
	_, _, _, err = parseConstraints([]byte{128})
	if err == nil || !strings.Contains(err.Error(), "unknown constraint") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestParseEd25519KeyShortPanic(t *testing.T) {
	msg := ssh.Marshal(ed25519KeyMsg{
		Type: ssh.KeyAlgoED25519,
		Pub:  []byte{1, 2, 3},
		Priv: []byte{1, 2, 3, 4, 5},
	})

	a, b, err := netPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	defer b.Close()

	done := make(chan error, 1)
	go func() { done <- ServeAgent(NewKeyring(), a) }()

	c := NewClient(b)
	_, err = c.(*client).call(msg)
	if err != nil {
		t.Fatal(err)
	}

	keys, err := c.List()
	if err != nil {
		t.Fatalf("agent died: %v", err)
	}
	if len(keys) != 0 {
		t.Error("short ed25519 key was accepted into keyring")
	}
}

// signedTestCert returns the wire format of a certificate for pub, signed by
// the test CA.
func signedTestCert(t *testing.T, pub ssh.PublicKey) []byte {
	t.Helper()
	cert := &ssh.Certificate{
		ValidPrincipals: []string{"gopher"},
		Key:             pub,
		CertType:        ssh.UserCert,
		ValidBefore:     ssh.CertTimeInfinity,
		SignatureKey:    testPublicKeys["rsa"],
	}
	if err := cert.SignCert(rand.Reader, testSigners["rsa"]); err != nil {
		t.Fatalf("SignCert: %v", err)
	}
	return cert.Marshal()
}

func TestParseRSAKeyValidation(t *testing.T) {
	key := testPrivateKeys["rsa"].(*rsa.PrivateKey)
	other := testPrivateKeys["rsa-openssh-format"].(*rsa.PrivateKey)
	huge := new(big.Int).Lsh(big.NewInt(1), 1<<20)

	tests := []struct {
		name string
		// edit modifies a message describing a valid key.
		edit    func(m *rsaKeyMsg)
		wantErr bool
	}{
		{"valid", func(m *rsaKeyMsg) {}, false},
		{"P is one", func(m *rsaKeyMsg) {
			m.P, m.Q = big.NewInt(1), new(big.Int).Set(m.N)
		}, true},
		{"N is not P*Q", func(m *rsaKeyMsg) { m.N = new(big.Int).Add(m.N, big.NewInt(2)) }, true},
		{"mismatched D", func(m *rsaKeyMsg) { m.D = other.D }, true},
		{"D is zero", func(m *rsaKeyMsg) { m.D = new(big.Int) }, true},
		{"D exceeds N", func(m *rsaKeyMsg) { m.D = huge }, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := rsaKeyMsg{
				Type:     ssh.KeyAlgoRSA,
				N:        new(big.Int).Set(key.N),
				E:        big.NewInt(int64(key.E)),
				D:        new(big.Int).Set(key.D),
				Iqmp:     key.Precomputed.Qinv,
				P:        key.Primes[0],
				Q:        key.Primes[1],
				Comments: "test",
			}
			tt.edit(&m)
			_, err := parseRSAKey(ssh.Marshal(m))
			if (err != nil) != tt.wantErr {
				t.Errorf("parseRSAKey: err = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestParseRSACertValidation(t *testing.T) {
	key := testPrivateKeys["rsa"].(*rsa.PrivateKey)
	other := testPrivateKeys["rsa-openssh-format"].(*rsa.PrivateKey)
	certBytes := signedTestCert(t, testPublicKeys["rsa"])

	tests := []struct {
		name      string
		certBytes []byte
		edit      func(m *rsaCertMsg)
		wantErr   bool
	}{
		{"valid", certBytes, func(m *rsaCertMsg) {}, false},
		{"P is one", certBytes, func(m *rsaCertMsg) {
			m.P, m.Q = big.NewInt(1), big.NewInt(15)
		}, true},
		{"private key of another RSA key", certBytes, func(m *rsaCertMsg) {
			m.D, m.P, m.Q = other.D, other.Primes[0], other.Primes[1]
		}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := rsaCertMsg{
				Type:      ssh.CertAlgoRSAv01,
				CertBytes: tt.certBytes,
				D:         new(big.Int).Set(key.D),
				Iqmp:      key.Precomputed.Qinv,
				P:         key.Primes[0],
				Q:         key.Primes[1],
				Comments:  "test",
			}
			tt.edit(&m)
			_, err := parseRSACert(ssh.Marshal(m))
			if (err != nil) != tt.wantErr {
				t.Errorf("parseRSACert: err = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestParseECDSAKeyValidation(t *testing.T) {
	for _, name := range []string{"ecdsap256", "ecdsap384", "ecdsap521"} {
		t.Run(name, func(t *testing.T) {
			key := testPrivateKeys[name].(*ecdsa.PrivateKey)
			pub, err := key.PublicKey.ECDH()
			if err != nil {
				t.Fatal(err)
			}
			sshPub, err := ssh.NewPublicKey(&key.PublicKey)
			if err != nil {
				t.Fatal(err)
			}
			curve := strings.TrimPrefix(sshPub.Type(), "ecdsa-sha2-")
			n := key.Curve.Params().N
			certBytes := signedTestCert(t, sshPub)

			tests := []struct {
				name    string
				d       *big.Int
				wantErr bool
			}{
				{"valid", key.D, false},
				{"zero", new(big.Int), true},
				{"negative", new(big.Int).Neg(key.D), true},
				{"order", n, true},
				{"above order", new(big.Int).Add(key.D, n), true},
				{"huge", new(big.Int).Lsh(big.NewInt(1), 1<<20), true},
				{"does not match public key", new(big.Int).Add(key.D, big.NewInt(1)), true},
			}
			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					_, err := parseECDSAKey(ssh.Marshal(ecdsaKeyMsg{
						Type:     sshPub.Type(),
						Curve:    curve,
						KeyBytes: pub.Bytes(),
						D:        tt.d,
						Comments: "test",
					}))
					if (err != nil) != tt.wantErr {
						t.Errorf("parseECDSAKey: err = %v, wantErr %v", err, tt.wantErr)
					}

					_, err = parseECDSACert(ssh.Marshal(ecdsaCertMsg{
						Type:      sshPub.Type() + "-cert-v01@openssh.com",
						CertBytes: certBytes,
						D:         tt.d,
						Comments:  "test",
					}))
					if (err != nil) != tt.wantErr {
						t.Errorf("parseECDSACert: err = %v, wantErr %v", err, tt.wantErr)
					}
				})
			}
		})
	}
}
