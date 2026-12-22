// Copyright 2014 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ssh

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
)

func TestClientVersion(t *testing.T) {
	for _, tt := range []struct {
		name      string
		version   string
		multiLine string
		wantErr   bool
	}{
		{
			name:    "default version",
			version: packageVersion,
		},
		{
			name:    "custom version",
			version: "SSH-2.0-CustomClientVersionString",
		},
		{
			name:      "good multi line version",
			version:   packageVersion,
			multiLine: strings.Repeat("ignored\r\n", 20),
		},
		{
			name:      "bad multi line version",
			version:   packageVersion,
			multiLine: "bad multi line version",
			wantErr:   true,
		},
		{
			name:      "long multi line version",
			version:   packageVersion,
			multiLine: strings.Repeat("long multi line version\r\n", 50)[:256],
			wantErr:   true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c1, c2, err := netPipe()
			if err != nil {
				t.Fatalf("netPipe: %v", err)
			}
			defer c1.Close()
			defer c2.Close()
			go func() {
				if tt.multiLine != "" {
					c1.Write([]byte(tt.multiLine))
				}
				NewClientConn(c1, "", &ClientConfig{
					ClientVersion:   tt.version,
					HostKeyCallback: InsecureIgnoreHostKey(),
				})
				c1.Close()
			}()
			conf := &ServerConfig{NoClientAuth: true}
			conf.AddHostKey(testSigners["rsa"])
			conn, _, _, err := NewServerConn(c2, conf)
			if err == nil == tt.wantErr {
				t.Fatalf("got err %v; wantErr %t", err, tt.wantErr)
			}
			if tt.wantErr {
				// Don't verify the version on an expected error.
				return
			}
			if got := string(conn.ClientVersion()); got != tt.version {
				t.Fatalf("got %q; want %q", got, tt.version)
			}
		})
	}
}

func TestHostKeyCheck(t *testing.T) {
	for _, tt := range []struct {
		name      string
		wantError string
		key       PublicKey
	}{
		{"no callback", "must specify HostKeyCallback", nil},
		{"correct key", "", testSigners["rsa"].PublicKey()},
		{"mismatch", "mismatch", testSigners["ecdsa"].PublicKey()},
	} {
		c1, c2, err := netPipe()
		if err != nil {
			t.Fatalf("netPipe: %v", err)
		}
		defer c1.Close()
		defer c2.Close()
		serverConf := &ServerConfig{
			NoClientAuth: true,
		}
		serverConf.AddHostKey(testSigners["rsa"])

		go NewServerConn(c1, serverConf)
		clientConf := ClientConfig{
			User: "user",
		}
		if tt.key != nil {
			clientConf.HostKeyCallback = FixedHostKey(tt.key)
		}

		_, _, _, err = NewClientConn(c2, "", &clientConf)
		if err != nil {
			if tt.wantError == "" || !strings.Contains(err.Error(), tt.wantError) {
				t.Errorf("%s: got error %q, missing %q", tt.name, err.Error(), tt.wantError)
			}
		} else if tt.wantError != "" {
			t.Errorf("%s: succeeded, but want error string %q", tt.name, tt.wantError)
		}
	}
}

func TestVerifyHostKeySignature(t *testing.T) {
	for _, tt := range []struct {
		key        string
		signAlgo   string
		verifyAlgo string
		wantError  string
	}{
		{"rsa", KeyAlgoRSA, KeyAlgoRSA, ""},
		{"rsa", KeyAlgoRSASHA256, KeyAlgoRSASHA256, ""},
		{"rsa", KeyAlgoRSA, KeyAlgoRSASHA512, `ssh: invalid signature algorithm "ssh-rsa", expected "rsa-sha2-512"`},
		{"rsa", KeyAlgoRSASHA256, CertAlgoRSASHA256v01, `ssh: invalid host key type "ssh-rsa", expected "ssh-rsa-cert-v01@openssh.com"`},
		{"ed25519", KeyAlgoED25519, KeyAlgoED25519, ""},
		{"ed25519", KeyAlgoED25519, CertAlgoED25519v01, `ssh: invalid host key type "ssh-ed25519", expected "ssh-ed25519-cert-v01@openssh.com"`},
		{"cert", KeyAlgoECDSA256, CertAlgoECDSA256v01, ""},
		{"cert", KeyAlgoECDSA256, KeyAlgoECDSA256, `ssh: invalid host key type "ecdsa-sha2-nistp256-cert-v01@openssh.com", expected "ecdsa-sha2-nistp256"`},
	} {
		key := testSigners[tt.key].PublicKey()
		s, ok := testSigners[tt.key].(AlgorithmSigner)
		if !ok {
			t.Fatalf("needed an AlgorithmSigner")
		}
		sig, err := s.SignWithAlgorithm(rand.Reader, []byte("test"), tt.signAlgo)
		if err != nil {
			t.Fatalf("couldn't sign: %q", err)
		}

		b := bytes.Buffer{}
		writeString(&b, []byte(sig.Format))
		writeString(&b, sig.Blob)

		result := kexResult{Signature: b.Bytes(), H: []byte("test")}

		err = verifyHostKeySignature(key, tt.verifyAlgo, &result)
		if err != nil {
			if tt.wantError == "" || !strings.Contains(err.Error(), tt.wantError) {
				t.Errorf("got error %q, expecting %q", err.Error(), tt.wantError)
			}
		} else if tt.wantError != "" {
			t.Errorf("succeeded, but want error string %q", tt.wantError)
		}
	}
}

func TestBannerCallback(t *testing.T) {
	c1, c2, err := netPipe()
	if err != nil {
		t.Fatalf("netPipe: %v", err)
	}
	defer c1.Close()
	defer c2.Close()

	serverConf := &ServerConfig{
		PasswordCallback: func(conn ConnMetadata, password []byte) (*Permissions, error) {
			return &Permissions{}, nil
		},
		BannerCallback: func(conn ConnMetadata) string {
			return "Hello World"
		},
	}
	serverConf.AddHostKey(testSigners["rsa"])
	go NewServerConn(c1, serverConf)

	var receivedBanner string
	var bannerCount int
	clientConf := ClientConfig{
		Auth: []AuthMethod{
			Password("123"),
		},
		User:            "user",
		HostKeyCallback: InsecureIgnoreHostKey(),
		BannerCallback: func(message string) error {
			bannerCount++
			receivedBanner = message
			return nil
		},
	}

	_, _, _, err = NewClientConn(c2, "", &clientConf)
	if err != nil {
		t.Fatal(err)
	}

	if bannerCount != 1 {
		t.Errorf("got %d banners; want 1", bannerCount)
	}

	expected := "Hello World"
	if receivedBanner != expected {
		t.Fatalf("got %s; want %s", receivedBanner, expected)
	}
}

func TestBannerMalformed(t *testing.T) {
	banner := Marshal(&userAuthBannerMsg{Message: "Hello World"})
	// The empty language tag is encoded as four zero bytes at the end.
	noLanguage := banner[:len(banner)-4]
	trailingData := append(slices.Clip(banner), "extra"...)

	for _, tt := range []struct {
		name    string
		packet  []byte
		wantErr bool
	}{
		{"trailing data", trailingData, false},
		{"missing language tag", noLanguage, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c1, c2, err := netPipe()
			if err != nil {
				t.Fatalf("netPipe: %v", err)
			}
			defer c1.Close()
			defer c2.Close()

			serverConf := &ServerConfig{
				PasswordCallback: func(conn ConnMetadata, password []byte) (*Permissions, error) {
					if err := conn.(*connection).transport.writePacket(tt.packet); err != nil {
						return nil, err
					}
					return &Permissions{}, nil
				},
			}
			serverConf.AddHostKey(testSigners["rsa"])
			go NewServerConn(c1, serverConf)

			var receivedBanner string
			clientConf := ClientConfig{
				Auth: []AuthMethod{
					Password("123"),
				},
				User:            "user",
				HostKeyCallback: InsecureIgnoreHostKey(),
				BannerCallback: func(message string) error {
					receivedBanner = message
					return nil
				},
			}

			_, _, _, err = NewClientConn(c2, "", &clientConf)
			if tt.wantErr {
				if err == nil {
					t.Fatal("handshake succeeded, want error")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if want := "Hello World"; receivedBanner != want {
				t.Errorf("got banner %q; want %q", receivedBanner, want)
			}
		})
	}
}

func TestEscapeBanner(t *testing.T) {
	for _, tt := range []struct {
		in, want string
	}{
		{"Welcome\r\n\tline\n", "Welcome\r\n\tline\n"},
		{"back\\slash", "back\\slash"},
		{"\x1b[31mred\x1b[0m", "\ufffd[31mred\ufffd[0m"},
		{"\x1b]0;title\x07", "\ufffd]0;title\ufffd"},
		{"nul\x00", "nul\ufffd"},
		{"a\x7fb", "a\ufffdb"},
		{"\u009b", "\ufffd"},
		{"\u2028", "\ufffd"},
		{"\u0378", "\ufffd"},
		{"\xff", "\ufffd"},
		{"\xe2\x82", "\ufffd\ufffd"},
		{"\xed\xa0\x80", "\ufffd\ufffd\ufffd"},
		{"\ufffd", "\ufffd"},
		{"héllo 你好\u3000", "héllo 你好\u3000"},
		{"\u202e", "\u202e"},
		{"", ""},
	} {
		if got := escapeBanner(tt.in); got != tt.want {
			t.Errorf("escapeBanner(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestNewClientConn(t *testing.T) {
	errHostKeyMismatch := errors.New("host key mismatch")

	for _, tt := range []struct {
		name                    string
		user                    string
		simulateHostKeyMismatch HostKeyCallback
	}{
		{
			name: "good user field for ConnMetadata",
			user: "testuser",
		},
		{
			name: "empty user field for ConnMetadata",
			user: "",
		},
		{
			name: "host key mismatch",
			user: "testuser",
			simulateHostKeyMismatch: func(hostname string, remote net.Addr, key PublicKey) error {
				return fmt.Errorf("%w: %s", errHostKeyMismatch, bytes.TrimSpace(MarshalAuthorizedKey(key)))
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c1, c2, err := netPipe()
			if err != nil {
				t.Fatalf("netPipe: %v", err)
			}
			defer c1.Close()
			defer c2.Close()

			serverConf := &ServerConfig{
				PasswordCallback: func(conn ConnMetadata, password []byte) (*Permissions, error) {
					return &Permissions{}, nil
				},
			}
			serverConf.AddHostKey(testSigners["rsa"])
			go NewServerConn(c1, serverConf)

			clientConf := &ClientConfig{
				User: tt.user,
				Auth: []AuthMethod{
					Password("testpw"),
				},
				HostKeyCallback: InsecureIgnoreHostKey(),
			}

			if tt.simulateHostKeyMismatch != nil {
				clientConf.HostKeyCallback = tt.simulateHostKeyMismatch
			}

			clientConn, _, _, err := NewClientConn(c2, "", clientConf)
			if err != nil {
				if tt.simulateHostKeyMismatch != nil && errors.Is(err, errHostKeyMismatch) {
					return
				}
				t.Fatal(err)
			}

			if userGot := clientConn.User(); userGot != tt.user {
				t.Errorf("got user %q; want user %q", userGot, tt.user)
			}
		})
	}
}

func TestUnsupportedAlgorithm(t *testing.T) {
	for _, tt := range []struct {
		name      string
		config    Config
		wantError string
	}{
		{
			"unsupported KEX",
			Config{
				KeyExchanges: []string{"unsupported"},
			},
			"no common algorithm",
		},
		{
			"unsupported and supported KEXs",
			Config{
				KeyExchanges: []string{"unsupported", KeyExchangeCurve25519},
			},
			"",
		},
		{
			"unsupported cipher",
			Config{
				Ciphers: []string{"unsupported"},
			},
			"no common algorithm",
		},
		{
			"unsupported and supported ciphers",
			Config{
				Ciphers: []string{"unsupported", CipherChaCha20Poly1305},
			},
			"",
		},
		{
			"unsupported MAC",
			Config{
				MACs: []string{"unsupported"},
				// MAC is used for non AAED ciphers.
				Ciphers: []string{CipherAES256CTR},
			},
			"no common algorithm",
		},
		{
			"unsupported and supported MACs",
			Config{
				MACs: []string{"unsupported", HMACSHA256ETM},
				// MAC is used for non AAED ciphers.
				Ciphers: []string{CipherAES256CTR},
			},
			"",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c1, c2, err := netPipe()
			if err != nil {
				t.Fatalf("netPipe: %v", err)
			}
			defer c1.Close()
			defer c2.Close()

			serverConf := &ServerConfig{
				Config: tt.config,
				PasswordCallback: func(conn ConnMetadata, password []byte) (*Permissions, error) {
					return &Permissions{}, nil
				},
			}
			serverConf.AddHostKey(testSigners["rsa"])
			go NewServerConn(c1, serverConf)

			clientConf := &ClientConfig{
				User:   "testuser",
				Config: tt.config,
				Auth: []AuthMethod{
					Password("testpw"),
				},
				HostKeyCallback: InsecureIgnoreHostKey(),
			}
			_, _, _, err = NewClientConn(c2, "", clientConf)
			if err != nil {
				if tt.wantError == "" || !strings.Contains(err.Error(), tt.wantError) {
					t.Errorf("%s: got error %q, missing %q", tt.name, err.Error(), tt.wantError)
				}
			} else if tt.wantError != "" {
				t.Errorf("%s: succeeded, but want error string %q", tt.name, tt.wantError)
			}
		})
	}
}

func TestCBCCiphers(t *testing.T) {
	for _, tt := range []struct {
		name   string
		config Config
	}{
		{
			"AES-CBC",
			Config{
				Ciphers: []string{InsecureCipherAES128CBC},
				MACs:    []string{HMACSHA256},
			},
		},
		{
			"AES-CBC-ETM",
			Config{
				Ciphers: []string{InsecureCipherAES128CBC},
				MACs:    []string{HMACSHA512ETM},
			},
		},
		{
			"3DES-CBC",
			Config{
				Ciphers: []string{InsecureCipherTripleDESCBC},
				MACs:    []string{HMACSHA1},
			},
		},
		{
			"3DES-CBC-ETM",
			Config{
				Ciphers: []string{InsecureCipherTripleDESCBC},
				MACs:    []string{HMACSHA256ETM},
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c1, c2, err := netPipe()
			if err != nil {
				t.Fatalf("netPipe: %v", err)
			}
			defer c1.Close()
			defer c2.Close()

			serverConf := &ServerConfig{
				Config: tt.config,
				PasswordCallback: func(conn ConnMetadata, password []byte) (*Permissions, error) {
					return &Permissions{}, nil
				},
			}
			serverConf.AddHostKey(testSigners["rsa"])
			go NewServerConn(c1, serverConf)

			clientConf := &ClientConfig{
				User:   "testuser",
				Config: tt.config,
				Auth: []AuthMethod{
					Password("testpw"),
				},
				HostKeyCallback: InsecureIgnoreHostKey(),
			}
			if _, _, _, err := NewClientConn(c2, "", clientConf); err != nil {
				t.Errorf("unexpected error %v", err)
			}
		})
	}
}

// bufferedConn buffers the writes to a net.Pipe connection, so that both
// ends can write at once as they can over TCP.
type bufferedConn struct {
	net.Conn
	mu     sync.Mutex
	closed bool
	queue  chan []byte
}

func newBufferedConn(c net.Conn) *bufferedConn {
	b := &bufferedConn{Conn: c, queue: make(chan []byte, 1024)}
	go func() {
		for p := range b.queue {
			if _, err := b.Conn.Write(p); err != nil {
				break
			}
		}
		for range b.queue {
		}
	}()
	return b
}

func (b *bufferedConn) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return 0, net.ErrClosed
	}
	b.queue <- bytes.Clone(p)
	return len(p), nil
}

func (b *bufferedConn) Close() error {
	b.mu.Lock()
	if !b.closed {
		b.closed = true
		close(b.queue)
	}
	b.mu.Unlock()
	return b.Conn.Close()
}

// TestNewClientConnFailureStopsHandshakeGoroutines checks that a failed
// NewClientConn stops the transport's goroutines when more packets are
// queued than the incoming channel holds. synctest.Test fails if any of
// them are still blocked when the test function returns. See
// go.dev/issue/84167.
func TestNewClientConnFailureStopsHandshakeGoroutines(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p1, p2 := net.Pipe()
		c1, c2 := newBufferedConn(p1), newBufferedConn(p2)

		serverDone := make(chan error, 1)
		go func() {
			serverDone <- func() error {
				defer c2.Close()
				v := []byte("SSH-2.0-Go-test-server")
				clientVersion, err := exchangeVersions(c2, v)
				if err != nil {
					return err
				}
				conf := &ServerConfig{}
				conf.AddHostKey(testSigners["ecdsa"])
				conf.SetDefaults()
				tr := newServerTransport(newTransport(c2, rand.Reader, false), clientVersion, v, conf)
				defer tr.Close()
				if err := tr.waitSession(); err != nil {
					return err
				}
				if _, err := tr.readPacket(); err != nil { // ssh-userauth service request
					return err
				}
				if err := tr.writePacket(Marshal(&serviceAcceptMsg{Service: serviceUserAuth})); err != nil {
					return err
				}
				if _, err := tr.readPacket(); err != nil { // "none" userauth request
					return err
				}
				if err := tr.writePacket(Marshal(&userAuthFailureMsg{Methods: []string{"password"}})); err != nil {
					return err
				}
				// Send more packets than the client's incoming channel
				// holds while the client is in its password callback.
				for range chanSize + 1 {
					if err := tr.writePacket(Marshal(&globalRequestMsg{Type: "test"})); err != nil {
						return err
					}
				}
				// The client gives up and closes the connection.
				if _, err := tr.readPacket(); err == nil {
					return errors.New("got a packet after the client gave up")
				}
				return nil
			}()
		}()

		errGiveUp := errors.New("giving up")
		conf := &ClientConfig{
			User: "user",
			Auth: []AuthMethod{PasswordCallback(func() (string, error) {
				// Wait for the server's packets to fill the client's
				// incoming channel.
				synctest.Wait()
				return "", errGiveUp
			})},
			HostKeyCallback: InsecureIgnoreHostKey(),
		}
		if _, _, _, err := NewClientConn(c1, "", conf); !errors.Is(err, errGiveUp) {
			t.Fatalf("NewClientConn: got %v, want %v", err, errGiveUp)
		}
		if err := <-serverDone; err != nil {
			t.Fatalf("server: %v", err)
		}
	})
}
