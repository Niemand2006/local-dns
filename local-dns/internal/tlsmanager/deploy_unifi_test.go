package tlsmanager

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"io"
	"net"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"local-dns/internal/config"
)

func TestParseUniFiSSHAddr(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"192.168.1.5", "192.168.1.5:22"},
		{"ssh://192.168.1.5", "192.168.1.5:22"},
		{"ssh://192.168.1.5:2222", "192.168.1.5:2222"},
		{"https://192.168.1.5", "192.168.1.5:22"},
		{"https://192.168.1.5:443", "192.168.1.5:22"},
		{"https://cloudkey.lan", "cloudkey.lan:22"},
	}
	for _, tc := range cases {
		got, err := parseUniFiSSHAddr(tc.in)
		if err != nil {
			t.Fatalf("parseUniFiSSHAddr(%q) error: %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("parseUniFiSSHAddr(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func startMockUniFiSSHServer(t *testing.T, acceptUser, acceptPass string, acceptPub ssh.PublicKey) (addr string, hostFP string, getLastStdin func() string, getLastCmd func() string) {
	t.Helper()
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey host: %v", err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatalf("NewSignerFromKey: %v", err)
	}
	hostFP = ssh.FingerprintSHA256(hostSigner.PublicKey())

	srvCfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == acceptUser && string(pass) == acceptPass {
				return &ssh.Permissions{}, nil
			}
			return nil, io.EOF
		},
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if acceptPub != nil && c.User() == acceptUser && string(key.Marshal()) == string(acceptPub.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, io.EOF
		},
	}
	srvCfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var mu sync.Mutex
	var lastStdin, lastCmd string

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, chans, reqs, err := ssh.NewServerConn(c, srvCfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for newChan := range chans {
					if newChan.ChannelType() != "session" {
						_ = newChan.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					ch, chReqs, err := newChan.Accept()
					if err != nil {
						continue
					}
					go func() {
						defer ch.Close()
						for req := range chReqs {
							if req.Type != "exec" {
								if req.WantReply {
									_ = req.Reply(false, nil)
								}
								continue
							}
							var payload struct{ Cmd string }
							_ = ssh.Unmarshal(req.Payload, &payload)
							if req.WantReply {
								_ = req.Reply(true, nil)
							}
							stdinBytes, _ := io.ReadAll(ch)
							mu.Lock()
							lastCmd = payload.Cmd
							lastStdin = string(stdinBytes)
							mu.Unlock()

							_, _ = io.WriteString(ch, "DEPLOY_OK:UniFi OS (activeCertId=abc-123)\n")
							_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
							return
						}
					}()
				}
			}(conn)
		}
	}()

	return ln.Addr().String(), hostFP, func() string {
			mu.Lock()
			defer mu.Unlock()
			return lastStdin
		}, func() string {
			mu.Lock()
			defer mu.Unlock()
			return lastCmd
		}
}

func TestDeployUniFiPasswordAndKeyAndHostPin(t *testing.T) {
	// Generate client SSH key for key-based auth test.
	_, cliPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey client: %v", err)
	}
	cliSigner, err := ssh.NewSignerFromKey(cliPriv)
	if err != nil {
		t.Fatalf("NewSignerFromKey client: %v", err)
	}
	pemBlock, err := ssh.MarshalPrivateKey(cliPriv, "")
	if err != nil {
		t.Fatalf("MarshalPrivateKey: %v", err)
	}
	cliPrivPEM := string(pem.EncodeToMemory(pemBlock))

	addr, hostFP, getStdin, getCmd := startMockUniFiSSHServer(t, "root", "unifi-secret-pw", cliSigner.PublicKey())

	bundle := &CertBundle{
		Subject:      "unifi.home.arpa",
		FullChainPEM: []byte("-----BEGIN CERTIFICATE-----\nTESTCERT\n-----END CERTIFICATE-----\n"),
		KeyPEM:       []byte("-----BEGIN PRIVATE KEY-----\nTESTKEY\n-----END PRIVATE KEY-----\n"),
	}

	// 1. Password auth + InsecureSkipVerify (LAN trust)
	msg, err := deployUniFi(context.Background(), config.CertDeployTarget{
		Type:               config.DeployTypeUniFi,
		URL:                "ssh://" + addr,
		Username:           "root",
		Password:           "unifi-secret-pw",
		InsecureSkipVerify: true,
	}, bundle)
	if err != nil {
		t.Fatalf("deployUniFi password auth failed: %v", err)
	}
	if !strings.Contains(msg, "activeCertId=abc-123") {
		t.Fatalf("unexpected deploy message: %q", msg)
	}
	gotLines := strings.Split(strings.TrimSpace(getStdin()), "\n")
	if len(gotLines) != 2 {
		t.Fatalf("expected 2 base64 stdin lines, got %d", len(gotLines))
	}
	decCert, _ := base64.StdEncoding.DecodeString(gotLines[0])
	decKey, _ := base64.StdEncoding.DecodeString(gotLines[1])
	if string(decCert) != string(bundle.FullChainPEM) || string(decKey) != string(bundle.KeyPEM) {
		t.Fatalf("decoded cert/key mismatch on SSH stdin")
	}
	if !strings.Contains(getCmd(), "/data/unifi-core/config") {
		t.Fatalf("expected UniFi OS script command, got %q", getCmd())
	}

	// 2. Private key auth + exact SHA256 host-key pinning + chattr +i flag
	msg2, err := deployUniFi(context.Background(), config.CertDeployTarget{
		Type:               config.DeployTypeUniFi,
		URL:                "ssh://" + addr,
		Username:           "root",
		Password:           cliPrivPEM,
		CertDesc:           hostFP,
		SetAsDefault:       true,
		InsecureSkipVerify: false,
	}, bundle)
	if err != nil {
		t.Fatalf("deployUniFi private key + pinned host key failed: %v", err)
	}
	if !strings.Contains(msg2, "chattr +i") {
		t.Fatalf("expected chattr +i note in deploy message, got %q", msg2)
	}

	// 3. Wrong SHA256 host-key fingerprint must be rejected
	if _, err := deployUniFi(context.Background(), config.CertDeployTarget{
		Type:               config.DeployTypeUniFi,
		URL:                "ssh://" + addr,
		Username:           "root",
		Password:           "unifi-secret-pw",
		CertDesc:           "SHA256:WRONGFINGERPRINT",
		InsecureSkipVerify: false,
	}, bundle); err == nil {
		t.Fatal("expected error for mismatched SSH host key fingerprint")
	}

	// 4. Strict mode without fingerprint must be rejected
	if _, err := deployUniFi(context.Background(), config.CertDeployTarget{
		Type:               config.DeployTypeUniFi,
		URL:                "ssh://" + addr,
		Username:           "root",
		Password:           "unifi-secret-pw",
		InsecureSkipVerify: false,
	}, bundle); err == nil {
		t.Fatal("expected error when InsecureSkipVerify=false and no SHA256 fingerprint is set")
	}
}
