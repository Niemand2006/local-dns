package dnsserver

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/miekg/dns"

	"local-dns/internal/config"
	"local-dns/internal/devices"
)

const (
	remoteMaxDNSMessageBytes = 64 * 1024
	dotHandshakeTimeout      = 5 * time.Second
	dotIdleTimeout           = 20 * time.Second
	dotWriteTimeout          = 5 * time.Second
)

// RemoteClientStats holds live runtime counters for a single remote DoT/DoH client.
type RemoteClientStats struct {
	Queries  uint64    `json:"queries"`
	Blocked  uint64    `json:"blocked"`
	LastSeen time.Time `json:"last_seen,omitempty"`
	LastIP   string    `json:"last_ip,omitempty"`
	Protocol string    `json:"protocol,omitempty"`
}

// DoTStatus reports the live state of the DNS-over-TLS listener (port 853).
type DoTStatus struct {
	Running bool   `json:"running"`
	Addr    string `json:"addr"`
	Error   string `json:"error,omitempty"`
}

// LookupRemoteClient matches a raw token in constant time against all enabled remote DNS clients.
func (s *Server) LookupRemoteClient(rawToken string) (config.RemoteDNSClient, bool) {
	tok := strings.ToLower(strings.TrimSpace(rawToken))
	if len(tok) < 8 {
		return config.RemoteDNSClient{}, false
	}
	clients := s.store.Snapshot().RemoteDNS.Clients
	var matched config.RemoteDNSClient
	found := false
	for _, c := range clients {
		if !c.Enabled || c.Token == "" {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(tok), []byte(c.Token)) == 1 {
			matched = c
			found = true
		}
	}
	return matched, found
}

// RemoteStatsSnapshot returns a copy of live query counters keyed by remote client ID.
func (s *Server) RemoteStatsSnapshot() map[string]RemoteClientStats {
	s.remoteStatsMu.RLock()
	defer s.remoteStatsMu.RUnlock()
	out := make(map[string]RemoteClientStats, len(s.remoteStats))
	for k, v := range s.remoteStats {
		out[k] = *v
	}
	return out
}

func (s *Server) recordRemoteClientHit(clientID, clientIP, protocol string, blocked bool) {
	now := time.Now().UTC()
	s.remoteStatsMu.Lock()
	st, ok := s.remoteStats[clientID]
	if !ok {
		st = &RemoteClientStats{}
		s.remoteStats[clientID] = st
	}
	st.Queries++
	if blocked {
		st.Blocked++
	}
	st.LastSeen = now
	st.LastIP = clientIP
	st.Protocol = protocol
	s.remoteStatsMu.Unlock()
}

// ServeDoH handles RFC 8484 DNS-over-HTTPS queries for an authenticated remote client token.
// Returns true if the request was handled (including 401/404 for unknown tokens under /dns-query).
func (s *Server) ServeDoH(w http.ResponseWriter, req *http.Request, token string) {
	cfg := s.store.Snapshot().RemoteDNS
	if !cfg.DoHEnabled {
		http.NotFound(w, req)
		return
	}

	client, ok := s.LookupRemoteClient(token)
	if !ok {
		s.reportSuspicious(req.RemoteAddr, req.Host, http.StatusNotFound)
		http.NotFound(w, req)
		return
	}

	var wire []byte
	var err error

	switch req.Method {
	case http.MethodPost:
		wire, err = io.ReadAll(io.LimitReader(req.Body, remoteMaxDNSMessageBytes))
		if err != nil || len(wire) == 0 {
			http.Error(w, "Bad Request", http.StatusBadRequest)
			return
		}
	case http.MethodGet:
		b64 := strings.TrimSpace(req.URL.Query().Get("dns"))
		if b64 == "" {
			http.Error(w, "Missing dns parameter", http.StatusBadRequest)
			return
		}
		wire, err = base64.RawURLEncoding.DecodeString(b64)
		if err != nil {
			// Fallback to padded base64url just in case a client pads it.
			wire, err = base64.URLEncoding.DecodeString(b64)
		}
		if err != nil || len(wire) == 0 || len(wire) > remoteMaxDNSMessageBytes {
			http.Error(w, "Invalid dns parameter", http.StatusBadRequest)
			return
		}
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	msg := new(dns.Msg)
	if err := msg.Unpack(wire); err != nil || msg.Response {
		http.Error(w, "Invalid DNS message", http.StatusBadRequest)
		return
	}

	clientIP := extractClientIPFromString(req.RemoteAddr)

	var devDecision devices.PolicyDecision
	if len(msg.Question) > 0 {
		domain := config.NormalizeDomain(msg.Question[0].Name)
		label := fmt.Sprintf("%s (DoH)", client.Name)
		if s.devices != nil {
			devDecision = s.devices.EvaluateForGroupIDs(clientIP, label, client.GroupIDs, domain)
		} else {
			devDecision.Client = devices.ClientIdentity{IP: clientIP, Name: label}
		}
	}

	reply, wasBlocked := s.resolveQuery(msg, clientIP, devDecision, true, true)
	s.recordRemoteClientHit(client.ID, clientIP, "DoH", wasBlocked)
	if reply == nil {
		http.Error(w, "DNS resolution failed", http.StatusBadGateway)
		return
	}

	packed, err := reply.Pack()
	if err != nil {
		http.Error(w, "Failed to pack DNS reply", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/dns-message")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(packed)
}

// ApplyDoT starts, reloads, or stops the DNS-over-TLS (port 853) listener based on RemoteDNSConfig.
// ipGuard (optional) blocks disallowed peer IPs before TLS handshake (IPv64 / GeoIP / Auto-Ban).
func (s *Server) ApplyDoT(getCert func(*tls.ClientHelloInfo) (*tls.Certificate, error), ipGuard func(remoteAddr string) (bool, string)) error {
	s.dotMu.Lock()
	defer s.dotMu.Unlock()

	s.stopDoTLocked()

	snap := s.store.Snapshot()
	rcfg := snap.RemoteDNS
	if !rcfg.DoTEnabled {
		s.dotError = ""
		return nil
	}
	if getCert == nil {
		s.dotError = "Kein TLS-Zertifikat-Manager verfügbar — bitte HTTPS/TLS unter Einstellungen konfigurieren"
		return errors.New(s.dotError)
	}

	addr := strings.TrimSpace(rcfg.DoTAddr)
	if addr == "" {
		addr = ":853"
	}

	rawLn, err := net.Listen("tcp", addr)
	if err != nil {
		s.dotError = fmt.Sprintf("DoT-Port %s konnte nicht gebunden werden: %v", addr, err)
		return errors.New(s.dotError)
	}

	tlsCfg := &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: getCert,
	}

	s.dotListener = rawLn
	if strings.HasSuffix(addr, ":0") {
		s.dotAddr = rawLn.Addr().String()
	} else {
		s.dotAddr = addr
	}
	s.dotRunning = true
	s.dotError = ""

	go s.serveDoTLoop(rawLn, tlsCfg, ipGuard)
	log.Printf("[dns-dot] DNS-over-TLS (Android Privates DNS) aktiv auf %s", addr)
	return nil
}

// StopDoT stops the active DoT listener if running.
func (s *Server) StopDoT() {
	s.dotMu.Lock()
	s.stopDoTLocked()
	s.dotMu.Unlock()
}

func (s *Server) stopDoTLocked() {
	if s.dotListener != nil {
		_ = s.dotListener.Close()
		s.dotListener = nil
	}
	for c := range s.dotConns {
		_ = c.Close()
		delete(s.dotConns, c)
	}
	s.dotRunning = false
}

// DoTStatus returns live DoT listener metadata.
func (s *Server) DoTStatus() DoTStatus {
	s.dotMu.Lock()
	defer s.dotMu.Unlock()
	addr := s.dotAddr
	if addr == "" {
		addr = s.store.Snapshot().RemoteDNS.DoTAddr
	}
	return DoTStatus{
		Running: s.dotRunning,
		Addr:    addr,
		Error:   s.dotError,
	}
}

func (s *Server) serveDoTLoop(ln net.Listener, tlsCfg *tls.Config, ipGuard func(remoteAddr string) (bool, string)) {
	for {
		rawConn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		select {
		case s.dotSem <- struct{}{}:
			s.dotMu.Lock()
			s.dotConns[rawConn] = struct{}{}
			s.dotMu.Unlock()
			go func(c net.Conn) {
				defer func() {
					s.dotMu.Lock()
					delete(s.dotConns, c)
					s.dotMu.Unlock()
					<-s.dotSem
				}()
				s.handleDoTConn(c, tlsCfg, ipGuard)
			}(rawConn)
		default:
			// Protect against connection/goroutine exhaustion floods.
			_ = rawConn.Close()
		}
	}
}

func (s *Server) handleDoTConn(rawConn net.Conn, tlsCfg *tls.Config, ipGuard func(remoteAddr string) (bool, string)) {
	defer rawConn.Close()

	remoteAddr := rawConn.RemoteAddr().String()
	clientIP := extractClientIP(rawConn.RemoteAddr())

	// 1. Apply IPv64 / GeoIP / Auto-Ban guard before spending CPU on TLS handshake.
	if ipGuard != nil {
		if blocked, reason := ipGuard(remoteAddr); blocked {
			log.Printf("[dns-dot] Verbindung von %s abgewiesen (%s)", clientIP, reason)
			return
		}
	}

	// 2. Complete TLS handshake and inspect SNI hostname (<token>.<base-domain>).
	tlsConn := tls.Server(rawConn, tlsCfg)
	hsCtx, cancel := context.WithTimeout(context.Background(), dotHandshakeTimeout)
	err := tlsConn.HandshakeContext(hsCtx)
	cancel()
	if err != nil {
		return
	}

	sni := config.NormalizeDomain(tlsConn.ConnectionState().ServerName)
	token := extractTokenFromSNI(sni)
	client, ok := s.LookupRemoteClient(token)
	if !ok {
		// Reject unknown or disabled SNI hostnames immediately — never act as an open resolver.
		s.reportSuspicious(remoteAddr, sni, http.StatusNotFound)
		log.Printf("[dns-dot] Unbekannter SNI-Hostname %q von %s abgelehnt", sni, clientIP)
		return
	}

	// 3. Process pipelined RFC 7858 length-prefixed DNS messages on this authenticated TLS connection.
	var lenBuf [2]byte
	for {
		_ = tlsConn.SetReadDeadline(time.Now().Add(dotIdleTimeout))
		if _, err := io.ReadFull(tlsConn, lenBuf[:]); err != nil {
			return
		}
		msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if msgLen == 0 || msgLen > remoteMaxDNSMessageBytes {
			s.reportSuspicious(remoteAddr, sni, http.StatusBadRequest)
			return
		}

		wire := make([]byte, msgLen)
		if _, err := io.ReadFull(tlsConn, wire); err != nil {
			return
		}

		msg := new(dns.Msg)
		if err := msg.Unpack(wire); err != nil || msg.Response {
			s.reportSuspicious(remoteAddr, sni, http.StatusBadRequest)
			return
		}

		var devDecision devices.PolicyDecision
		if len(msg.Question) > 0 {
			domain := config.NormalizeDomain(msg.Question[0].Name)
			label := fmt.Sprintf("%s (DoT)", client.Name)
			if s.devices != nil {
				devDecision = s.devices.EvaluateForGroupIDs(clientIP, label, client.GroupIDs, domain)
			} else {
				devDecision.Client = devices.ClientIdentity{IP: clientIP, Name: label}
			}
		}

		reply, wasBlocked := s.resolveQuery(msg, clientIP, devDecision, true, true)
		s.recordRemoteClientHit(client.ID, clientIP, "DoT", wasBlocked)
		if reply == nil {
			continue
		}
		packed, err := reply.Pack()
		if err != nil || len(packed) > 65535 {
			continue
		}

		var outLen [2]byte
		binary.BigEndian.PutUint16(outLen[:], uint16(len(packed)))
		_ = tlsConn.SetWriteDeadline(time.Now().Add(dotWriteTimeout))
		if _, err := tlsConn.Write(outLen[:]); err != nil {
			return
		}
		if _, err := tlsConn.Write(packed); err != nil {
			return
		}
	}
}

func extractTokenFromSNI(sni string) string {
	norm := config.NormalizeDomain(sni)
	if norm == "" {
		return ""
	}
	idx := strings.IndexByte(norm, '.')
	if idx <= 0 {
		return ""
	}
	return norm[:idx]
}

func extractClientIPFromString(remoteAddr string) string {
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
		return h
	}
	return strings.TrimSpace(remoteAddr)
}
