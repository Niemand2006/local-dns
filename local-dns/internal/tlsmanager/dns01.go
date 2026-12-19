package tlsmanager

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/crypto/acme"

	"local-dns/internal/config"
)

const (
	letsEncryptProdURL    = acme.LetsEncryptURL
	letsEncryptStagingURL = "https://staging-v02.api.letsencrypt.org/directory"
)

var propagationResolvers = []string{"1.1.1.1:53", "8.8.8.8:53"}

// obtainDNS01Certificate executes the full ACME DNS-01 flow for one or more domains (SAN)
// and writes the resulting cert & key to certDir.
func obtainDNS01Certificate(ctx context.Context, cfg config.TLSConfig, domains []string) (certPath, keyPath string, err error) {
	if len(domains) == 0 {
		return "", "", errors.New("keine Domain für DNS-01 konfiguriert")
	}
	if err := os.MkdirAll(cfg.CertDir, 0o700); err != nil {
		return "", "", fmt.Errorf("Zertifikat-Ordner %s erstellen: %w", cfg.CertDir, err)
	}

	provider, err := newDNSProvider(cfg)
	if err != nil {
		return "", "", err
	}

	acctKey, err := loadOrCreateAccountKey(filepath.Join(cfg.CertDir, "acme-account.key"))
	if err != nil {
		return "", "", err
	}

	dirURL := letsEncryptProdURL
	if cfg.Staging {
		dirURL = letsEncryptStagingURL
	}

	client := &acme.Client{
		Key:          acctKey,
		DirectoryURL: dirURL,
	}

	acct := &acme.Account{}
	if cfg.Email != "" {
		acct.Contact = []string{"mailto:" + cfg.Email}
	}
	if _, err := client.Register(ctx, acct, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return "", "", fmt.Errorf("ACME Account-Registrierung fehlgeschlagen: %w", err)
	}

	primary := config.NormalizeDomain(cfg.Domain)
	if primary == "" {
		primary = config.NormalizeDomain(domains[0])
	}
	log.Printf("[tls] Fordere Let's-Encrypt-Zertifikat via DNS-01 für %v an (Staging=%v, Anbieter=%s)...", domains, cfg.Staging, cfg.DNSProvider)

	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(domains...))
	if err != nil {
		return "", "", fmt.Errorf("ACME Order fehlgeschlagen: %w", err)
	}

	// Process each authorization sequentially with immediate TXT cleanup after each challenge.
	// This guarantees that apex + wildcard orders (e.g. "example.org" + "*.example.org"), which both
	// validate under "_acme-challenge.example.org.", never collide on DNS providers with single-TXT APIs.
	for _, authzURL := range order.AuthzURLs {
		if err := fulfillDNS01Authz(ctx, client, provider, authzURL); err != nil {
			return "", "", err
		}
	}

	if _, err := client.WaitOrder(ctx, order.URI); err != nil {
		return "", "", fmt.Errorf("ACME Order-Status warten: %w", err)
	}

	// Generate fresh ECDSA P-256 domain key & CSR.
	domainKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("Domain-Key generieren: %w", err)
	}
	cn := primary
	for _, d := range domains {
		if !strings.HasPrefix(d, "*.") {
			cn = d
			break
		}
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: cn},
		DNSNames: domains,
	}, domainKey)
	if err != nil {
		return "", "", fmt.Errorf("CSR erstellen: %w", err)
	}

	derChain, _, err := client.CreateOrderCert(ctx, order.FinalizeURL, csrDER, true)
	if err != nil {
		return "", "", fmt.Errorf("Zertifikat abrufen fehlgeschlagen: %w", err)
	}

	var certPEM bytes.Buffer
	for _, der := range derChain {
		if err := pem.Encode(&certPEM, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
			return "", "", err
		}
	}

	keyDER, err := x509.MarshalECPrivateKey(domainKey)
	if err != nil {
		return "", "", err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	certPath, keyPath = dns01CertPaths(cfg.CertDir, primary)
	if err := writeFileAtomic(certPath, certPEM.Bytes(), 0o644); err != nil {
		return "", "", fmt.Errorf("Zertifikat speichern: %w", err)
	}
	if err := writeFileAtomic(keyPath, keyPEM, 0o600); err != nil {
		return "", "", fmt.Errorf("Private Key speichern: %w", err)
	}

	log.Printf("[tls] Let's-Encrypt-Zertifikat für %v erfolgreich ausgestellt und gespeichert.", domains)
	return certPath, keyPath, nil
}

func fulfillDNS01Authz(ctx context.Context, client *acme.Client, provider DNSProvider, authzURL string) error {
	authz, err := client.GetAuthorization(ctx, authzURL)
	if err != nil {
		return fmt.Errorf("ACME Authorization abrufen: %w", err)
	}
	if authz.Status == acme.StatusValid {
		return nil
	}

	var dnsChal *acme.Challenge
	for _, ch := range authz.Challenges {
		if ch.Type == "dns-01" {
			dnsChal = ch
			break
		}
	}
	if dnsChal == nil {
		return errors.New("Let's Encrypt bot keine dns-01 Challenge an")
	}

	txtVal, err := client.DNS01ChallengeRecord(dnsChal.Token)
	if err != nil {
		return fmt.Errorf("DNS-01 Challenge-Wert berechnen: %w", err)
	}
	chalDomain := strings.TrimPrefix(config.NormalizeDomain(authz.Identifier.Value), "*.")
	fqdn := "_acme-challenge." + chalDomain + "."

	if err := provider.Present(ctx, chalDomain, fqdn, txtVal); err != nil {
		return err
	}
	defer func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if cerr := provider.CleanUp(cleanCtx, chalDomain, fqdn, txtVal); cerr != nil {
			log.Printf("[tls] Warnung beim Aufräumen von %s: %v", fqdn, cerr)
		}
	}()

	log.Printf("[tls] TXT-Record %s gesetzt, warte auf DNS-Propagation...", fqdn)
	waitForTXTPropagation(ctx, chalDomain, fqdn, txtVal, 150*time.Second)

	if _, err := client.Accept(ctx, dnsChal); err != nil {
		return fmt.Errorf("ACME Challenge-Accept fehlgeschlagen: %w", err)
	}
	if _, err := client.WaitAuthorization(ctx, authz.URI); err != nil {
		return fmt.Errorf("ACME DNS-01 Validierung fehlgeschlagen: %w", err)
	}
	return nil
}

func dns01CertPaths(certDir, domain string) (certPath, keyPath string) {
	safe := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '.' {
			return r
		}
		return '_'
	}, config.NormalizeDomain(domain))
	if safe == "" {
		safe = "cert"
	}
	return filepath.Join(certDir, safe+".crt"), filepath.Join(certDir, safe+".key")
}

func loadOrCreateAccountKey(path string) (*ecdsa.PrivateKey, error) {
	if data, err := os.ReadFile(path); err == nil {
		block, _ := pem.Decode(data)
		if block != nil {
			if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
				return key, nil
			}
		}
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("ACME Account-Key generieren: %w", err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	if err := writeFileAtomic(path, pemBytes, 0o600); err != nil {
		return nil, fmt.Errorf("ACME Account-Key speichern: %w", err)
	}
	return key, nil
}

type authNS struct {
	Host string
	Addr string
}

var (
	propagationInitialDelay = 5 * time.Second
	propagationPollInterval = 4 * time.Second
	propagationSettleDelay  = 6 * time.Second
)

func discoverAuthoritativeNameservers(ctx context.Context, domain string) []authNS {
	client := &dns.Client{Net: "udp", Timeout: 3 * time.Second}
	cur := config.NormalizeDomain(domain)
	var nsHosts []string
	seenHost := make(map[string]struct{})

	for cur != "" && strings.Contains(cur, ".") {
		for _, resolver := range propagationResolvers {
			q := new(dns.Msg)
			q.SetQuestion(dns.Fqdn(cur), dns.TypeNS)
			q.RecursionDesired = true
			resp, _, err := client.ExchangeContext(ctx, q, resolver)
			if err != nil || resp == nil {
				continue
			}
			for _, ans := range resp.Answer {
				if ns, ok := ans.(*dns.NS); ok {
					h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(ns.Ns)), ".")
					if h != "" {
						if _, dup := seenHost[h]; !dup {
							seenHost[h] = struct{}{}
							nsHosts = append(nsHosts, h)
						}
					}
				}
			}
			if len(nsHosts) > 0 {
				break
			}
		}
		if len(nsHosts) > 0 {
			break
		}
		idx := strings.IndexByte(cur, '.')
		if idx < 0 {
			break
		}
		cur = cur[idx+1:]
	}

	var out []authNS
	for _, host := range nsHosts {
		ip := resolveNSHostIP(ctx, client, host)
		if ip != "" {
			out = append(out, authNS{Host: host, Addr: net.JoinHostPort(ip, "53")})
		}
	}
	return out
}

func resolveNSHostIP(ctx context.Context, client *dns.Client, host string) string {
	for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
		for _, resolver := range propagationResolvers {
			q := new(dns.Msg)
			q.SetQuestion(dns.Fqdn(host), qtype)
			q.RecursionDesired = true
			resp, _, err := client.ExchangeContext(ctx, q, resolver)
			if err != nil || resp == nil {
				continue
			}
			for _, ans := range resp.Answer {
				switch rr := ans.(type) {
				case *dns.A:
					if rr.A != nil {
						return rr.A.String()
					}
				case *dns.AAAA:
					if rr.AAAA != nil {
						return rr.AAAA.String()
					}
				}
			}
		}
	}
	return ""
}

func queryTXTHasValue(ctx context.Context, addr, fqdn, expected string, recursive bool) bool {
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(fqdn), dns.TypeTXT)
	q.RecursionDesired = recursive

	udpClient := &dns.Client{Net: "udp", Timeout: 4 * time.Second}
	resp, _, err := udpClient.ExchangeContext(ctx, q, addr)
	if err != nil || resp == nil || resp.Truncated {
		tcpClient := &dns.Client{Net: "tcp", Timeout: 4 * time.Second}
		if respTCP, _, errTCP := tcpClient.ExchangeContext(ctx, q, addr); errTCP == nil && respTCP != nil {
			resp = respTCP
		}
	}
	if resp == nil {
		return false
	}
	for _, ans := range resp.Answer {
		if txt, ok := ans.(*dns.TXT); ok {
			if strings.Join(txt.Txt, "") == expected {
				return true
			}
		}
	}
	return false
}

func waitForTXTPropagation(ctx context.Context, chalDomain, fqdn, expected string, maxWait time.Duration) bool {
	start := time.Now()
	deadline := start.Add(maxWait)

	// Brief initial delay so provider APIs start syncing to authoritative nameservers
	// without poisoning recursive resolvers with early NXDOMAIN negative cache entries.
	select {
	case <-ctx.Done():
		return false
	case <-time.After(propagationInitialDelay):
	}

	targets := discoverAuthoritativeNameservers(ctx, chalDomain)
	recursive := false
	if len(targets) > 0 {
		names := make([]string, len(targets))
		for i, t := range targets {
			names[i] = t.Host
		}
		log.Printf("[tls] Prüfe DNS-01-Propagation auf %d autoritativen Nameservern: %s", len(targets), strings.Join(names, ", "))
	} else {
		recursive = true
		for _, r := range propagationResolvers {
			targets = append(targets, authNS{Host: r, Addr: r})
		}
	}

	return waitForTargetsTXT(ctx, targets, fqdn, expected, recursive, deadline, start)
}

func waitForTargetsTXT(ctx context.Context, targets []authNS, fqdn, expected string, recursive bool, deadline, start time.Time) bool {
	if len(targets) == 0 {
		return false
	}
	lastConfirmed := 0
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return false
		}
		confirmed := 0
		for _, t := range targets {
			if queryTXTHasValue(ctx, t.Addr, fqdn, expected, recursive) {
				confirmed++
			}
		}
		lastConfirmed = confirmed
		if confirmed == len(targets) {
			elapsed := int(time.Since(start).Seconds())
			log.Printf("[tls] TXT-Record %s auf allen %d/%d Nameservern bestätigt (nach %ds) — warte %ds Anycast-Puffer...",
				fqdn, confirmed, len(targets), elapsed, int(propagationSettleDelay.Seconds()))
			select {
			case <-ctx.Done():
				return false
			case <-time.After(propagationSettleDelay):
			}
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(propagationPollInterval):
		}
	}
	log.Printf("[tls] Warnung: TXT-Record %s nach %ds nur auf %d/%d Nameservern sichtbar — starte Validierung trotzdem...",
		fqdn, int(time.Since(start).Seconds()), lastConfirmed, len(targets))
	return false
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(path)
		if err2 := os.Rename(tmp, path); err2 != nil {
			_ = os.Remove(tmp)
			return err2
		}
	}
	return nil
}
