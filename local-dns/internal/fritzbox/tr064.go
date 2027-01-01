package fritzbox

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"local-dns/internal/config"
)

const (
	maxBodyBytes      = 4 * 1024 * 1024
	hostsControlPath  = "/upnp/control/hosts"
	hostsServiceURN   = "urn:dslforum-org:service:Hosts:1"
	filterControlPath = "/upnp/control/x_hostfilter"
	filterServiceURN  = "urn:dslforum-org:service:X_AVM-DE_HostFilter:1"
	maxFallbackHosts  = 256
)

type rawFritzHost struct {
	IPAddress     string `xml:"IPAddress"`
	MACAddress    string `xml:"MACAddress"`
	Active        string `xml:"Active"`
	HostName      string `xml:"HostName"`
	InterfaceType string `xml:"InterfaceType"`
	Guest         string `xml:"X_AVM-DE_Guest"`
	Disallow      string `xml:"X_AVM-DE_Disallow"`
	Speed         string `xml:"X_AVM-DE_Speed"`
}

type hostListXML struct {
	Items []rawFritzHost `xml:"Item"`
}

type hostListPathResp struct {
	Path string `xml:"Body>X_AVM-DE_GetHostListPathResponse>NewX_AVM-DE_HostListPath"`
}

type hostCountResp struct {
	Count int `xml:"Body>GetHostNumberOfEntriesResponse>NewHostNumberOfEntries"`
}

type genericHostResp struct {
	IPAddress     string `xml:"Body>GetGenericHostEntryResponse>NewIPAddress"`
	MACAddress    string `xml:"Body>GetGenericHostEntryResponse>NewMACAddress"`
	Active        string `xml:"Body>GetGenericHostEntryResponse>NewActive"`
	HostName      string `xml:"Body>GetGenericHostEntryResponse>NewHostName"`
	InterfaceType string `xml:"Body>GetGenericHostEntryResponse>NewInterfaceType"`
}

type soapFaultResp struct {
	FaultCode   string `xml:"Body>Fault>faultcode"`
	FaultString string `xml:"Body>Fault>faultstring"`
	ErrorCode   string `xml:"Body>Fault>detail>UPnPError>errorCode"`
	ErrorDesc   string `xml:"Body>Fault>detail>UPnPError>errorDescription"`
}

func resolveBaseURL(cfg config.FritzBoxConfig) (string, error) {
	raw := strings.TrimRight(strings.TrimSpace(cfg.Host), "/")
	if raw == "" {
		raw = "fritz.box"
	}
	if strings.Contains(raw, "://") {
		u, err := url.ParseRequestURI(raw)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return "", errors.New("FRITZ!Box URL muss mit http:// oder https:// beginnen")
		}
		if u.Port() == "" {
			port := "49443"
			if u.Scheme == "http" {
				port = "49000"
			}
			u.Host = net.JoinHostPort(u.Hostname(), port)
		}
		u.Path = ""
		u.RawQuery = ""
		u.Fragment = ""
		return strings.TrimRight(u.String(), "/"), nil
	}
	scheme := "https"
	defaultPort := "49443"
	if !cfg.UseHTTPS {
		scheme = "http"
		defaultPort = "49000"
	}
	host := raw
	if h, p, err := net.SplitHostPort(raw); err == nil && h != "" && p != "" {
		host = net.JoinHostPort(h, p)
	} else {
		host = net.JoinHostPort(strings.Trim(raw, "[]"), defaultPort)
	}
	return scheme + "://" + host, nil
}

func parseDigestChallenge(header string) map[string]string {
	out := make(map[string]string)
	s := strings.TrimSpace(header)
	if len(s) < 7 || !strings.EqualFold(s[:7], "Digest ") {
		return out
	}
	s = strings.TrimSpace(s[7:])
	for len(s) > 0 {
		eq := strings.IndexByte(s, '=')
		if eq <= 0 {
			break
		}
		key := strings.ToLower(strings.TrimSpace(s[:eq]))
		s = strings.TrimSpace(s[eq+1:])
		var val string
		if len(s) > 0 && s[0] == '"' {
			var b strings.Builder
			i := 1
			for i < len(s) {
				if s[i] == '\\' && i+1 < len(s) {
					b.WriteByte(s[i+1])
					i += 2
					continue
				}
				if s[i] == '"' {
					i++
					break
				}
				b.WriteByte(s[i])
				i++
			}
			val = b.String()
			s = strings.TrimSpace(s[i:])
			if strings.HasPrefix(s, ",") {
				s = strings.TrimSpace(s[1:])
			}
		} else {
			comma := strings.IndexByte(s, ',')
			if comma >= 0 {
				val = strings.TrimSpace(s[:comma])
				s = strings.TrimSpace(s[comma+1:])
			} else {
				val = strings.TrimSpace(s)
				s = ""
			}
		}
		out[key] = val
	}
	return out
}

func digestHash(alg, data string) string {
	var h hash.Hash
	if strings.EqualFold(strings.TrimSuffix(alg, "-sess"), "SHA-256") {
		h = sha256.New()
	} else {
		h = md5.New()
	}
	_, _ = io.WriteString(h, data)
	return hex.EncodeToString(h.Sum(nil))
}

func buildDigestAuthHeader(challenge map[string]string, method, reqURI, username, password string) string {
	realm := challenge["realm"]
	nonce := challenge["nonce"]
	opaque := challenge["opaque"]
	alg := challenge["algorithm"]
	if alg == "" {
		alg = "MD5"
	}
	qopRaw := challenge["qop"]
	useQop := ""
	for _, q := range strings.Split(qopRaw, ",") {
		if strings.EqualFold(strings.TrimSpace(q), "auth") {
			useQop = "auth"
			break
		}
	}

	var cnonceBytes [8]byte
	_, _ = rand.Read(cnonceBytes[:])
	cnonce := hex.EncodeToString(cnonceBytes[:])
	nc := "00000001"

	ha1 := digestHash(alg, username+":"+realm+":"+password)
	if strings.HasSuffix(strings.ToLower(alg), "-sess") {
		ha1 = digestHash(alg, ha1+":"+nonce+":"+cnonce)
	}
	ha2 := digestHash(alg, method+":"+reqURI)

	var respHash string
	if useQop != "" {
		respHash = digestHash(alg, ha1+":"+nonce+":"+nc+":"+cnonce+":"+useQop+":"+ha2)
	} else {
		respHash = digestHash(alg, ha1+":"+nonce+":"+ha2)
	}

	var b strings.Builder
	fmt.Fprintf(&b, `Digest username="%s", realm="%s", nonce="%s", uri="%s", response="%s"`,
		escapeQuoted(username), escapeQuoted(realm), escapeQuoted(nonce), escapeQuoted(reqURI), respHash)
	if challenge["algorithm"] != "" {
		fmt.Fprintf(&b, `, algorithm=%s`, alg)
	}
	if opaque != "" {
		fmt.Fprintf(&b, `, opaque="%s"`, escapeQuoted(opaque))
	}
	if useQop != "" {
		fmt.Fprintf(&b, `, qop=%s, nc=%s, cnonce="%s"`, useQop, nc, cnonce)
	}
	return b.String()
}

func escapeQuoted(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return s
}

func doDigestRequest(ctx context.Context, client *http.Client, method, targetURL, contentType, soapAction string, body []byte, username, password string) (int, []byte, error) {
	parsedURL, err := url.Parse(targetURL)
	if err != nil {
		return 0, nil, err
	}
	reqURI := parsedURL.RequestURI()

	makeReq := func(authHeader string) (*http.Request, error) {
		var reader io.Reader
		if len(body) > 0 {
			reader = bytes.NewReader(body)
		}
		req, rerr := http.NewRequestWithContext(ctx, method, targetURL, reader)
		if rerr != nil {
			return nil, rerr
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		if soapAction != "" {
			req.Header.Set("SOAPAction", soapAction)
		}
		if authHeader != "" {
			req.Header.Set("Authorization", authHeader)
		}
		return req, nil
	}

	req1, err := makeReq("")
	if err != nil {
		return 0, nil, err
	}
	resp1, err := client.Do(req1)
	if err != nil {
		return 0, nil, err
	}
	data1, _ := io.ReadAll(io.LimitReader(resp1.Body, maxBodyBytes))
	_ = resp1.Body.Close()

	if resp1.StatusCode != http.StatusUnauthorized {
		return resp1.StatusCode, data1, nil
	}

	var digestHeader string
	for _, h := range resp1.Header.Values("WWW-Authenticate") {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(h)), "digest ") {
			digestHeader = h
			break
		}
	}
	if digestHeader == "" {
		return resp1.StatusCode, data1, errors.New("FRITZ!Box Anmeldung fehlgeschlagen (kein Digest-Challenge erhalten)")
	}
	challenge := parseDigestChallenge(digestHeader)
	if challenge["nonce"] == "" {
		return resp1.StatusCode, data1, errors.New("FRITZ!Box Digest-Challenge unvollständig")
	}

	authHdr := buildDigestAuthHeader(challenge, method, reqURI, username, password)
	req2, err := makeReq(authHdr)
	if err != nil {
		return 0, nil, err
	}
	resp2, err := client.Do(req2)
	if err != nil {
		return 0, nil, err
	}
	data2, err := io.ReadAll(io.LimitReader(resp2.Body, maxBodyBytes))
	_ = resp2.Body.Close()
	if err != nil {
		return resp2.StatusCode, nil, err
	}
	return resp2.StatusCode, data2, nil
}

func soapCall(ctx context.Context, client *http.Client, baseURL, controlPath, serviceURN, action, argsXML, username, password string) ([]byte, error) {
	envelope := fmt.Sprintf(
		`<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:%s xmlns:u="%s">%s</u:%s></s:Body></s:Envelope>`,
		action, serviceURN, argsXML, action,
	)
	status, respBody, err := doDigestRequest(
		ctx,
		client,
		http.MethodPost,
		baseURL+controlPath,
		`text/xml; charset="utf-8"`,
		serviceURN+"#"+action,
		[]byte(envelope),
		username,
		password,
	)
	if err != nil {
		return nil, err
	}
	if status == http.StatusUnauthorized {
		return nil, errors.New("FRITZ!Box Anmeldung fehlgeschlagen (Benutzername/Passwort prüfen; unter System → FRITZ!Box-Benutzer muss 'FRITZ!Box Einstellungen' erlaubt sein)")
	}
	if status < 200 || status >= 300 {
		var fault soapFaultResp
		if xml.Unmarshal(respBody, &fault) == nil && (fault.ErrorCode != "" || fault.ErrorDesc != "" || fault.FaultString != "") {
			return nil, fmt.Errorf("FRITZ!Box SOAP-Fehler (%s): %s %s", fault.ErrorCode, fault.ErrorDesc, fault.FaultString)
		}
		return nil, fmt.Errorf("FRITZ!Box HTTP-Fehler %d bei %s", status, action)
	}
	return respBody, nil
}

func xmlEscapeText(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func parseFritzBool(s string) bool {
	v := strings.ToLower(strings.TrimSpace(s))
	return v == "1" || v == "true" || v == "yes"
}

func fetchHostList(ctx context.Context, client *http.Client, baseURL, username, password string) ([]rawFritzHost, error) {
	body, err := soapCall(ctx, client, baseURL, hostsControlPath, hostsServiceURN, "X_AVM-DE_GetHostListPath", "", username, password)
	if err == nil {
		var pathResp hostListPathResp
		if uerr := xml.Unmarshal(body, &pathResp); uerr == nil && strings.TrimSpace(pathResp.Path) != "" {
			listURL := strings.TrimSpace(pathResp.Path)
			if !strings.HasPrefix(listURL, "http://") && !strings.HasPrefix(listURL, "https://") {
				if !strings.HasPrefix(listURL, "/") {
					listURL = "/" + listURL
				}
				listURL = baseURL + listURL
			}
			status, xmlData, gerr := doDigestRequest(ctx, client, http.MethodGet, listURL, "", "", nil, username, password)
			if gerr == nil && status >= 200 && status < 300 {
				var list hostListXML
				if merr := xml.Unmarshal(xmlData, &list); merr == nil {
					return list.Items, nil
				}
			}
		}
	}

	// Fallback: GetHostNumberOfEntries + GetGenericHostEntry
	cntBody, cerr := soapCall(ctx, client, baseURL, hostsControlPath, hostsServiceURN, "GetHostNumberOfEntries", "", username, password)
	if cerr != nil {
		return nil, cerr
	}
	var cnt hostCountResp
	if uerr := xml.Unmarshal(cntBody, &cnt); uerr != nil {
		return nil, fmt.Errorf("FRITZ!Box Host-Anzahl konnte nicht gelesen werden: %w", uerr)
	}
	total := cnt.Count
	if total > maxFallbackHosts {
		total = maxFallbackHosts
	}
	out := make([]rawFritzHost, 0, total)
	for i := 0; i < total; i++ {
		args := "<NewIndex>" + strconv.Itoa(i) + "</NewIndex>"
		entryBody, eerr := soapCall(ctx, client, baseURL, hostsControlPath, hostsServiceURN, "GetGenericHostEntry", args, username, password)
		if eerr != nil {
			continue
		}
		var e genericHostResp
		if xml.Unmarshal(entryBody, &e) == nil {
			out = append(out, rawFritzHost{
				IPAddress:     e.IPAddress,
				MACAddress:    e.MACAddress,
				Active:        e.Active,
				HostName:      e.HostName,
				InterfaceType: e.InterfaceType,
			})
		}
	}
	return out, nil
}

func setHostWANAccess(ctx context.Context, client *http.Client, baseURL, username, password, ipv4 string, disallow bool) error {
	addr, err := netip.ParseAddr(strings.TrimSpace(ipv4))
	if err != nil || !addr.Is4() || addr.IsLoopback() || addr.IsUnspecified() {
		return fmt.Errorf("ungültige IPv4-Adresse für WAN-Sperre: %q", ipv4)
	}
	flag := "0"
	if disallow {
		flag = "1"
	}
	args := fmt.Sprintf("<NewIPv4Address>%s</NewIPv4Address><NewDisallow>%s</NewDisallow>",
		xmlEscapeText(addr.String()), flag)
	_, err = soapCall(ctx, client, baseURL, filterControlPath, filterServiceURN, "DisallowWANAccessByIP", args, username, password)
	return err
}
