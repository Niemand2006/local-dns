package fritzbox

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"local-dns/internal/config"
)

type wanCall struct {
	IP       string
	Disallow string
}

func startMockFritzBox(t *testing.T, user, pass string, useQop bool) (*httptest.Server, *[]wanCall, *sync.Mutex) {
	t.Helper()
	var mu sync.Mutex
	var calls []wanCall

	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "Digest ") {
			chal := `Digest realm="HTTPS Storage", nonce="testnonce12345"`
			if useQop {
				chal += `, qop="auth", algorithm=MD5`
			}
			w.Header().Set("WWW-Authenticate", chal)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if !strings.Contains(auth, `username="`+user+`"`) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		// Verify digest response mathematically.
		realm := "HTTPS Storage"
		nonce := "testnonce12345"
		ha1 := digestHash("MD5", user+":"+realm+":"+pass)
		ha2 := digestHash("MD5", r.Method+":"+r.URL.RequestURI())
		var expected string
		if useQop {
			params := parseDigestChallenge(auth)
			expected = digestHash("MD5", ha1+":"+nonce+":"+params["nc"]+":"+params["cnonce"]+":auth:"+ha2)
		} else {
			expected = digestHash("MD5", ha1+":"+nonce+":"+ha2)
		}
		if !strings.Contains(auth, `response="`+expected+`"`) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		if r.URL.Path == "/hostlist.lua" {
			w.Header().Set("Content-Type", "text/xml")
			_, _ = io.WriteString(w, `<?xml version="1.0"?><List>
  <Item>
    <IPAddress>192.168.178.42</IPAddress>
    <MACAddress>AA:BB:CC:11:22:33</MACAddress>
    <Active>1</Active>
    <HostName>Lenas-iPhone</HostName>
    <InterfaceType>802.11</InterfaceType>
    <X_AVM-DE_Guest>0</X_AVM-DE_Guest>
    <X_AVM-DE_Disallow>0</X_AVM-DE_Disallow>
    <X_AVM-DE_Speed>433</X_AVM-DE_Speed>
  </Item>
  <Item>
    <IPAddress>192.168.179.10</IPAddress>
    <MACAddress>02:11:22:33:44:55</MACAddress>
    <Active>0</Active>
    <HostName>Gast-Handy</HostName>
    <InterfaceType>802.11</InterfaceType>
    <X_AVM-DE_Guest>1</X_AVM-DE_Guest>
    <X_AVM-DE_Disallow>0</X_AVM-DE_Disallow>
    <X_AVM-DE_Speed>0</X_AVM-DE_Speed>
  </Item>
  <Item>
    <IPAddress>127.0.0.1</IPAddress>
    <MACAddress>00:11:22:33:44:99</MACAddress>
    <Active>1</Active>
    <HostName>Loopback</HostName>
  </Item>
</List>`)
			return
		}

		body, _ := io.ReadAll(r.Body)
		action := r.Header.Get("SOAPAction")
		switch {
		case strings.Contains(action, "X_AVM-DE_GetHostListPath"):
			w.Header().Set("Content-Type", "text/xml")
			_, _ = io.WriteString(w, `<s:Envelope><s:Body><u:X_AVM-DE_GetHostListPathResponse><NewX_AVM-DE_HostListPath>/hostlist.lua</NewX_AVM-DE_HostListPath></u:X_AVM-DE_GetHostListPathResponse></s:Body></s:Envelope>`)
		case strings.Contains(action, "DisallowWANAccessByIP"):
			s := string(body)
			ip := extractXMLTag(s, "NewIPv4Address")
			dis := extractXMLTag(s, "NewDisallow")
			mu.Lock()
			calls = append(calls, wanCall{IP: ip, Disallow: dis})
			mu.Unlock()
			w.Header().Set("Content-Type", "text/xml")
			_, _ = io.WriteString(w, `<s:Envelope><s:Body><u:DisallowWANAccessByIPResponse></u:DisallowWANAccessByIPResponse></s:Body></s:Envelope>`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &calls, &mu
}

func extractXMLTag(xmlStr, tag string) string {
	start := "<" + tag + ">"
	end := "</" + tag + ">"
	i := strings.Index(xmlStr, start)
	if i < 0 {
		return ""
	}
	i += len(start)
	j := strings.Index(xmlStr[i:], end)
	if j < 0 {
		return ""
	}
	return xmlStr[i : i+j]
}

func TestFritzBoxSyncDigestDNSAndHardTimeout(t *testing.T) {
	for _, useQop := range []bool{true, false} {
		name := "legacy-no-qop"
		if useQop {
			name = "qop-auth"
		}
		t.Run(name, func(t *testing.T) {
			srv, calls, mu := startMockFritzBox(t, "localdns", "secret123", useQop)
			store, err := config.Load(filepath.Join(t.TempDir(), "config.json"))
			if err != nil {
				t.Fatalf("load config: %v", err)
			}
			_ = store.Update(func(c *config.Config) error {
				c.FritzBox = config.FritzBoxConfig{
					Enabled:            true,
					Host:               srv.URL,
					Username:           "localdns",
					Password:           "secret123",
					UseHTTPS:           true,
					InsecureSkipVerify: true,
					IntervalSeconds:    60,
					DomainSuffix:       "fritz.box",
					RegisterDNS:        true,
					IncludeInactive:    true,
					HardTimeoutEnabled: true,
				}
				c.Groups = []config.Group{{
					ID:           "kids",
					Name:         "Kinder",
					TimeoutUntil: time.Now().UTC().Add(20 * time.Minute).Format(time.RFC3339),
				}}
				c.Devices = []config.Device{
					{MAC: "AA:BB:CC:11:22:33", Name: "Lenas iPhone", GroupIDs: []string{"kids"}},
					{MAC: "00:11:22:33:44:99", Name: "Self", GroupIDs: []string{"kids"}, LastIP: "127.0.0.1"},
				}
				return nil
			})

			mgr := New(store)
			var synced []HostMapping
			mgr.SetOnSynced(func(hm []HostMapping) { synced = hm })

			st, err := mgr.SyncNow(context.Background())
			if err != nil {
				t.Fatalf("SyncNow failed: %v", err)
			}
			if st.HostCount != 3 || st.ActiveCount != 2 || st.GuestCount != 1 {
				t.Fatalf("unexpected counts: %+v", st)
			}
			if len(synced) < 2 {
				t.Fatalf("expected OnSynced mappings, got %d", len(synced))
			}

			// Verify A record DNS resolution.
			req := new(dns.Msg)
			req.SetQuestion("lenas-iphone.fritz.box.", dns.TypeA)
			resp, _, _, ok := mgr.ResolveDNS(req, req.Question[0], "lenas-iphone.fritz.box")
			if !ok || len(resp.Answer) != 1 {
				t.Fatalf("expected A record resolution, ok=%v resp=%v", ok, resp)
			}
			if got := resp.Answer[0].(*dns.A).A.String(); got != "192.168.178.42" {
				t.Fatalf("unexpected A record IP: %s", got)
			}

			// Verify PTR resolution.
			ptrReq := new(dns.Msg)
			ptrReq.SetQuestion("42.178.168.192.in-addr.arpa.", dns.TypePTR)
			ptrResp, _, _, ptrOK := mgr.ResolveDNS(ptrReq, ptrReq.Question[0], "42.178.168.192.in-addr.arpa")
			if !ptrOK || len(ptrResp.Answer) != 1 {
				t.Fatalf("expected PTR resolution, ok=%v", ptrOK)
			}
			if got := ptrResp.Answer[0].(*dns.PTR).Ptr; got != "lenas-iphone.fritz.box." {
				t.Fatalf("unexpected PTR target: %s", got)
			}

			// Hard timeout must have blocked 192.168.178.42 and skipped loopback 127.0.0.1.
			mu.Lock()
			if len(*calls) != 1 || (*calls)[0].IP != "192.168.178.42" || (*calls)[0].Disallow != "1" {
				mu.Unlock()
				t.Fatalf("expected single WAN block for 192.168.178.42, got %+v", *calls)
			}
			mu.Unlock()

			// Clear timeout -> must unblock 192.168.178.42 automatically.
			_ = store.Update(func(c *config.Config) error {
				c.Groups[0].TimeoutUntil = ""
				return nil
			})
			if err := mgr.SyncHardTimeouts(context.Background()); err != nil {
				t.Fatalf("SyncHardTimeouts unblock failed: %v", err)
			}
			mu.Lock()
			defer mu.Unlock()
			if len(*calls) != 2 || (*calls)[1].IP != "192.168.178.42" || (*calls)[1].Disallow != "0" {
				t.Fatalf("expected WAN unblock for 192.168.178.42, got %+v", *calls)
			}
		})
	}
	_ = fmt.Sprintf // keep fmt available if needed
}
