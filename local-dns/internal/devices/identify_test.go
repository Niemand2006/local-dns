package devices

import (
	"strings"
	"testing"
)

func TestLookupMACInfo(t *testing.T) {
	cases := []struct {
		name       string
		mac        string
		wantVendor string
		wantRandom bool
	}{
		{
			name:       "MikroTik hardware OUI",
			mac:        "48:A9:8A:11:22:33",
			wantVendor: "MikroTik",
			wantRandom: false,
		},
		{
			name:       "Raspberry Pi OUI",
			mac:        "dc-a6-32-aa-bb-cc",
			wantVendor: "Raspberry Pi",
			wantRandom: false,
		},
		{
			name:       "Docker virtual OUI not treated as random",
			mac:        "02:42:ac:11:00:02",
			wantVendor: "Docker Container",
			wantRandom: false,
		},
		{
			name:       "Proxmox VE virtual OUI not treated as random",
			mac:        "bc:24:11:44:55:66",
			wantVendor: "Proxmox VE",
			wantRandom: false,
		},
		{
			name:       "Randomized LAA Wi-Fi MAC (bit 1 set, unicast)",
			mac:        "d2:11:22:33:44:55",
			wantVendor: "Zufalls-MAC",
			wantRandom: true,
		},
		{
			name:       "Another randomized LAA MAC (0x3e)",
			mac:        "3e:aa:bb:cc:dd:ee",
			wantVendor: "Zufalls-MAC",
			wantRandom: true,
		},
		{
			name:       "Invalid MAC returns empty",
			mac:        "not-a-mac",
			wantVendor: "",
			wantRandom: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			info := LookupMACInfo(tc.mac)
			if info.RandomMAC != tc.wantRandom {
				t.Fatalf("LookupMACInfo(%q).RandomMAC = %v, want %v (vendor=%q)", tc.mac, info.RandomMAC, tc.wantRandom, info.Vendor)
			}
			if tc.wantVendor != "" && !strings.Contains(info.Vendor, tc.wantVendor) {
				t.Fatalf("LookupMACInfo(%q).Vendor = %q, want substring %q", tc.mac, info.Vendor, tc.wantVendor)
			}
			if tc.wantVendor == "" && info.Vendor != "" {
				t.Fatalf("LookupMACInfo(%q).Vendor = %q, want empty", tc.mac, info.Vendor)
			}
		})
	}
}

func TestGuessDeviceFromDomains(t *testing.T) {
	cases := []struct {
		name     string
		domains  []string
		wantHint string
		wantInd  string
	}{
		{
			name:     "PlayStation beats generic Google/Android traffic",
			domains:  []string{"connectivitycheck.gstatic.com", "update.playstation.net", "cdn.google.com"},
			wantHint: "PlayStation",
			wantInd:  "update.playstation.net",
		},
		{
			name:     "Tuya Smart Home IoT",
			domains:  []string{"m2.tuyaeu.com", "pool.ntp.org"},
			wantHint: "Tuya",
			wantInd:  "m2.tuyaeu.com",
		},
		{
			name:     "Shelly Smart Home",
			domains:  []string{"shelly-42-eu.shelly.cloud"},
			wantHint: "Shelly",
			wantInd:  "shelly-42-eu.shelly.cloud",
		},
		{
			name:     "Apple device",
			domains:  []string{"gateway.icloud.com", "init.push.apple.com"},
			wantHint: "Apple",
			wantInd:  "gateway.icloud.com",
		},
		{
			name:     "Samsung Smart TV",
			domains:  []string{"osb-v2.samsungqbe.com", "time.google.com"},
			wantHint: "Samsung",
			wantInd:  "osb-v2.samsungqbe.com",
		},
		{
			name:     "Windows PC",
			domains:  []string{"www.msftconnecttest.com", "ctldl.windowsupdate.com"},
			wantHint: "Windows",
			wantInd:  "www.msftconnecttest.com",
		},
		{
			name:     "Unknown generic domains",
			domains:  []string{"example.com", "wikipedia.org"},
			wantHint: "",
			wantInd:  "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hint, ind := GuessDeviceFromDomains(tc.domains)
			if tc.wantHint == "" {
				if hint != "" || ind != "" {
					t.Fatalf("expected empty hint, got hint=%q ind=%q", hint, ind)
				}
				return
			}
			if !strings.Contains(hint, tc.wantHint) {
				t.Fatalf("GuessDeviceFromDomains(%v) hint = %q, want substring %q (ind=%q)", tc.domains, hint, tc.wantHint, ind)
			}
			if ind != tc.wantInd {
				t.Fatalf("GuessDeviceFromDomains(%v) indicator = %q, want %q", tc.domains, ind, tc.wantInd)
			}
		})
	}
}
