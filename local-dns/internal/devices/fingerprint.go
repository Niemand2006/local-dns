package devices

import (
	"strings"

	"local-dns/internal/config"
)

type fingerprintRule struct {
	label    string
	priority int
	suffixes []string
}

// fingerprintRules maps characteristic DNS domain suffixes to likely device classes/ecosystems.
// Higher priority rules win when a device queries both generic (e.g. google/cloudflare) and specific domains.
var fingerprintRules = []fingerprintRule{
	{label: "PlayStation", priority: 100, suffixes: []string{"playstation.net", "playstation.com", "sonyentertainmentnetwork.com"}},
	{label: "Xbox Konsole", priority: 100, suffixes: []string{"xboxlive.com", "xbox.com"}},
	{label: "Nintendo Switch", priority: 100, suffixes: []string{"nintendo.net", "nintendo.com", "nintendowifi.net"}},
	{label: "Sonos Lautsprecher", priority: 95, suffixes: []string{"sonos.com"}},
	{label: "Philips Hue", priority: 95, suffixes: []string{"meethue.com", "philips-hue.com"}},
	{label: "Shelly Smart-Home", priority: 95, suffixes: []string{"shelly.cloud"}},
	{label: "Roborock / Saugroboter", priority: 95, suffixes: []string{"roborock.com"}},
	{label: "Tuya / SmartLife IoT", priority: 92, suffixes: []string{"tuyaeu.com", "tuyaus.com", "tuyacn.com", "tuyain.com", "smartlife.me"}},
	{label: "LG Smart-TV", priority: 92, suffixes: []string{"lgsmartad.com", "lgtvsdp.com", "lge.com"}},
	{label: "Samsung TV / Gerät", priority: 90, suffixes: []string{"samsungcloud.com", "samsungcloudplatform.com", "samsungqbe.com", "samsungacr.com", "samsungelectronics.com"}},
	{label: "Reolink Kamera", priority: 92, suffixes: []string{"reolink.com"}},
	{label: "Ring / Blink Kamera", priority: 92, suffixes: []string{"ring.com", "blinkforhome.com"}},
	{label: "Eufy / Anker IoT", priority: 92, suffixes: []string{"eufylife.com"}},
	{label: "Synology NAS", priority: 90, suffixes: []string{"synology.com", "quickconnect.to"}},
	{label: "QNAP NAS", priority: 90, suffixes: []string{"myqnapcloud.com", "qnap.com"}},
	{label: "Proxmox Server", priority: 90, suffixes: []string{"proxmox.com"}},
	{label: "Home Assistant", priority: 90, suffixes: []string{"home-assistant.io", "nabucasa.com"}},
	{label: "HP Drucker", priority: 88, suffixes: []string{"hpeprint.com", "hpconnected.com", "hpsmart.com"}},
	{label: "Brother Drucker", priority: 88, suffixes: []string{"brother.com"}},
	{label: "Epson Drucker", priority: 88, suffixes: []string{"epson.net", "epsonconnect.com"}},
	{label: "Amazon Echo / FireTV", priority: 85, suffixes: []string{"alexa.amazon.com", "firetvcaptiveportal.com", "device-metrics-us.amazon.com", "a2z.com"}},
	{label: "Apple (iPhone/iPad/Mac)", priority: 80, suffixes: []string{"icloud.com", "push.apple.com", "ess.apple.com", "gspe1-ssl.ls.apple.com", "mask.icloud.com", "mzstatic.com", "apple.com"}},
	{label: "Xiaomi / MIUI Gerät", priority: 78, suffixes: []string{"miui.com", "xiaomi.com", "mi.com"}},
	{label: "Huawei Gerät", priority: 78, suffixes: []string{"hicloud.com", "huawei.com"}},
	{label: "Windows PC", priority: 70, suffixes: []string{"msftconnecttest.com", "msftncsi.com", "windowsupdate.com", "update.microsoft.com", "telemetry.microsoft.com"}},
	{label: "Android / Google Gerät", priority: 60, suffixes: []string{"connectivitycheck.gstatic.com", "android.clients.google.com", "mtalk.google.com", "play.googleapis.com"}},
}

// GuessDeviceFromDomains infers a likely device type/ecosystem from a client's recent queried domains.
// Returns the human-readable hint (e.g. "Apple (iPhone/iPad/Mac)") and the matched indicator domain.
func GuessDeviceFromDomains(domains []string) (hint string, indicator string) {
	if len(domains) == 0 {
		return "", ""
	}
	bestPrio := -1
	for _, raw := range domains {
		dom := config.NormalizeDomain(raw)
		if dom == "" {
			continue
		}
		for _, rule := range fingerprintRules {
			if rule.priority <= bestPrio {
				continue
			}
			for _, suf := range rule.suffixes {
				if dom == suf || strings.HasSuffix(dom, "."+suf) {
					bestPrio = rule.priority
					hint = rule.label
					indicator = dom
					break
				}
			}
		}
	}
	return hint, indicator
}
