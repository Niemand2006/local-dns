package devices

import (
	"bufio"
	"bytes"
	"context"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"local-dns/internal/config"
)

// readARPTable collects IP -> normalized MAC mappings from the host's ARP/neighbor cache
// as well as local network interfaces (so requests from the host's own LAN IPs resolve too).
func readARPTable(ctx context.Context) map[string]string {
	result := make(map[string]string, 64)

	// 1. Include local interface IP -> MAC mappings.
	if ifaces, err := net.Interfaces(); err == nil {
		for _, iface := range ifaces {
			if len(iface.HardwareAddr) != 6 {
				continue
			}
			mac := strings.ToLower(iface.HardwareAddr.String())
			if isZeroOrBroadcastMAC(mac) {
				continue
			}
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, a := range addrs {
				var ip net.IP
				switch v := a.(type) {
				case *net.IPNet:
					ip = v.IP
				case *net.IPAddr:
					ip = v.IP
				}
				if ip == nil || ip.IsLoopback() {
					continue
				}
				result[ip.String()] = mac
			}
		}
	}

	// 2. Read OS ARP / neighbor table.
	var osEntries map[string]string
	switch runtime.GOOS {
	case "windows":
		osEntries = readWindowsARP(ctx)
	case "linux":
		osEntries = readLinuxARP(ctx)
	case "darwin":
		osEntries = readDarwinARP(ctx)
	default:
		osEntries = readDarwinARP(ctx)
	}

	for ip, mac := range osEntries {
		result[ip] = mac
	}
	return result
}

func readWindowsARP(ctx context.Context) map[string]string {
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, "arp", "-a").Output()
	if err != nil {
		return nil
	}
	return parseWindowsARP(string(out))
}

func readLinuxARP(ctx context.Context) map[string]string {
	result := make(map[string]string)
	if data, err := os.ReadFile("/proc/net/arp"); err == nil {
		for ip, mac := range parseProcNetARP(string(data)) {
			result[ip] = mac
		}
	}
	// Supplement with `ip neigh` (also covers IPv6 NDP neighbors).
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(cctx, "ip", "neigh", "show").Output(); err == nil {
		for ip, mac := range parseIPNeigh(string(out)) {
			result[ip] = mac
		}
	}
	return result
}

func readDarwinARP(ctx context.Context) map[string]string {
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, "arp", "-an").Output()
	if err != nil {
		return nil
	}
	return parseDarwinARP(string(out))
}

// parseWindowsARP parses output of Windows `arp -a` (works regardless of German/English locale).
// Example line: "  192.168.1.42          aa-bb-cc-dd-ee-ff     dynamisch"
func parseWindowsARP(output string) map[string]string {
	res := make(map[string]string)
	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 {
			continue
		}
		ip := net.ParseIP(fields[0])
		if ip == nil || ip.IsMulticast() || ip.IsUnspecified() {
			continue
		}
		mac, err := config.NormalizeMAC(fields[1])
		if err != nil || isZeroOrBroadcastMAC(mac) {
			continue
		}
		res[ip.String()] = mac
	}
	return res
}

// parseProcNetARP parses Linux /proc/net/arp.
func parseProcNetARP(output string) map[string]string {
	res := make(map[string]string)
	scanner := bufio.NewScanner(strings.NewReader(output))
	first := true
	for scanner.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(scanner.Text())
		if len(fields) < 4 {
			continue
		}
		ip := net.ParseIP(fields[0])
		if ip == nil {
			continue
		}
		mac, err := config.NormalizeMAC(fields[3])
		if err != nil || isZeroOrBroadcastMAC(mac) {
			continue
		}
		res[ip.String()] = mac
	}
	return res
}

// parseIPNeigh parses Linux `ip neigh show` output.
// Example: "192.168.1.42 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE"
func parseIPNeigh(output string) map[string]string {
	res := make(map[string]string)
	scanner := bufio.NewScanner(bytes.NewBufferString(output))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 5 {
			continue
		}
		ip := net.ParseIP(fields[0])
		if ip == nil {
			continue
		}
		for i := 1; i < len(fields)-1; i++ {
			if fields[i] == "lladdr" {
				mac, err := config.NormalizeMAC(fields[i+1])
				if err == nil && !isZeroOrBroadcastMAC(mac) {
					res[ip.String()] = mac
				}
				break
			}
		}
	}
	return res
}

// parseDarwinARP parses macOS/BSD `arp -an` output.
// Example: "? (192.168.1.42) at aa:bb:cc:dd:ee:ff on en0 ifscope [ethernet]"
func parseDarwinARP(output string) map[string]string {
	res := make(map[string]string)
	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() {
		line := scanner.Text()
		open := strings.IndexByte(line, '(')
		closeIdx := strings.IndexByte(line, ')')
		if open < 0 || closeIdx <= open+1 {
			continue
		}
		ip := net.ParseIP(line[open+1 : closeIdx])
		if ip == nil {
			continue
		}
		fields := strings.Fields(line[closeIdx+1:])
		for i := 0; i < len(fields)-1; i++ {
			if fields[i] == "at" {
				// macOS may omit leading zeros in octets like "a:b:cc:dd:ee:ff".
				mac, err := parseRelaxedMAC(fields[i+1])
				if err == nil && !isZeroOrBroadcastMAC(mac) {
					res[ip.String()] = mac
				}
				break
			}
		}
	}
	return res
}

func parseRelaxedMAC(raw string) (string, error) {
	if mac, err := config.NormalizeMAC(raw); err == nil {
		return mac, nil
	}
	parts := strings.Split(strings.TrimSpace(raw), ":")
	if len(parts) == 6 {
		for i, p := range parts {
			if len(p) == 1 {
				parts[i] = "0" + p
			}
		}
		return config.NormalizeMAC(strings.Join(parts, ":"))
	}
	return config.NormalizeMAC(raw)
}

func isZeroOrBroadcastMAC(mac string) bool {
	return mac == "" || mac == "00:00:00:00:00:00" || mac == "ff:ff:ff:ff:ff:ff"
}
