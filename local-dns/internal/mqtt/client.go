// Package mqtt provides a lightweight, zero-dependency MQTT 3.1.1 client
// tailored for Home Assistant Auto-Discovery, live LocalDNS metrics, and remote pause/resume control.
package mqtt

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"local-dns/internal/config"
)

// StatsSnapshot holds the metrics published to Home Assistant via MQTT.
type StatsSnapshot struct {
	TotalQueries  int64   `json:"total_queries"`
	BlockedTotal  int64   `json:"blocked_total"`
	BlockRatePct  float64 `json:"block_rate_pct"`
	ActiveClients int     `json:"active_clients"`
	CacheHitPct   float64 `json:"cache_hit_pct"`
	CertDaysLeft  int     `json:"cert_days_left"`
	BlockingOn    bool    `json:"blocking_on"`
	Paused        bool    `json:"paused"`
}

// Manager maintains the background MQTT connection and Home Assistant discovery lifecycle.
type Manager struct {
	store      *config.Store
	statsFn    func() StatsSnapshot
	setPauseFn func(on bool) error

	mu     sync.Mutex
	wakeCh chan struct{}
}

// New creates a new MQTT manager for Home Assistant integration.
func New(store *config.Store, statsFn func() StatsSnapshot, setPauseFn func(on bool) error) *Manager {
	return &Manager{
		store:      store,
		statsFn:    statsFn,
		setPauseFn: setPauseFn,
		wakeCh:     make(chan struct{}, 1),
	}
}

// NotifyConfigChanged wakes the MQTT manager loop to reconnect with updated settings.
func (m *Manager) NotifyConfigChanged() {
	select {
	case m.wakeCh <- struct{}{}:
	default:
	}
}

// Start runs the MQTT loop in the background until ctx is cancelled.
func (m *Manager) Start(ctx context.Context) {
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			default:
			}
			cfg := m.store.Snapshot().MQTT
			if !cfg.Enabled || strings.TrimSpace(cfg.Broker) == "" {
				select {
				case <-ctx.Done():
					return
				case <-m.wakeCh:
				case <-time.After(15 * time.Second):
				}
				continue
			}

			if err := m.runSession(ctx, cfg); err != nil && ctx.Err() == nil {
				log.Printf("[mqtt] Verbindung getrennt: %v (erneuter Versuch in 15s)", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-m.wakeCh:
			case <-time.After(15 * time.Second):
			}
		}
	}()
}

// TestConnection verifies broker reachability and credentials without starting a loop.
func TestConnection(ctx context.Context, cfg config.MQTTConfig) error {
	c, err := dialMQTT(ctx, cfg)
	if err != nil {
		return err
	}
	defer c.close()
	return nil
}

func (m *Manager) runSession(ctx context.Context, cfg config.MQTTConfig) error {
	c, err := dialMQTT(ctx, cfg)
	if err != nil {
		return err
	}
	defer c.close()

	base := strings.Trim(cfg.BaseTopic, "/")
	if base == "" {
		base = "localdns"
	}
	prefix := strings.Trim(cfg.DiscoveryPrefix, "/")
	if prefix == "" {
		prefix = "homeassistant"
	}
	interval := time.Duration(cfg.PublishIntervalSec) * time.Second
	if interval < 5*time.Second {
		interval = 30 * time.Second
	}

	// Publish Home Assistant discovery configs & availability
	publishDiscovery(c, prefix, base)
	_ = c.publish(base+"/status", "online", true)

	// Subscribe to pause/resume command topic & 15-minute pause button
	cmdTopic := base + "/blocking/set"
	pause15Topic := base + "/blocking/pause15"
	_ = c.subscribe(1, cmdTopic)
	_ = c.subscribe(2, pause15Topic)

	// Start reader goroutine for incoming PUBLISH / PINGRESP
	errCh := make(chan error, 1)
	go func() {
		for {
			pktType, payload, rerr := readPacket(c.br)
			if rerr != nil {
				errCh <- rerr
				return
			}
			if pktType == 3 { // PUBLISH
				topic, msg, ok := parsePublish(payload)
				if ok && topic == pause15Topic && m.store != nil {
					until := time.Now().UTC().Add(15 * time.Minute).Format(time.RFC3339)
					_ = m.store.Update(func(cfg *config.Config) error {
						cfg.BlockingEnabled = true
						cfg.PauseUntil = until
						return nil
					})
					if m.statsFn != nil {
						publishStats(c, base, m.statsFn())
					}
					continue
				}
				if ok && topic == cmdTopic && m.setPauseFn != nil {
					v := strings.ToUpper(strings.TrimSpace(msg))
					switch v {
					case "ON", "TRUE", "1", "ENABLE", "RESUME":
						_ = m.setPauseFn(true)
					case "OFF", "FALSE", "0", "DISABLE", "PAUSE":
						_ = m.setPauseFn(false)
					}
					if m.statsFn != nil {
						publishStats(c, base, m.statsFn())
					}
				}
			}
		}
	}()

	if m.statsFn != nil {
		publishStats(c, base, m.statsFn())
	}

	pubTicker := time.NewTicker(interval)
	pingTicker := time.NewTicker(25 * time.Second)
	defer pubTicker.Stop()
	defer pingTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			_ = c.publish(base+"/status", "offline", true)
			_ = c.writeRaw([]byte{0xE0, 0x00}) // DISCONNECT
			return ctx.Err()
		case <-m.wakeCh:
			_ = c.publish(base+"/status", "offline", true)
			return nil
		case rerr := <-errCh:
			return rerr
		case <-pingTicker.C:
			if err := c.writeRaw([]byte{0xC0, 0x00}); err != nil { // PINGREQ
				return err
			}
		case <-pubTicker.C:
			if m.statsFn != nil {
				publishStats(c, base, m.statsFn())
			}
		}
	}
}

func publishDiscovery(c *mqttConn, prefix, base string) {
	dev := map[string]any{
		"identifiers":  []string{"localdns_" + base},
		"name":         "LocalDNS",
		"manufacturer": "LocalDNS",
		"model":        "LocalDNS Server",
	}
	stateTopic := base + "/state"
	availTopic := base + "/status"

	sensors := []struct {
		id, name, tmpl, unit, icon string
	}{
		{"total_queries", "DNS Queries Total", "{{ value_json.total_queries }}", "queries", "mdi:dns"},
		{"blocked_total", "DNS Blocked Total", "{{ value_json.blocked_total }}", "queries", "mdi:shield-check"},
		{"block_rate", "DNS Block Rate", "{{ value_json.block_rate_pct }}", "%", "mdi:percent"},
		{"active_clients", "DNS Active Clients", "{{ value_json.active_clients }}", "clients", "mdi:devices"},
		{"cache_hit_rate", "DNS Cache Hit Rate", "{{ value_json.cache_hit_pct }}", "%", "mdi:cached"},
		{"cert_days_left", "TLS Cert Days Left", "{{ value_json.cert_days_left }}", "d", "mdi:certificate"},
	}
	for _, s := range sensors {
		payload, _ := json.Marshal(map[string]any{
			"name":                  s.name,
			"unique_id":             "localdns_" + s.id,
			"state_topic":           stateTopic,
			"availability_topic":    availTopic,
			"value_template":        s.tmpl,
			"unit_of_measurement":   s.unit,
			"icon":                  s.icon,
			"device":                dev,
		})
		_ = c.publish(fmt.Sprintf("%s/sensor/localdns/%s/config", prefix, s.id), string(payload), true)
	}

	swPayload, _ := json.Marshal(map[string]any{
		"name":               "Ad Blocking",
		"unique_id":          "localdns_blocking",
		"state_topic":        base + "/blocking/state",
		"command_topic":      base + "/blocking/set",
		"availability_topic": availTopic,
		"payload_on":         "ON",
		"payload_off":        "OFF",
		"icon":               "mdi:shield-lock",
		"device":             dev,
	})
	_ = c.publish(fmt.Sprintf("%s/switch/localdns/blocking/config", prefix), string(swPayload), true)

	btnPayload, _ := json.Marshal(map[string]any{
		"name":               "Ad Blocking 15 Min pausieren",
		"unique_id":          "localdns_pause_15m",
		"command_topic":      base + "/blocking/pause15",
		"availability_topic": availTopic,
		"payload_press":      "PRESS",
		"icon":               "mdi:timer-pause",
		"device":             dev,
	})
	_ = c.publish(fmt.Sprintf("%s/button/localdns/pause_15m/config", prefix), string(btnPayload), true)
	pausedPayload, _ := json.Marshal(map[string]any{
		"name":               "Ad Blocking Pausiert",
		"unique_id":          "localdns_paused",
		"state_topic":        stateTopic,
		"availability_topic": availTopic,
		"value_template":     "{{ value_json.paused }}",
		"icon":               "mdi:pause-circle-outline",
		"device":             dev,
	})
	_ = c.publish(fmt.Sprintf("%s/sensor/localdns/paused/config", prefix), string(pausedPayload), true)
}

func publishStats(c *mqttConn, base string, s StatsSnapshot) {
	raw, _ := json.Marshal(s)
	_ = c.publish(base+"/state", string(raw), true)
	state := "OFF"
	if s.BlockingOn && !s.Paused {
		state = "ON"
	}
	_ = c.publish(base+"/blocking/state", state, true)
}

// --- Minimal MQTT 3.1.1 wire protocol ---

type mqttConn struct {
	conn net.Conn
	br   *bufio.Reader
	mu   sync.Mutex
}

func dialMQTT(ctx context.Context, cfg config.MQTTConfig) (*mqttConn, error) {
	rawURL := strings.TrimSpace(cfg.Broker)
	if !strings.Contains(rawURL, "://") {
		rawURL = "tcp://" + rawURL
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("MQTT-Broker-URL ungültig: %w", err)
	}
	host := u.Hostname()
	port := u.Port()
	useTLS := u.Scheme == "tls" || u.Scheme == "mqtts"
	if port == "" {
		if useTLS {
			port = "8883"
		} else {
			port = "1883"
		}
	}
	addr := net.JoinHostPort(host, port)
	dialer := &net.Dialer{Timeout: 8 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("MQTT Broker %s nicht erreichbar: %w", addr, err)
	}
	if useTLS {
		tconn := tls.Client(conn, &tls.Config{
			ServerName:         host,
			InsecureSkipVerify: cfg.InsecureSkipVerify, //nolint:gosec // explicit opt-in
			MinVersion:         tls.VersionTLS12,
		})
		if err := tconn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("MQTT TLS-Handshake fehlgeschlagen: %w", err)
		}
		conn = tconn
	}

	mc := &mqttConn{conn: conn, br: bufio.NewReader(conn)}
	if err := mc.sendConnect(cfg); err != nil {
		mc.close()
		return nil, err
	}
	return mc, nil
}

func (c *mqttConn) close() {
	_ = c.conn.Close()
}

func (c *mqttConn) writeRaw(b []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	_ = c.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := c.conn.Write(b)
	return err
}

func encodeString(s string) []byte {
	b := make([]byte, 2+len(s))
	binary.BigEndian.PutUint16(b[:2], uint16(len(s)))
	copy(b[2:], s)
	return b
}

func encodeRemainingLength(n int) []byte {
	var out []byte
	for {
		d := byte(n % 128)
		n /= 128
		if n > 0 {
			d |= 0x80
		}
		out = append(out, d)
		if n == 0 {
			break
		}
	}
	return out
}

func (c *mqttConn) sendConnect(cfg config.MQTTConfig) error {
	clientID := strings.TrimSpace(cfg.ClientID)
	if clientID == "" {
		clientID = "localdns"
	}
	var payload []byte
	payload = append(payload, encodeString(clientID)...)
	flags := byte(0x02) // Clean Session
	if cfg.Username != "" {
		flags |= 0x80
		payload = append(payload, encodeString(cfg.Username)...)
	}
	if cfg.Password != "" {
		flags |= 0x40
		payload = append(payload, encodeString(cfg.Password)...)
	}

	var varHeader []byte
	varHeader = append(varHeader, encodeString("MQTT")...)
	varHeader = append(varHeader, 0x04) // Protocol Level 3.1.1
	varHeader = append(varHeader, flags)
	varHeader = append(varHeader, 0x00, 0x3C) // Keep Alive = 60s

	body := append(varHeader, payload...)
	pkt := append([]byte{0x10}, encodeRemainingLength(len(body))...)
	pkt = append(pkt, body...)

	if err := c.writeRaw(pkt); err != nil {
		return err
	}
	_ = c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	pktType, resp, err := readPacket(c.br)
	_ = c.conn.SetReadDeadline(time.Time{})
	if err != nil {
		return fmt.Errorf("MQTT CONNACK fehlgeschlagen: %w", err)
	}
	if pktType != 2 || len(resp) < 2 {
		return errors.New("ungültige MQTT CONNACK-Antwort")
	}
	if resp[1] != 0 {
		return fmt.Errorf("MQTT Verbindung abgelehnt (Code %d)", resp[1])
	}
	return nil
}

func (c *mqttConn) publish(topic, msg string, retain bool) error {
	hdr := byte(0x30)
	if retain {
		hdr |= 0x01
	}
	body := append(encodeString(topic), []byte(msg)...)
	pkt := append([]byte{hdr}, encodeRemainingLength(len(body))...)
	pkt = append(pkt, body...)
	return c.writeRaw(pkt)
}

func (c *mqttConn) subscribe(packetID uint16, topic string) error {
	var body []byte
	idBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(idBuf, packetID)
	body = append(body, idBuf...)
	body = append(body, encodeString(topic)...)
	body = append(body, 0x00) // QoS 0
	pkt := append([]byte{0x82}, encodeRemainingLength(len(body))...)
	pkt = append(pkt, body...)
	return c.writeRaw(pkt)
}

func readPacket(br *bufio.Reader) (byte, []byte, error) {
	hdr, err := br.ReadByte()
	if err != nil {
		return 0, nil, err
	}
	mult := 1
	length := 0
	for {
		b, err := br.ReadByte()
		if err != nil {
			return 0, nil, err
		}
		length += int(b&0x7F) * mult
		if b&0x80 == 0 {
			break
		}
		mult *= 128
		if mult > 128*128*128 {
			return 0, nil, errors.New("MQTT Paket zu groß")
		}
	}
	payload := make([]byte, length)
	if length > 0 {
		if _, err := io.ReadFull(br, payload); err != nil {
			return 0, nil, err
		}
	}
	return hdr >> 4, payload, nil
}

func parsePublish(payload []byte) (string, string, bool) {
	if len(payload) < 2 {
		return "", "", false
	}
	tLen := int(binary.BigEndian.Uint16(payload[:2]))
	if 2+tLen > len(payload) {
		return "", "", false
	}
	return string(payload[2 : 2+tLen]), string(payload[2+tLen:]), true
}
