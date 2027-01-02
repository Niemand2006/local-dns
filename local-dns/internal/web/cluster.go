package web

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"local-dns/internal/cluster"
	"local-dns/internal/config"
)

// SetCluster attaches the Multi-Site Cluster Manager and registers post-sync subsystem reload hooks.
func (s *Server) SetCluster(cm *cluster.Manager) {
	s.cluster = cm
	if cm == nil {
		return
	}
	cm.SetOnApplied(func(rep cluster.ApplyReport) {
		if rep.BlocklistsChanged && s.blocklist != nil {
			s.blocklist.Rebuild()
			// Download any newly enabled blocklist that is not cached locally yet.
			cfg := s.store.Snapshot()
			var missing []string
			for _, bl := range cfg.Blocklists {
				if bl.Enabled && bl.LastUpdated == "" {
					missing = append(missing, bl.ID)
				}
			}
			if len(missing) > 0 {
				go func(ids []string) {
					for _, id := range ids {
						_, _ = s.blocklist.RefreshList(context.Background(), id)
					}
				}(missing)
			}
		}
		if rep.GroupsChanged && s.devices != nil {
			s.devices.Rebuild()
		}
		if s.proxy != nil {
			s.proxy.Rebuild()
			if rep.IPFirewallChanged && s.proxy.Blocker() != nil {
				s.proxy.Blocker().Rebuild()
			}
			if rep.GeoIPChanged && s.proxy.GeoIP() != nil {
				go func() {
					_ = s.proxy.GeoIP().Refresh(context.Background())
				}()
			}
		}
		if s.dns != nil {
			s.dns.ClearCache()
			if rep.RemoteDNSChanged || rep.CertUpdated {
				_ = s.ApplyDoT()
			}
		}
	})
	s.bindClusterUpdateTrigger()
}

// --- Cluster-to-Cluster HMAC-Authenticated Endpoints (Primary <-> Secondary across subnets) ---

func (s *Server) handleClusterSyncPull(w http.ResponseWriter, r *http.Request) {
	if s.cluster == nil {
		writeError(w, http.StatusServiceUnavailable, "Cluster-Manager nicht initialisiert")
		return
	}
	s.cluster.HandlePrimarySync(w, r)
}

func (s *Server) handleClusterSyncPush(w http.ResponseWriter, r *http.Request) {
	if s.cluster == nil {
		writeError(w, http.StatusServiceUnavailable, "Cluster-Manager nicht initialisiert")
		return
	}
	s.cluster.HandleSecondaryPush(w, r)
}

func (s *Server) handleClusterRemoteUpdate(w http.ResponseWriter, r *http.Request) {
	if s.cluster == nil {
		writeError(w, http.StatusServiceUnavailable, "Cluster-Manager nicht initialisiert")
		return
	}
	s.cluster.HandleSecondaryUpdate(w, r)
}

// --- Admin UI Cluster Management API ---

func (s *Server) handleGetCluster(w http.ResponseWriter, r *http.Request) {
	cfg := s.store.Snapshot()
	safeCluster := cfg.Cluster
	hasSecret := safeCluster.SharedSecret != ""
	hasFailoverToken := safeCluster.Failover.Token != ""
	safeCluster.SharedSecret = ""
	safeCluster.Failover.Token = ""

	var st cluster.StatusSnapshot
	if s.cluster != nil {
		st = s.cluster.Status()
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"config":             safeCluster,
		"has_secret":         hasSecret,
		"has_failover_token": hasFailoverToken,
		"status":             st,
		"suggested_url":      s.determineSetupBaseURL(r, cfg),
	})
}

func (s *Server) handleUpdateCluster(w http.ResponseWriter, r *http.Request) {
	var body struct {
		config.ClusterConfig
		ClearSecret        bool `json:"clear_secret,omitempty"`
		ClearFailoverToken bool `json:"clear_failover_token,omitempty"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	prev := s.store.Snapshot().Cluster
	cand := body.ClusterConfig
	if cand.NodeID == "" {
		cand.NodeID = prev.NodeID
	}
	if cand.SharedSecret == "" && !body.ClearSecret {
		cand.SharedSecret = prev.SharedSecret
	}
	if cand.Failover.Token == "" && !body.ClearFailoverToken {
		cand.Failover.Token = prev.Failover.Token
	}
	// Preserve existing push peers if omitted in settings update
	if body.Peers == nil {
		cand.Peers = prev.Peers
	}

	if err := config.ValidateClusterConfig(&cand); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if cand.Role != config.ClusterRoleStandalone {
		if !s.requireFeature(w, "cluster_sync", "Multi-Site-Cluster") {
			return
		}
	}

	if err := s.store.Update(func(c *config.Config) error {
		c.Cluster = cand
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if s.cluster != nil && (prev.Scopes != cand.Scopes || prev.PrimaryURL != cand.PrimaryURL || prev.Role != cand.Role) {
		s.cluster.ResetAppliedRevision()
	}

	s.handleGetCluster(w, r)
}

func (s *Server) handleGenerateClusterSecret(w http.ResponseWriter, r *http.Request) {
	secret, err := config.GenerateClusterSecret()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Cluster-Key konnte nicht erzeugt werden")
		return
	}
	if err := s.store.Update(func(c *config.Config) error {
		c.Cluster.SharedSecret = secret
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"shared_secret": secret,
		"has_secret":    true,
	})
}

func (s *Server) handleClusterSyncNow(w http.ResponseWriter, r *http.Request) {
	if s.cluster == nil {
		writeError(w, http.StatusInternalServerError, "Cluster-Manager nicht initialisiert")
		return
	}
	role := s.store.Snapshot().Cluster.Role
	switch role {
	case config.ClusterRoleSecondary:
		s.cluster.ResetAppliedRevision()
		rep, err := s.cluster.PullNow(r.Context())
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{
				"error":  err.Error(),
				"status": s.cluster.Status(),
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"mode":   "pull",
			"report": rep,
			"status": s.cluster.Status(),
		})
	case config.ClusterRolePrimary:
		results := s.cluster.PushAllNow(r.Context())
		writeJSON(w, http.StatusOK, map[string]any{
			"mode":    "push",
			"results": results,
			"status":  s.cluster.Status(),
		})
	default:
		writeError(w, http.StatusBadRequest, "Cluster-Synchronisation ist im Standalone-Modus deaktiviert")
	}
}

func (s *Server) handleClusterUpdatePeers(w http.ResponseWriter, r *http.Request) {
	if s.cluster == nil {
		writeError(w, http.StatusInternalServerError, "Cluster-Manager nicht initialisiert")
		return
	}
	if s.store.Snapshot().Cluster.Role != config.ClusterRolePrimary {
		writeError(w, http.StatusBadRequest, "Cluster-Update-Kaskade ist nur auf dem Primary-Node verfügbar")
		return
	}
	var body struct {
		Version string `json:"version,omitempty"`
	}
	_ = decodeJSON(w, r, &body)
	targetVer := strings.TrimSpace(body.Version)
	if targetVer == "" && s.updater != nil {
		st := s.updater.Status()
		if st.LatestVersion != "" {
			targetVer = st.LatestVersion
		}
	}
	results := s.cluster.TriggerPeerUpdates(r.Context(), targetVer)
	writeJSON(w, http.StatusOK, map[string]any{
		"target_version": targetVer,
		"results":        results,
		"status":         s.cluster.Status(),
	})
}

func (s *Server) handleTriggerClusterFailover(w http.ResponseWriter, r *http.Request) {
	if s.cluster == nil {
		writeError(w, http.StatusInternalServerError, "Cluster-Manager nicht initialisiert")
		return
	}
	rec, err := s.cluster.TriggerFailover(r.Context(), "Manuell ausgelöst")
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"error":  err.Error(),
			"record": rec,
			"status": s.cluster.Status(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"record": rec,
		"status": s.cluster.Status(),
	})
}

func (s *Server) handleClusterReconcileMultiIP(w http.ResponseWriter, r *http.Request) {
	if s.cluster == nil {
		writeError(w, http.StatusInternalServerError, "Cluster-Manager nicht initialisiert")
		return
	}
	rec, err := s.cluster.ReconcileMultiIP(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"error":  err.Error(),
			"record": rec,
			"status": s.cluster.Status(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"record": rec,
		"status": s.cluster.Status(),
	})
}

func (s *Server) handleUpsertClusterPeer(w http.ResponseWriter, r *http.Request) {
	var body config.ClusterPeerConfig
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	body.URL = strings.TrimRight(strings.TrimSpace(body.URL), "/")
	if body.Name == "" {
		writeError(w, http.StatusBadRequest, "Name des Standort-Nodes darf nicht leer sein")
		return
	}
	u, err := url.ParseRequestURI(body.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		writeError(w, http.StatusBadRequest, "Bitte eine gültige HTTP(S)-URL angeben (z. B. https://site-b.meinedomain.de oder http://192.168.10.2:8080)")
		return
	}

	if err := s.store.Update(func(c *config.Config) error {
		if body.ID != "" {
			for i := range c.Cluster.Peers {
				if c.Cluster.Peers[i].ID == body.ID {
					c.Cluster.Peers[i] = body
					return nil
				}
			}
		}
		body.ID = makeUniqueClusterPeerID(body.Name, c.Cluster.Peers)
		c.Cluster.Peers = append(c.Cluster.Peers, body)
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	s.handleGetCluster(w, r)
}

func (s *Server) handleDeleteClusterPeer(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if err := s.store.Update(func(c *config.Config) error {
		next := make([]config.ClusterPeerConfig, 0, len(c.Cluster.Peers))
		for _, p := range c.Cluster.Peers {
			if p.ID != id {
				next = append(next, p)
			}
		}
		c.Cluster.Peers = next
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.handleGetCluster(w, r)
}

func (s *Server) handleDeleteClusterNode(w http.ResponseWriter, r *http.Request) {
	if s.cluster == nil {
		writeError(w, http.StatusInternalServerError, "Cluster-Manager nicht initialisiert")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "Node-ID fehlt")
		return
	}
	if !s.cluster.RemoveNode(id) {
		writeError(w, http.StatusNotFound, "Standort-Node nicht gefunden")
		return
	}
	s.handleGetCluster(w, r)
}

func makeUniqueClusterPeerID(name string, existing []config.ClusterPeerConfig) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.ToLower(name) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
	}
	base := strings.Trim(b.String(), "-")
	if base == "" {
		base = "peer"
	}
	used := make(map[string]struct{}, len(existing))
	for _, p := range existing {
		used[p.ID] = struct{}{}
	}
	if _, ok := used[base]; !ok {
		return base
	}
	for i := 2; ; i++ {
		cand := fmt.Sprintf("%s-%d", base, i)
		if _, ok := used[cand]; !ok {
			return cand
		}
	}
}
