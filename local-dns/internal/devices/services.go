package devices

import (
	"sync"

	"local-dns/internal/config"
)

// Service represents a one-click blockable online service (AdGuard Home style).
type Service struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Category string   `json:"category"`
	Icon     string   `json:"icon,omitempty"`
	Custom   bool     `json:"custom,omitempty"`
	Domains  []string `json:"domains"`
}

var serviceCatalog = []Service{
	{
		ID:       "youtube",
		Name:     "YouTube (komplett)",
		Category: "Streaming",
		Domains: []string{
			"youtube.com", "youtube.de", "youtu.be", "googlevideo.com", "ytimg.com",
			"yt3.ggpht.com", "youtube-nocookie.com", "youtubei.googleapis.com", "youtubekids.com",
		},
	},
	{
		ID:       "youtube_main",
		Name:     "YouTube (nur normal — Kids bleibt frei)",
		Category: "Streaming",
		Domains: []string{
			"youtube.com", "youtube.de", "youtu.be", "youtube-nocookie.com",
			"music.youtube.com", "tv.youtube.com", "gaming.youtube.com",
		},
	},
	{
		ID:       "youtube_kids",
		Name:     "YouTube Kids",
		Category: "Streaming",
		Domains: []string{
			"youtubekids.com", "kids.youtube.com",
		},
	},
	{
		ID:       "tiktok",
		Name:     "TikTok",
		Category: "Social Media",
		Domains: []string{
			"tiktok.com", "tiktokcdn.com", "tiktokcdn-eu.com", "tiktokcdn-us.com",
			"tiktokv.com", "musical.ly", "byteoversea.com", "ibytedtos.com", "ttwstatic.com",
		},
	},
	{
		ID:       "instagram",
		Name:     "Instagram",
		Category: "Social Media",
		Domains: []string{
			"instagram.com", "cdninstagram.com", "ig.me",
		},
	},
	{
		ID:       "facebook",
		Name:     "Facebook",
		Category: "Social Media",
		Domains: []string{
			"facebook.com", "fb.com", "fbcdn.net", "fbsbx.com", "messenger.com", "fb.me",
		},
	},
	{
		ID:       "snapchat",
		Name:     "Snapchat",
		Category: "Social Media",
		Domains: []string{
			"snapchat.com", "sc-cdn.net", "snap-dev.net", "snapkit.co", "snapads.com",
		},
	},
	{
		ID:       "x",
		Name:     "X / Twitter",
		Category: "Social Media",
		Domains: []string{
			"x.com", "twitter.com", "twimg.com", "t.co",
		},
	},
	{
		ID:       "reddit",
		Name:     "Reddit",
		Category: "Social Media",
		Domains: []string{
			"reddit.com", "redd.it", "redditmedia.com", "redditstatic.com", "reddituploads.com",
		},
	},
	{
		ID:       "whatsapp",
		Name:     "WhatsApp",
		Category: "Messenger",
		Domains: []string{
			"whatsapp.com", "whatsapp.net", "wa.me",
		},
	},
	{
		ID:       "telegram",
		Name:     "Telegram",
		Category: "Messenger",
		Domains: []string{
			"telegram.org", "t.me", "telegra.ph", "tdesktop.com", "telegram.me",
		},
	},
	{
		ID:       "discord",
		Name:     "Discord",
		Category: "Messenger",
		Domains: []string{
			"discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media", "discordcdn.com",
		},
	},
	{
		ID:       "netflix",
		Name:     "Netflix",
		Category: "Streaming",
		Domains: []string{
			"netflix.com", "nflxvideo.net", "nflximg.net", "nflxso.net", "nflxext.com",
		},
	},
	{
		ID:       "twitch",
		Name:     "Twitch",
		Category: "Streaming",
		Domains: []string{
			"twitch.tv", "ttvnw.net", "jtvnw.net", "twitchcdn.net",
		},
	},
	{
		ID:       "spotify",
		Name:     "Spotify",
		Category: "Streaming",
		Domains: []string{
			"spotify.com", "scdn.co", "spotifycdn.com", "spoti.fi",
		},
	},
	{
		ID:       "roblox",
		Name:     "Roblox",
		Category: "Gaming",
		Domains: []string{
			"roblox.com", "rbxcdn.com", "robloxlabs.com", "rbx.com",
		},
	},
	{
		ID:       "fortnite",
		Name:     "Epic Games / Fortnite",
		Category: "Gaming",
		Domains: []string{
			"epicgames.com", "fortnite.com", "unrealengine.com", "epicgames.dev",
		},
	},
	{
		ID:       "steam",
		Name:     "Steam",
		Category: "Gaming",
		Domains: []string{
			"steampowered.com", "steamcommunity.com", "steamstatic.com", "steamcontent.com", "steamgames.com",
		},
	},
	{
		ID:       "minecraft",
		Name:     "Minecraft",
		Category: "Gaming",
		Domains: []string{
			"minecraft.net", "mojang.com", "minecraftservices.com",
		},
	},
	{
		ID:       "amazon",
		Name:     "Amazon & Prime Video",
		Category: "Shopping & Streaming",
		Domains: []string{
			"amazon.com", "amazon.de", "primevideo.com", "aiv-cdn.net", "media-amazon.com",
		},
	},
	{
		ID:       "ai",
		Name:     "KI-Chatbots (ChatGPT, Claude, Gemini)",
		Category: "KI",
		Domains: []string{
			"openai.com", "chatgpt.com", "claude.ai", "anthropic.com", "gemini.google.com", "perplexity.ai",
		},
	},
}

var serviceByID = func() map[string]Service {
	m := make(map[string]Service, len(serviceCatalog))
	for _, s := range serviceCatalog {
		m[s.ID] = s
	}
	return m
}()

var (
	customServiceMu      sync.RWMutex
	customServiceCatalog []Service
	customServiceByID    = map[string]Service{}
)

// SetCustomServices updates the active user-defined 1-click services in memory.
// Built-in service IDs can never be shadowed.
func SetCustomServices(raw []config.CustomService) {
	cat := make([]Service, 0, len(raw))
	byID := make(map[string]Service, len(raw))
	for _, cs := range raw {
		if _, isBuiltin := serviceByID[cs.ID]; isBuiltin {
			continue
		}
		if cs.ID == "" || cs.Name == "" || len(cs.Domains) == 0 {
			continue
		}
		svc := Service{
			ID:       cs.ID,
			Name:     cs.Name,
			Category: cs.Category,
			Icon:     cs.Icon,
			Custom:   true,
			Domains:  append([]string(nil), cs.Domains...),
		}
		if svc.Category == "" {
			svc.Category = "Eigene Dienste"
		}
		if svc.Icon == "" {
			svc.Icon = "🧩"
		}
		cat = append(cat, svc)
		byID[svc.ID] = svc
	}
	customServiceMu.Lock()
	customServiceCatalog = cat
	customServiceByID = byID
	customServiceMu.Unlock()
}

// Catalog returns a copy of all available built-in and custom one-click blockable services.
func Catalog() []Service {
	customServiceMu.RLock()
	extra := customServiceCatalog
	out := make([]Service, 0, len(serviceCatalog)+len(extra))
	for _, s := range serviceCatalog {
		out = append(out, Service{
			ID:       s.ID,
			Name:     s.Name,
			Category: s.Category,
			Icon:     s.Icon,
			Domains:  append([]string(nil), s.Domains...),
		})
	}
	for _, s := range extra {
		out = append(out, Service{
			ID:       s.ID,
			Name:     s.Name,
			Category: s.Category,
			Icon:     s.Icon,
			Custom:   true,
			Domains:  append([]string(nil), s.Domains...),
		})
	}
	customServiceMu.RUnlock()
	return out
}

// ServiceByID looks up a built-in or custom service definition by its ID.
func ServiceByID(id string) (Service, bool) {
	if s, ok := serviceByID[id]; ok {
		return s, true
	}
	customServiceMu.RLock()
	s, ok := customServiceByID[id]
	customServiceMu.RUnlock()
	return s, ok
}
