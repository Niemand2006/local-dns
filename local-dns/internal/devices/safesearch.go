package devices

import "local-dns/internal/config"

// Official DNS-level SafeSearch CNAME targets per search engine.
var safeSearchTargets = map[string]struct {
	target string
	engine string
}{
	// Google (international & DACH/EU TLDs)
	"google.com":     {target: "forcesafesearch.google.com", engine: "Google SafeSearch"},
	"www.google.com": {target: "forcesafesearch.google.com", engine: "Google SafeSearch"},
	"google.de":      {target: "forcesafesearch.google.com", engine: "Google SafeSearch"},
	"www.google.de":  {target: "forcesafesearch.google.com", engine: "Google SafeSearch"},
	"google.at":      {target: "forcesafesearch.google.com", engine: "Google SafeSearch"},
	"www.google.at":  {target: "forcesafesearch.google.com", engine: "Google SafeSearch"},
	"google.ch":      {target: "forcesafesearch.google.com", engine: "Google SafeSearch"},
	"www.google.ch":  {target: "forcesafesearch.google.com", engine: "Google SafeSearch"},
	"google.co.uk":   {target: "forcesafesearch.google.com", engine: "Google SafeSearch"},
	"www.google.co.uk": {target: "forcesafesearch.google.com", engine: "Google SafeSearch"},
	"google.fr":      {target: "forcesafesearch.google.com", engine: "Google SafeSearch"},
	"www.google.fr":  {target: "forcesafesearch.google.com", engine: "Google SafeSearch"},
	"google.nl":      {target: "forcesafesearch.google.com", engine: "Google SafeSearch"},
	"www.google.nl":  {target: "forcesafesearch.google.com", engine: "Google SafeSearch"},
	"google.it":      {target: "forcesafesearch.google.com", engine: "Google SafeSearch"},
	"www.google.it":  {target: "forcesafesearch.google.com", engine: "Google SafeSearch"},
	"google.es":      {target: "forcesafesearch.google.com", engine: "Google SafeSearch"},
	"www.google.es":  {target: "forcesafesearch.google.com", engine: "Google SafeSearch"},
	"google.pl":      {target: "forcesafesearch.google.com", engine: "Google SafeSearch"},
	"www.google.pl":  {target: "forcesafesearch.google.com", engine: "Google SafeSearch"},

	// Bing
	"bing.com":     {target: "strict.bing.com", engine: "Bing SafeSearch"},
	"www.bing.com": {target: "strict.bing.com", engine: "Bing SafeSearch"},

	// DuckDuckGo
	"duckduckgo.com":       {target: "safe.duckduckgo.com", engine: "DuckDuckGo SafeSearch"},
	"www.duckduckgo.com":   {target: "safe.duckduckgo.com", engine: "DuckDuckGo SafeSearch"},
	"start.duckduckgo.com": {target: "safe.duckduckgo.com", engine: "DuckDuckGo SafeSearch"},
	"html.duckduckgo.com":  {target: "safe.duckduckgo.com", engine: "DuckDuckGo SafeSearch"},
	"lite.duckduckgo.com":  {target: "safe.duckduckgo.com", engine: "DuckDuckGo SafeSearch"},

	// Brave Search
	"search.brave.com": {target: "forcesafe.search.brave.com", engine: "Brave SafeSearch"},

	// Pixabay
	"pixabay.com":     {target: "safesearch.pixabay.com", engine: "Pixabay SafeSearch"},
	"www.pixabay.com": {target: "safesearch.pixabay.com", engine: "Pixabay SafeSearch"},
}

// Official YouTube Restricted Mode DNS domains.
var youtubeRestrictDomains = map[string]struct{}{
	"www.youtube.com":          {},
	"m.youtube.com":            {},
	"youtubei.googleapis.com":  {},
	"youtube.googleapis.com":   {},
	"www.youtube-nocookie.com": {},
}

// MatchSafeSearch checks whether domain should be rewritten for SafeSearch or YouTube Restricted Mode.
func MatchSafeSearch(domain string, safeSearch bool, ytMode string) (targetCNAME string, label string, ok bool) {
	norm := config.NormalizeDomain(domain)
	if norm == "" {
		return "", "", false
	}

	if safeSearch {
		if entry, exists := safeSearchTargets[norm]; exists {
			return entry.target, entry.engine, true
		}
	}

	if ytMode == config.YouTubeRestrictStrict || ytMode == config.YouTubeRestrictModerate {
		if _, exists := youtubeRestrictDomains[norm]; exists {
			if ytMode == config.YouTubeRestrictStrict {
				return "restrict.youtube.com", "YouTube Restricted (Streng)", true
			}
			return "restrictmoderate.youtube.com", "YouTube Restricted (Moderat)", true
		}
	}

	return "", "", false
}
