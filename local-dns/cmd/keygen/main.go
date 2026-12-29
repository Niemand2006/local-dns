// Command keygen creates Ed25519 signing keys and offline LDNS1 license keys for LocalDNS.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"local-dns/internal/license"
)

func main() {
	if len(os.Args) < 2 {
		if err := runUI(nil); err != nil {
			fmt.Fprintf(os.Stderr, "Fehler: %v\n", err)
			os.Exit(1)
		}
		return
	}
	var err error
	switch os.Args[1] {
	case "ui":
		err = runUI(os.Args[2:])
	case "init":
		err = runInit(os.Args[2:])
	case "pubkey":
		err = runPubKey(os.Args[2:])
	case "sign":
		err = runSign(os.Args[2:])
	case "batch":
		err = runBatch(os.Args[2:])
	case "verify":
		err = runVerify(os.Args[2:])
	default:
		printUsage()
		os.Exit(1)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "Fehler: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Fprintln(os.Stderr, `Verwendung:
  keygen ui     [-addr 127.0.0.1:8787] [-key license-private.key] [-no-open]
  keygen init   [-out license-private.key] [-force]
  keygen pubkey -key license-private.key
  keygen sign   -key license-private.key [-tier owner|pro|business] [-email ...] [-id ...] [-expires YYYY-MM-DD] [-features a,b]
  keygen batch  -key license-private.key [-tier owner|pro|business] [-count 500] [-prefix LDNS] [-expires YYYY-MM-DD] [-out license-keys-pro.txt]
  keygen verify -pub <64-hex-chars> -license <LDNS1...>`)
}

func runInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	outPath := fs.String("out", "license-private.key", "Pfad für den geheimen Ed25519 Private Key (niemals committen!)")
	force := fs.Bool("force", false, "Bestehende Datei überschreiben")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !*force {
		if _, err := os.Stat(*outPath); err == nil {
			return fmt.Errorf("%s existiert bereits (nutze -force zum Überschreiben)", *outPath)
		}
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	seedHex := hex.EncodeToString(priv.Seed()) + "\n"
	if err := os.WriteFile(*outPath, []byte(seedHex), 0o600); err != nil {
		return err
	}
	pubHex := hex.EncodeToString(pub)
	fmt.Printf("Private Key gespeichert: %s (GEHEIM HALTEN — nicht committen!)\n", *outPath)
	fmt.Printf("Public Key (Hex):        %s\n\n", pubHex)
	fmt.Println("Einbetten per Build-Flag:")
	fmt.Printf("  go build -ldflags \"-X local-dns/internal/license.defaultPublicKeyHex=%s\" .\n", pubHex)
	fmt.Println("Oder zur Laufzeit per Umgebungsvariable:")
	fmt.Printf("  LOCALDNS_LICENSE_PUBKEY=%s\n", pubHex)
	return nil
}

func runPubKey(args []string) error {
	fs := flag.NewFlagSet("pubkey", flag.ContinueOnError)
	keyPath := fs.String("key", "license-private.key", "Pfad zum Ed25519 Private Key")
	if err := fs.Parse(args); err != nil {
		return err
	}
	priv, err := loadPrivateKey(*keyPath)
	if err != nil {
		return err
	}
	pub := priv.Public().(ed25519.PublicKey)
	fmt.Println(hex.EncodeToString(pub))
	return nil
}

func loadPrivateKey(path string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("ungültiger Private Key in %s (erwartet %d Hex-Bytes)", path, ed25519.SeedSize)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func parseFeatures(raw, tier string) ([]string, license.Limits) {
	defFeatures, limits := license.DefaultTierFeatures(tier)
	if strings.TrimSpace(raw) == "" {
		return defFeatures, limits
	}
	var out []string
	for _, s := range strings.Split(raw, ",") {
		if t := strings.TrimSpace(s); t != "" {
			out = append(out, t)
		}
	}
	return out, limits
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return strings.ToUpper(hex.EncodeToString(b))
}

func runSign(args []string) error {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	keyPath := fs.String("key", "license-private.key", "Pfad zum Ed25519 Private Key")
	tier := fs.String("tier", license.TierPro, "Lizenz-Stufe: owner, pro oder business")
	email := fs.String("email", "", "Optionaler Inhaber / E-Mail")
	id := fs.String("id", "", "Optionale Lizenz-ID")
	expires := fs.String("expires", "", "Ablaufdatum YYYY-MM-DD (leer = Lifetime)")
	featuresRaw := fs.String("features", "", "Optionale kommagetrennte Feature-Liste")
	if err := fs.Parse(args); err != nil {
		return err
	}
	priv, err := loadPrivateKey(*keyPath)
	if err != nil {
		return err
	}
	licID := strings.TrimSpace(*id)
	if licID == "" {
		licID = fmt.Sprintf("LDNS-%d-%s", time.Now().UTC().Year(), randomHex(4))
	}
	features, limits := parseFeatures(*featuresRaw, *tier)
	tok, err := license.Sign(license.Claims{
		ID:        licID,
		Tier:      *tier,
		Email:     *email,
		ExpiresAt: *expires,
		Features:  features,
		Limits:    limits,
	}, priv)
	if err != nil {
		return err
	}
	fmt.Println(tok)
	return nil
}

func runBatch(args []string) error {
	fs := flag.NewFlagSet("batch", flag.ContinueOnError)
	keyPath := fs.String("key", "license-private.key", "Pfad zum Ed25519 Private Key")
	tier := fs.String("tier", license.TierPro, "Lizenz-Stufe: owner, pro oder business")
	count := fs.Int("count", 500, "Anzahl zu erzeugender Keys")
	prefix := fs.String("prefix", "LDNS", "ID-Präfix")
	expires := fs.String("expires", "", "Ablaufdatum YYYY-MM-DD (leer = Lifetime)")
	outPath := fs.String("out", "license-keys-pro.txt", "Ausgabedatei (ein Key pro Zeile)")
	featuresRaw := fs.String("features", "", "Optionale kommagetrennte Feature-Liste")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *count <= 0 || *count > 100000 {
		return errors.New("count muss zwischen 1 und 100000 liegen")
	}
	priv, err := loadPrivateKey(*keyPath)
	if err != nil {
		return err
	}
	features, limits := parseFeatures(*featuresRaw, *tier)
	var b strings.Builder
	year := time.Now().UTC().Year()
	for i := 0; i < *count; i++ {
		tok, err := license.Sign(license.Claims{
			ID:        fmt.Sprintf("%s-%d-%04d-%s", strings.ToUpper(strings.TrimSpace(*prefix)), year, i+1, randomHex(3)),
			Tier:      *tier,
			ExpiresAt: *expires,
			Features:  features,
			Limits:    limits,
		}, priv)
		if err != nil {
			return err
		}
		b.WriteString(tok)
		b.WriteByte('\n')
	}
	if err := os.WriteFile(*outPath, []byte(b.String()), 0o600); err != nil {
		return err
	}
	fmt.Printf("%d %s-Keys nach %s geschrieben.\n", *count, *tier, *outPath)
	return nil
}

func runVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	pubHex := fs.String("pub", "", "Ed25519 Public Key (64 Hex-Zeichen)")
	lic := fs.String("license", "", "LDNS1.... Lizenzkey")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pub, err := hex.DecodeString(strings.TrimSpace(*pubHex))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return errors.New("ungültiger Public Key (-pub)")
	}
	st, verr := license.VerifyWithPublicKey(*lic, ed25519.PublicKey(pub), time.Now())
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(st)
	return verr
}
