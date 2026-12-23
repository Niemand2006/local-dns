package tlsmanager

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"unicode/utf16"

	"golang.org/x/crypto/pbkdf2"
)

// OIDs for PKCS#12 / PKCS#7 / PBES2 (RFC 7292, RFC 8018).
var (
	oidDataContentType          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidEncryptedDataContentType = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 6}
	oidPKCS8ShroudedKeyBag      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 2}
	oidCertBag                  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 3}
	oidX509Certificate          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 22, 1}
	oidLocalKeyID               = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 21}
	oidPBES2                    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	oidPBKDF2                   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}
	oidHMACWithSHA256           = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}
	oidAES256CBC                = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
	oidSHA256                   = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
)

type pfxStruct struct {
	Version  int
	AuthSafe pfxContentInfo
	MacData  pfxMacData
}

type pfxContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,tag:0"`
}

type pfxMacData struct {
	Mac        pfxDigestInfo
	MacSalt    []byte
	Iterations int
}

type pfxDigestInfo struct {
	Algorithm pfxAlgID
	Digest    []byte
}

type pfxAlgID struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

type pfxSafeBag struct {
	ID         asn1.ObjectIdentifier
	Value      asn1.RawValue     `asn1:"explicit,tag:0"`
	Attributes []pfxAttribute    `asn1:"set,optional"`
}

type pfxAttribute struct {
	ID    asn1.ObjectIdentifier
	Value asn1.RawValue `asn1:"set"`
}

type pfxCertBagValue struct {
	CertID    asn1.ObjectIdentifier
	CertValue []byte `asn1:"explicit,tag:0"`
}

type pfxEncryptedPrivateKeyInfo struct {
	Algo          pfxAlgID
	EncryptedData []byte
}

type pfxPBES2Params struct {
	KeyDerivationFunc pfxPBKDF2AlgID
	EncryptionScheme  pfxAESAlgID
}

type pfxPBKDF2AlgID struct {
	Algorithm asn1.ObjectIdentifier
	Params    pfxPBKDF2Params
}

type pfxPBKDF2Params struct {
	Salt           []byte
	IterationCount int
	KeyLength      int `asn1:"optional"`
	PRF            pfxAlgID
}

type pfxAESAlgID struct {
	Algorithm asn1.ObjectIdentifier
	IV        []byte
}

type pfxEncryptedData struct {
	Version              int
	EncryptedContentInfo pfxEncryptedContentInfo
}

type pfxEncryptedContentInfo struct {
	ContentType                asn1.ObjectIdentifier
	ContentEncryptionAlgorithm pfxAlgID
	EncryptedContent           []byte `asn1:"implicit,tag:0,optional"`
}

// ExportP12ForCert encodes the selected certificate ("" / "default" = primary) and its private key
// into a modern PKCS#12 (.p12/.pfx) archive protected with PBES2 (PBKDF2-HMAC-SHA256 + AES-256-CBC).
func (m *Manager) ExportP12ForCert(certID, password string) ([]byte, *CertBundle, error) {
	bundle, err := m.ExportBundleForCert(certID)
	if err != nil {
		return nil, nil, err
	}
	p12, err := EncodePKCS12(bundle, password)
	if err != nil {
		return nil, nil, err
	}
	return p12, bundle, nil
}

// EncodePKCS12 builds a standards-compliant RFC 7292 PKCS#12 archive from a CertBundle.
func EncodePKCS12(bundle *CertBundle, password string) ([]byte, error) {
	if bundle == nil || len(bundle.KeyPEM) == 0 || len(bundle.FullChainPEM) == 0 {
		return nil, errors.New("unvollständiges Zertifikatspaket für PKCS#12-Export")
	}

	keyBlock, _ := pem.Decode(bundle.KeyPEM)
	if keyBlock == nil {
		return nil, errors.New("ungültiger Private-Key (PEM)")
	}
	privKey, err := parseAnyPrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, err
	}
	pkcs8Key, err := x509.MarshalPKCS8PrivateKey(privKey)
	if err != nil {
		return nil, fmt.Errorf("PKCS#8-Konvertierung fehlgeschlagen: %w", err)
	}

	var certsDER [][]byte
	rest := bundle.FullChainPEM
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type == "CERTIFICATE" {
			certsDER = append(certsDER, blk.Bytes)
		}
	}
	if len(certsDER) == 0 {
		return nil, errors.New("kein Zertifikat für PKCS#12-Export gefunden")
	}

	const iterations = 2048
	localKeyID := sha256.Sum256(certsDER[0])
	lkAttrVal, err := asn1.Marshal(localKeyID[:])
	if err != nil {
		return nil, err
	}
	lkAttr := pfxAttribute{
		ID:    oidLocalKeyID,
		Value: asn1.RawValue{FullBytes: wrapSet(lkAttrVal)},
	}

	// 1. Encrypt private key into PKCS8ShroudedKeyBag.
	encKeyDER, algID, err := pbes2Encrypt(pkcs8Key, password, iterations)
	if err != nil {
		return nil, err
	}
	epkiDER, err := asn1.Marshal(pfxEncryptedPrivateKeyInfo{Algo: algID, EncryptedData: encKeyDER})
	if err != nil {
		return nil, err
	}
	keyBag := pfxSafeBag{
		ID:         oidPKCS8ShroudedKeyBag,
		Value:      asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: epkiDER},
		Attributes: []pfxAttribute{lkAttr},
	}
	keySafeContents, err := asn1.Marshal([]pfxSafeBag{keyBag})
	if err != nil {
		return nil, err
	}

	// 2. Build CertBags (leaf carries localKeyId matching the private key).
	certBags := make([]pfxSafeBag, 0, len(certsDER))
	for i, der := range certsDER {
		cbVal, merr := asn1.Marshal(pfxCertBagValue{
			CertID:    oidX509Certificate,
			CertValue: der,
		})
		if merr != nil {
			return nil, merr
		}
		bag := pfxSafeBag{
			ID:    oidCertBag,
			Value: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: cbVal},
		}
		if i == 0 {
			bag.Attributes = []pfxAttribute{lkAttr}
		}
		certBags = append(certBags, bag)
	}
	certSafeContents, err := asn1.Marshal(certBags)
	if err != nil {
		return nil, err
	}

	// Encrypt cert bag contents with PBES2 as well.
	encCerts, certAlgID, err := pbes2Encrypt(certSafeContents, password, iterations)
	if err != nil {
		return nil, err
	}
	encDataDER, err := asn1.Marshal(pfxEncryptedData{
		Version: 0,
		EncryptedContentInfo: pfxEncryptedContentInfo{
			ContentType:                oidDataContentType,
			ContentEncryptionAlgorithm: certAlgID,
			EncryptedContent:           encCerts,
		},
	})
	if err != nil {
		return nil, err
	}

	keyCI := pfxContentInfo{
		ContentType: oidDataContentType,
		Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: mustMarshalOctetString(keySafeContents)},
	}
	certCI := pfxContentInfo{
		ContentType: oidEncryptedDataContentType,
		Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: encDataDER},
	}

	authSafeData, err := asn1.Marshal([]pfxContentInfo{certCI, keyCI})
	if err != nil {
		return nil, err
	}

	// 3. Compute HMAC-SHA256 MacData (RFC 7292 BMPString KDF, ID=3).
	macSalt := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, macSalt); err != nil {
		return nil, err
	}
	macKey := pkcs12KDF(password, macSalt, iterations, 3, 32)
	h := hmac.New(sha256.New, macKey)
	h.Write(authSafeData)
	macDigest := h.Sum(nil)

	nullParams, _ := asn1.Marshal(asn1.NullRawValue)
	pfx := pfxStruct{
		Version: 3,
		AuthSafe: pfxContentInfo{
			ContentType: oidDataContentType,
			Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: mustMarshalOctetString(authSafeData)},
		},
		MacData: pfxMacData{
			Mac: pfxDigestInfo{
				Algorithm: pfxAlgID{
					Algorithm:  oidSHA256,
					Parameters: asn1.RawValue{FullBytes: nullParams},
				},
				Digest: macDigest,
			},
			MacSalt:    macSalt,
			Iterations: iterations,
		},
	}
	return asn1.Marshal(pfx)
}

func parseAnyPrivateKey(der []byte) (any, error) {
	if k, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		return k, nil
	}
	if k, err := x509.ParseECPrivateKey(der); err == nil {
		return k, nil
	}
	if k, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return k, nil
	}
	return nil, errors.New("Private-Key-Format wird nicht unterstützt (erwartet PKCS#8, EC oder PKCS#1)")
}

func pbes2Encrypt(plaintext []byte, password string, iterations int) ([]byte, pfxAlgID, error) {
	salt := make([]byte, 16)
	iv := make([]byte, aes.BlockSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, pfxAlgID{}, err
	}
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return nil, pfxAlgID{}, err
	}
	key := pbkdf2.Key([]byte(password), salt, iterations, 32, sha256.New)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, pfxAlgID{}, err
	}
	padded := pkcs7Pad(plaintext, aes.BlockSize)
	ciphertext := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, padded)

	nullBytes, _ := asn1.Marshal(asn1.NullRawValue)
	params, err := asn1.Marshal(pfxPBES2Params{
		KeyDerivationFunc: pfxPBKDF2AlgID{
			Algorithm: oidPBKDF2,
			Params: pfxPBKDF2Params{
				Salt:           salt,
				IterationCount: iterations,
				KeyLength:      32,
				PRF: pfxAlgID{
					Algorithm:  oidHMACWithSHA256,
					Parameters: asn1.RawValue{FullBytes: nullBytes},
				},
			},
		},
		EncryptionScheme: pfxAESAlgID{
			Algorithm: oidAES256CBC,
			IV:        iv,
		},
	})
	if err != nil {
		return nil, pfxAlgID{}, err
	}
	return ciphertext, pfxAlgID{
		Algorithm:  oidPBES2,
		Parameters: asn1.RawValue{FullBytes: params},
	}, nil
}

func pkcs7Pad(src []byte, blockSize int) []byte {
	pad := blockSize - (len(src) % blockSize)
	out := make([]byte, len(src)+pad)
	copy(out, src)
	for i := len(src); i < len(out); i++ {
		out[i] = byte(pad)
	}
	return out
}

func mustMarshalOctetString(b []byte) []byte {
	out, _ := asn1.Marshal(b)
	return out
}

func wrapSet(der []byte) []byte {
	out, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: der})
	return out
}

// pkcs12KDF implements RFC 7292 Appendix B.2 with SHA-256.
func pkcs12KDF(password string, salt []byte, iterations int, id byte, keyLen int) []byte {
	const v = 64 // SHA-256 block size
	const u = 32 // SHA-256 digest size

	bmp := encodeBMPString(password)
	D := make([]byte, v)
	for i := range D {
		D[i] = id
	}

	sLen := v * ((len(salt) + v - 1) / v)
	pLen := v * ((len(bmp) + v - 1) / v)
	I := make([]byte, sLen+pLen)
	for i := 0; i < sLen; i++ {
		I[i] = salt[i%len(salt)]
	}
	for i := 0; i < pLen; i++ {
		I[sLen+i] = bmp[i%len(bmp)]
	}

	c := (keyLen + u - 1) / u
	out := make([]byte, 0, c*u)
	for i := 0; i < c; i++ {
		h := sha256.New()
		h.Write(D)
		h.Write(I)
		A := h.Sum(nil)
		for r := 1; r < iterations; r++ {
			sum := sha256.Sum256(A)
			A = sum[:]
		}
		out = append(out, A...)
		B := make([]byte, v)
		for j := 0; j < v; j++ {
			B[j] = A[j%u]
		}
		for j := 0; j < len(I); j += v {
			addBigEndian(I[j:j+v], B)
		}
	}
	return out[:keyLen]
}

func addBigEndian(a, b []byte) {
	carry := 1
	for i := len(a) - 1; i >= 0; i-- {
		sum := int(a[i]) + int(b[i]) + carry
		a[i] = byte(sum)
		carry = sum >> 8
	}
}

func encodeBMPString(s string) []byte {
	if s == "" {
		return []byte{0, 0}
	}
	u16 := utf16.Encode([]rune(s))
	out := make([]byte, len(u16)*2+2)
	for i, r := range u16 {
		out[i*2] = byte(r >> 8)
		out[i*2+1] = byte(r)
	}
	return out
}
