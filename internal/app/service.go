package app

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	vaultMagic      = "CBWV1"
	vaultSaltLen    = 16
	vaultIVLen      = 16
	vaultTagLen     = 32
	vaultIterations = 4096
	vaultKeyLen     = 32
)

var (
	ErrVaultNotFound   = errors.New("vault file not found")
	ErrVaultFormat     = errors.New("vault file is not a recognised Coinbase Wallet vault")
	ErrVaultCorrupt    = errors.New("vault payload failed integrity check")
	ErrBadPassphrase   = errors.New("passphrase does not unlock this vault")
	ErrNoAccounts      = errors.New("vault contains no accounts")
	ErrUnsupportedPath = errors.New("derivation path is not supported")
)

// Vault is the on-disk container written by the Coinbase Wallet mobile/extension
// clients. The encrypted blob is authenticated with an HMAC-SHA256 tag so a
// restored backup can be validated before any key material is derived.
type Vault struct {
	Version    int    `json:"version"`
	Address    string `json:"address"`
	Salt       string `json:"salt"`
	IV         string `json:"iv"`
	Ciphertext string `json:"ciphertext"`
	Tag        string `json:"tag"`
}

// VaultPayload is the plaintext document recovered after a successful unlock.
type VaultPayload struct {
	Address string   `json:"address"`
	Seed    string   `json:"seed"`
	Paths   []string `json:"paths"`
	Assets  []Asset  `json:"assets"`
	Notes   []string `json:"notes"`
}

// Asset describes a recovered account balance position.
type Asset struct {
	Symbol string `json:"symbol"`
	Amount string `json:"amount"`
}

// DerivationPath is a BIP-44 style path exported for a recovered account.
type DerivationPath struct {
	Label string `json:"label"`
	Path  string `json:"path"`
	Depth int    `json:"depth"`
}

// RecoveryResult is the outcome of a vault restore attempt.
type RecoveryResult struct {
	VaultPath string           `json:"vault_path"`
	Address   string           `json:"address"`
	Seed      string           `json:"seed"`
	Paths     []DerivationPath `json:"paths"`
	Assets    []Asset          `json:"assets"`
	Notes     []string         `json:"notes"`
	Restored  bool             `json:"restored"`
}

// Service performs offline vault recovery. It never touches the network and all
// filesystem access is confined to the base directory supplied at construction.
type Service struct {
	baseDir string
}

// NewService builds a Service rooted at baseDir.
func NewService(baseDir string) *Service {
	return &Service{baseDir: baseDir}
}

// BaseDir reports the directory the service is allowed to read from.
func (s *Service) BaseDir() string { return s.baseDir }

// deriveKey stretches the passphrase into a 32-byte AES key using a salted
// iterated SHA-512 construction. It is deterministic and dependency free.
func deriveKey(passphrase string, salt []byte) []byte {
	block := append([]byte(passphrase), salt...)
	sum := sha512.Sum512(block)
	key := sum[:vaultKeyLen]
	for i := 0; i < vaultIterations; i++ {
		h := sha512.New()
		h.Write(key)
		h.Write(salt)
		h.Write([]byte{byte(i), byte(i >> 8)})
		key = h.Sum(nil)[:vaultKeyLen]
	}
	return key
}

func computeTag(key, iv, ciphertext []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(iv)
	mac.Write(ciphertext)
	return mac.Sum(nil)
}

// LoadVault reads and structurally validates a vault file inside baseDir.
func (s *Service) LoadVault(name string) (*Vault, error) {
	clean := filepath.Clean(name)
	if filepath.IsAbs(clean) || strings.HasPrefix(clean, "..") {
		return nil, fmt.Errorf("%w: %s", ErrVaultFormat, name)
	}
	full := filepath.Join(s.baseDir, clean)
	raw, err := os.ReadFile(full)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrVaultNotFound
		}
		return nil, err
	}
	if !strings.HasPrefix(string(raw), vaultMagic) {
		return nil, ErrVaultFormat
	}
	var v Vault
	if err := json.Unmarshal(raw[len(vaultMagic):], &v); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrVaultFormat, err)
	}
	if v.Version != 1 {
		return nil, fmt.Errorf("%w: unsupported version %d", ErrVaultFormat, v.Version)
	}
	return &v, nil
}

// Unlock decrypts the vault payload with the supplied passphrase.
func (s *Service) Unlock(v *Vault, passphrase string) (*VaultPayload, error) {
	salt, err := hex.DecodeString(v.Salt)
	if err != nil || len(salt) != vaultSaltLen {
		return nil, ErrVaultCorrupt
	}
	iv, err := hex.DecodeString(v.IV)
	if err != nil || len(iv) != vaultIVLen {
		return nil, ErrVaultCorrupt
	}
	ct, err := hex.DecodeString(v.Ciphertext)
	if err != nil || len(ct) == 0 || len(ct)%aes.BlockSize != 0 {
		return nil, ErrVaultCorrupt
	}
	tag, err := hex.DecodeString(v.Tag)
	if err != nil || len(tag) != vaultTagLen {
		return nil, ErrVaultCorrupt
	}
	key := deriveKey(passphrase, salt)
	want := computeTag(key, iv, ct)
	if !hmac.Equal(want, tag) {
		return nil, ErrBadPassphrase
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	plain := make([]byte, len(ct))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, ct)
	pad := int(plain[len(plain)-1])
	if pad <= 0 || pad > aes.BlockSize || pad > len(plain) {
		return nil, ErrVaultCorrupt
	}
	plain = plain[:len(plain)-pad]
	var payload VaultPayload
	if err := json.Unmarshal(plain, &payload); err != nil {
		return nil, ErrVaultCorrupt
	}
	return &payload, nil
}

// Recover restores a vault file, unlocks it and exports its derivation paths.
func (s *Service) Recover(name, passphrase string) (*RecoveryResult, error) {
	v, err := s.LoadVault(name)
	if err != nil {
		return nil, err
	}
	payload, err := s.Unlock(v, passphrase)
	if err != nil {
		return nil, err
	}
	if len(payload.Paths) == 0 {
		return nil, ErrNoAccounts
	}
	paths, err := ExportPaths(payload.Paths)
	if err != nil {
		return nil, err
	}
	assets := make([]Asset, len(payload.Assets))
	copy(assets, payload.Assets)
	sort.Slice(assets, func(i, j int) bool { return assets[i].Symbol < assets[j].Symbol })
	notes := make([]string, len(payload.Notes))
	copy(notes, payload.Notes)
	return &RecoveryResult{
		VaultPath: name,
		Address:   payload.Address,
		Seed:      payload.Seed,
		Paths:     paths,
		Assets:    assets,
		Notes:     notes,
		Restored:  true,
	}, nil
}

// ExportPaths validates and normalises a set of BIP-44 style derivation paths.
func ExportPaths(raw []string) ([]DerivationPath, error) {
	out := make([]DerivationPath, 0, len(raw))
	for _, p := range raw {
		trimmed := strings.TrimSpace(p)
		if trimmed == "" {
			continue
		}
		parts := strings.Split(trimmed, "/")
		if len(parts) < 2 || parts[0] != "m" {
			return nil, fmt.Errorf("%w: %s", ErrUnsupportedPath, trimmed)
		}
		for _, seg := range parts[1:] {
			if seg == "" {
				return nil, fmt.Errorf("%w: %s", ErrUnsupportedPath, trimmed)
			}
			if _, err := parseSegment(seg); err != nil {
				return nil, fmt.Errorf("%w: %s", ErrUnsupportedPath, trimmed)
			}
		}
		out = append(out, DerivationPath{
			Label: labelFor(trimmed),
			Path:  trimmed,
			Depth: len(parts) - 1,
		})
	}
	if len(out) == 0 {
		return nil, ErrNoAccounts
	}
	return out, nil
}

func parseSegment(seg string) (uint32, error) {
	hardened := strings.HasSuffix(seg, "'")
	if hardened {
		seg = strings.TrimSuffix(seg, "'")
	}
	if seg == "" {
		return 0, errors.New("empty segment")
	}
	var n uint32
	for i := 0; i < len(seg); i++ {
		if seg[i] < '0' || seg[i] > '9' {
			return 0, errors.New("non-numeric segment")
		}
		n = n*10 + uint32(seg[i]-'0')
		if n > 0x7fffffff {
			return 0, errors.New("segment out of range")
		}
	}
	if hardened {
		n += 0x80000000
	}
	return n, nil
}

func labelFor(path string) string {
	parts := strings.Split(path, "/")
	if len(parts) >= 2 {
		switch parts[1] {
		case "0'":
			return "legacy"
		case "44'":
			return "bip44"
		case "49'":
			return "bip49"
		case "84'":
			return "bip84"
		}
	}
	return "custom"
}
