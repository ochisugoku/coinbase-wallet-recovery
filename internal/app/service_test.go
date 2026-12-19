package app

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// writeVault builds a deterministic encrypted vault inside dir using the same
// key derivation and framing the Service expects, so recovery can be exercised
// end to end without any network or third-party dependency.
func writeVault(t *testing.T, dir, name, passphrase string, payload VaultPayload) {
	t.Helper()
	salt := []byte("0123456789abcdef")
	iv := []byte("fedcba9876543210")
	key := deriveKey(passphrase, salt)
	plain, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	pad := aes.BlockSize - len(plain)%aes.BlockSize
	for i := 0; i < pad; i++ {
		plain = append(plain, byte(pad))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("new cipher: %v", err)
	}
	ct := make([]byte, len(plain))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, plain)
	tag := computeTag(key, iv, ct)
	v := Vault{
		Version:    1,
		Address:    payload.Address,
		Salt:       hex.EncodeToString(salt),
		IV:         hex.EncodeToString(iv),
		Ciphertext: hex.EncodeToString(ct),
		Tag:        hex.EncodeToString(tag),
	}
	body, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal vault: %v", err)
	}
	full := filepath.Join(dir, name)
	if err := os.WriteFile(full, append([]byte(vaultMagic), body...), 0o600); err != nil {
		t.Fatalf("write vault: %v", err)
	}
}

func samplePayload() VaultPayload {
	return VaultPayload{
		Address: "cb1qexampleaddress000000000000000000000000",
		Seed:    "abandon ability able about above absent absorb abstract absurd abuse access accident",
		Paths:   []string{"m/44'/60'/0'/0/0", "m/84'/0'/0'/0/0"},
		Assets:  []Asset{{Symbol: "ETH", Amount: "1.25"}, {Symbol: "BTC", Amount: "0.10"}},
		Notes:   []string{"restored from offline backup"},
	}
}

func TestRecoverWithCorrectPassphrase(t *testing.T) {
	dir := t.TempDir()
	writeVault(t, dir, "wallet.vault", "correct horse battery", samplePayload())

	svc := NewService(dir)
	res, err := svc.Recover("wallet.vault", "correct horse battery")
	if err != nil {
		t.Fatalf("expected recovery to succeed, got %v", err)
	}
	if !res.Restored {
		t.Fatalf("expected Restored to be true")
	}
	if len(res.Paths) != 2 {
		t.Fatalf("expected 2 derivation paths, got %d", len(res.Paths))
	}
	if res.Paths[0].Label != "bip44" || res.Paths[0].Depth != 5 {
		t.Fatalf("unexpected first path: %+v", res.Paths[0])
	}
	if res.Assets[0].Symbol != "BTC" {
		t.Fatalf("expected assets sorted by symbol, got %+v", res.Assets)
	}
}

func TestRecoverFailsWithWrongPassphrase(t *testing.T) {
	dir := t.TempDir()
	writeVault(t, dir, "wallet.vault", "correct horse battery", samplePayload())

	svc := NewService(dir)
	_, err := svc.Recover("wallet.vault", "wrong passphrase")
	if !errors.Is(err, ErrBadPassphrase) {
		t.Fatalf("expected ErrBadPassphrase, got %v", err)
	}
}

func TestExportPathsRejectsBadPath(t *testing.T) {
	if _, err := ExportPaths([]string{"44'/60'/0'/0/0"}); !errors.Is(err, ErrUnsupportedPath) {
		t.Fatalf("expected ErrUnsupportedPath, got %v", err)
	}
}
