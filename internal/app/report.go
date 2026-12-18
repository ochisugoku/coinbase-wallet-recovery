package app

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// RenderText writes a human readable recovery report.
func RenderText(w io.Writer, res *RecoveryResult) error {
	if res == nil {
		return fmt.Errorf("nil recovery result")
	}
	var b strings.Builder
	b.WriteString("Coinbase Wallet vault recovery report\n")
	b.WriteString("----------------------------------------\n")
	fmt.Fprintf(&b, "vault:   %s\n", res.VaultPath)
	fmt.Fprintf(&b, "address: %s\n", res.Address)
	fmt.Fprintf(&b, "restored: %t\n", res.Restored)
	b.WriteString("derivation paths:\n")
	for _, p := range res.Paths {
		fmt.Fprintf(&b, "  - %-8s %s (depth %d)\n", p.Label, p.Path, p.Depth)
	}
	if len(res.Assets) > 0 {
		b.WriteString("assets:\n")
		for _, a := range res.Assets {
			fmt.Fprintf(&b, "  - %s %s\n", a.Symbol, a.Amount)
		}
	}
	if len(res.Notes) > 0 {
		b.WriteString("notes:\n")
		for _, n := range res.Notes {
			fmt.Fprintf(&b, "  - %s\n", n)
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// RenderJSON writes the recovery result as indented JSON.
func RenderJSON(w io.Writer, res *RecoveryResult) error {
	if res == nil {
		return fmt.Errorf("nil recovery result")
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(res)
}
