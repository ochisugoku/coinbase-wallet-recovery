package main

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/ochisugoku/coinbase-wallet-recovery/internal/app"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "coinbase-wallet: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("coinbase-wallet", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	baseDir := fs.String("dir", ".", "directory containing the vault backup")
	vaultName := fs.String("vault", "", "vault file name relative to --dir")
	passphrase := fs.String("passphrase", "", "passphrase used to unlock the vault")
	format := fs.String("format", "text", "report format: text or json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *vaultName == "" {
		return errors.New("missing required --vault flag")
	}
	if *passphrase == "" {
		return errors.New("missing required --passphrase flag")
	}
	svc := app.NewService(*baseDir)
	res, err := svc.Recover(*vaultName, *passphrase)
	if err != nil {
		return err
	}
	switch *format {
	case "json":
		return app.RenderJSON(os.Stdout, res)
	case "text":
		return app.RenderText(os.Stdout, res)
	default:
		return fmt.Errorf("unknown format %q", *format)
	}
}
