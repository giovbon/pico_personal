package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/giovbon/pico_personal/internal/security"
	"github.com/giovbon/pico_personal/internal/storage"
)

const version = "0.1.0-dev"

func main() {
	if err := run(context.Background(), os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "pico-personal:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		printUsage()
		return nil
	}

	switch args[0] {
	case "version":
		fmt.Println(version)
		return nil
	case "db":
		return runDB(ctx, args[1:])
	case "security":
		return runSecurity(args[1:])
	case "help", "-h", "--help":
		printUsage()
		return nil
	default:
		printUsage()
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func runDB(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("expected a database command: migrate or status")
	}

	command := args[0]
	flags := flag.NewFlagSet("db "+command, flag.ContinueOnError)
	path := flags.String("path", defaultDatabasePath(), "SQLite database path (overrides PICO_PERSONAL_DB)")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}

	db, err := storage.Open(ctx, *path)
	if err != nil {
		return err
	}
	defer db.Close()

	switch command {
	case "migrate":
		if err := db.Migrate(ctx); err != nil {
			return err
		}
		status, err := db.Status(ctx)
		if err != nil {
			return err
		}
		fmt.Printf("Database ready: %s (schema version %d, %d migrations)\n", *path, status.CurrentVersion, status.AppliedMigrations)
		return nil
	case "status":
		status, err := db.Status(ctx)
		if err != nil {
			return err
		}
		if !status.Initialized {
			fmt.Printf("Database not initialized: %s\n", *path)
			return nil
		}
		fmt.Printf("Database: %s\nSchema version: %d\nApplied migrations: %d\n", *path, status.CurrentVersion, status.AppliedMigrations)
		return nil
	default:
		return fmt.Errorf("unknown database command %q", command)
	}
}

func runSecurity(args []string) error {
	if len(args) == 0 || args[0] != "init-key" {
		return errors.New("expected security command: init-key")
	}

	flags := flag.NewFlagSet("security init-key", flag.ContinueOnError)
	path := flags.String("path", defaultMasterKeyPath(), "master key file path")
	keyID := flags.String("key-id", "local-v1", "identifier stored with encrypted payloads")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}

	ring, err := security.LoadOrCreate(*path, *keyID)
	if err != nil {
		return err
	}
	fmt.Printf("Master key ready: %s (key ID: %s). Back up this file securely; losing it makes encrypted records unrecoverable.\\n", *path, ring.KeyID())
	return nil
}

func defaultMasterKeyPath() string {
	if configured := os.Getenv("PICO_PERSONAL_KEY_FILE"); configured != "" {
		return configured
	}
	if configHome := os.Getenv("XDG_CONFIG_HOME"); configHome != "" {
		return filepath.Join(configHome, "pico-personal", "master.key")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(".", "config", "master.key")
	}
	return filepath.Join(home, ".config", "pico-personal", "master.key")
}

func defaultDatabasePath() string {
	if configured := os.Getenv("PICO_PERSONAL_DB"); configured != "" {
		return configured
	}

	if dataHome := os.Getenv("XDG_DATA_HOME"); dataHome != "" {
		return filepath.Join(dataHome, "pico-personal", "personal.db")
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(".", "data", "personal.db")
	}
	return filepath.Join(home, ".local", "share", "pico-personal", "personal.db")
}

func printUsage() {
	fmt.Println(`PicoPersonal

Usage:
  pico-personal version
  pico-personal db migrate [--path PATH]
  pico-personal db status  [--path PATH]\n  pico-personal security init-key [--path PATH] [--key-id ID]

Environment:
  PICO_PERSONAL_DB   SQLite database path
  XDG_DATA_HOME      Base directory for application data\n  PICO_PERSONAL_KEY_FILE Master key file path (optional)\n  XDG_CONFIG_HOME    Base directory for configuration`)
}
