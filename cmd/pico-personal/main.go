package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/giovbon/pico_personal/internal/approval"
	"github.com/giovbon/pico_personal/internal/capture"
	"github.com/giovbon/pico_personal/internal/policy"
	"github.com/giovbon/pico_personal/internal/security"
	"github.com/giovbon/pico_personal/internal/storage"
)

const version = "0.1.0-dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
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
	case "hook":
		return runHook(ctx, args[1:])
	case "approvals":
		return runApprovals(ctx, args[1:])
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

func runHook(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("hook", flag.ContinueOnError)
	dbPath := flags.String("db", defaultDatabasePath(), "SQLite database path")
	keyPath := flags.String("key-file", defaultMasterKeyPath(), "master key file path")
	keyID := flags.String("key-id", "local-v1", "master key identifier")
	if err := flags.Parse(args); err != nil {
		return err
	}

	db, err := storage.Open(ctx, *dbPath)
	if err != nil {
		return err
	}
	defer db.Close()
	if err := db.Migrate(ctx); err != nil {
		return fmt.Errorf("prepare capture database: %w", err)
	}

	keyring, err := security.LoadOrCreate(*keyPath, *keyID)
	if err != nil {
		return fmt.Errorf("load capture encryption key: %w", err)
	}
	recorder, err := capture.NewRecorder(db, keyring)
	if err != nil {
		return err
	}
	policyEngine, err := policy.NewEngine(db)
	if err != nil {
		return fmt.Errorf("initialize tool policy engine: %w", err)
	}
	waitTimeout := 90 * time.Second
	if configured := os.Getenv("PICO_PERSONAL_APPROVAL_WAIT"); configured != "" {
		parsed, err := time.ParseDuration(configured)
		if err != nil {
			return fmt.Errorf("parse PICO_PERSONAL_APPROVAL_WAIT: %w", err)
		}
		waitTimeout = parsed
	}
	approvalManager, err := approval.NewManager(db, keyring, policyEngine, waitTimeout)
	if err != nil {
		return fmt.Errorf("initialize approval manager: %w", err)
	}
	return capture.ServeProcessHookWithApproval(
		ctx, recorder, policyEngine, approvalManager, os.Stdin, os.Stdout, os.Stderr,
	)
}

func runApprovals(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] != "serve" {
		return errors.New("expected approvals command: serve")
	}
	flags := flag.NewFlagSet("approvals serve", flag.ContinueOnError)
	dbPath := flags.String("db", defaultDatabasePath(), "SQLite database path")
	keyPath := flags.String("key-file", defaultMasterKeyPath(), "master key file path")
	keyID := flags.String("key-id", "local-v1", "master key identifier")
	botToken := flags.String("bot-token", os.Getenv("PICO_PERSONAL_TELEGRAM_APPROVAL_BOT_TOKEN"), "dedicated Telegram approval bot token")
	ownerID := flags.String("owner-id", os.Getenv("PICO_PERSONAL_TELEGRAM_OWNER_ID"), "numeric Telegram owner user ID")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}

	db, err := storage.Open(ctx, *dbPath)
	if err != nil {
		return err
	}
	defer db.Close()
	if err := db.Migrate(ctx); err != nil {
		return fmt.Errorf("prepare approval database: %w", err)
	}
	keyring, err := security.LoadOrCreate(*keyPath, *keyID)
	if err != nil {
		return fmt.Errorf("load approval encryption key: %w", err)
	}
	bot, err := approval.NewTelegramBot(db, keyring, *botToken, *ownerID)
	if err != nil {
		return err
	}
	logger := log.New(os.Stderr, "pico-personal approvals: ", log.LstdFlags|log.LUTC)
	return bot.Run(ctx, logger)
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
	fmt.Printf("Master key ready: %s (key ID: %s). Back up this file securely; losing it makes encrypted records unrecoverable.\n", *path, ring.KeyID())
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
  pico-personal db status  [--path PATH]
  pico-personal security init-key [--path PATH] [--key-id ID]
  pico-personal hook [--db PATH] [--key-file PATH] [--key-id ID]
  pico-personal approvals serve [--db PATH] [--key-file PATH] [--key-id ID] [--bot-token TOKEN] [--owner-id ID]

Environment:
  PICO_PERSONAL_DB   SQLite database path
  XDG_DATA_HOME      Base directory for application data
  PICO_PERSONAL_KEY_FILE Master key file path (optional)
  XDG_CONFIG_HOME    Base directory for configuration
  PICO_PERSONAL_APPROVAL_WAIT Maximum hook wait (default 90s)
  PICO_PERSONAL_TELEGRAM_APPROVAL_BOT_TOKEN Dedicated Telegram approval bot token
  PICO_PERSONAL_TELEGRAM_OWNER_ID Numeric Telegram owner user ID`)
}
