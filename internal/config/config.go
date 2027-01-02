package config

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type Logging struct {
	Level  slog.Level
	Format string
}

type Config struct {
	ContextTokens           int
	EmbeddingModelPath       string
	DatabasePath            string
	MasterKeyPath           string
	MasterKeyID             string
	AttachmentDir           string
	APIListenAddress        string
	APIToken                string
	APITokenFile            string
	TelegramApprovalBotToken string
	TelegramOwnerID         string
	ApprovalWait            time.Duration
	Logging                 Logging
}

func Load() (Config, error) {
	logging, err := LoadLogging()
	if err != nil {
		return Config{}, err
	}
	cfg := Config{
		EmbeddingModelPath:       embeddingPath(),
		DatabasePath:             envOr("PICO_PERSONAL_DB", DefaultDatabasePath()),
		MasterKeyPath:            envOr("PICO_PERSONAL_KEY_FILE", DefaultMasterKeyPath()),
		MasterKeyID:              envOr("PICO_PERSONAL_KEY_ID", "local-v1"),
		AttachmentDir:            envOr("PICO_PERSONAL_ATTACHMENTS", DefaultAttachmentPath()),
		APIListenAddress:         envOr("PICO_PERSONAL_API_LISTEN", "127.0.0.1:8787"),
		APIToken:                 os.Getenv("PICO_PERSONAL_API_TOKEN"),
		APITokenFile:             envOr("PICO_PERSONAL_API_TOKEN_FILE", DefaultAPITokenPath()),
		TelegramApprovalBotToken: os.Getenv("PICO_PERSONAL_TELEGRAM_APPROVAL_BOT_TOKEN"),
		TelegramOwnerID:          os.Getenv("PICO_PERSONAL_TELEGRAM_OWNER_ID"),
		ApprovalWait:             90 * time.Second,
		Logging:                  logging,
	}
	if raw := os.Getenv("PICO_PERSONAL_CONTEXT_TOKENS"); raw != "" {
		cfg.ContextTokens, err = strconv.Atoi(raw)
		if err != nil || cfg.ContextTokens < 0 || cfg.ContextTokens > 8192 {
			return Config{}, errors.New("PICO_PERSONAL_CONTEXT_TOKENS must be between 0 and 8192")
		}
	}
	if raw := os.Getenv("PICO_PERSONAL_APPROVAL_WAIT"); raw != "" {
		cfg.ApprovalWait, err = time.ParseDuration(raw)
		if err != nil {
			return Config{}, fmt.Errorf("parse PICO_PERSONAL_APPROVAL_WAIT: %w", err)
		}
		if cfg.ApprovalWait <= 0 {
			return Config{}, errors.New("PICO_PERSONAL_APPROVAL_WAIT must be greater than zero")
		}
	}
	if strings.TrimSpace(cfg.MasterKeyID) == "" {
		return Config{}, errors.New("PICO_PERSONAL_KEY_ID cannot be empty")
	}
	return cfg, nil
}

func LoadLogging() (Logging, error) {
	level := slog.LevelInfo
	switch strings.ToLower(strings.TrimSpace(envOr("PICO_PERSONAL_LOG_LEVEL", "info"))) {
	case "debug":
		level = slog.LevelDebug
	case "info":
		level = slog.LevelInfo
	case "warn", "warning":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	default:
		return Logging{}, errors.New("PICO_PERSONAL_LOG_LEVEL must be debug, info, warn or error")
	}
	format := strings.ToLower(strings.TrimSpace(envOr("PICO_PERSONAL_LOG_FORMAT", "text")))
	if format != "text" && format != "json" {
		return Logging{}, errors.New("PICO_PERSONAL_LOG_FORMAT must be text or json")
	}
	return Logging{Level: level, Format: format}, nil
}

func NewLogger(output io.Writer, settings Logging) *slog.Logger {
	if output == nil {
		output = io.Discard
	}
	options := &slog.HandlerOptions{Level: settings.Level}
	if settings.Format == "json" {
		return slog.New(slog.NewJSONHandler(output, options))
	}
	return slog.New(slog.NewTextHandler(output, options))
}

// An explicit empty override disables discovery, including on the hook.
func embeddingPath() string {
	if path, ok := os.LookupEnv("PICO_PERSONAL_EMBEDDING_MODEL"); ok {
		return path
	}
	var paths []string
	for _, name := range []string{"pititinga-1", "pt.wiki.bpe.vs25000.d100.w2v.bin"} {
		path := filepath.Join(dataDirectory(), "models", name)
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			paths = append(paths, path)
		}
	}
	return strings.Join(paths, string(os.PathListSeparator))
}

func DefaultDatabasePath() string {
	return filepath.Join(dataDirectory(), "personal.db")
}

func DefaultAttachmentPath() string {
	return filepath.Join(dataDirectory(), "attachments")
}

func DefaultMasterKeyPath() string {
	return filepath.Join(configDirectory(), "master.key")
}

func DefaultAPITokenPath() string {
	return filepath.Join(configDirectory(), "api.token")
}

func dataDirectory() string {
	if value := os.Getenv("XDG_DATA_HOME"); value != "" {
		return filepath.Join(value, "pico-personal")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(".", "data")
	}
	return filepath.Join(home, ".local", "share", "pico-personal")
}

func configDirectory() string {
	if value := os.Getenv("XDG_CONFIG_HOME"); value != "" {
		return filepath.Join(value, "pico-personal")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(".", "config")
	}
	return filepath.Join(home, ".config", "pico-personal")
}

func envOr(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}
