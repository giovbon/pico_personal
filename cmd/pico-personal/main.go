package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/giovbon/pico_personal/internal/api"
	"github.com/giovbon/pico_personal/internal/approval"
	"github.com/giovbon/pico_personal/internal/capture"
	"github.com/giovbon/pico_personal/internal/config"
	"github.com/giovbon/pico_personal/internal/embedding"
	"github.com/giovbon/pico_personal/internal/policy"
	"github.com/giovbon/pico_personal/internal/security"
	"github.com/giovbon/pico_personal/internal/storage"
)

const version = "0.1.0-dev"

func main() {
	settings, loggingErr := config.Load()
	if loggingErr != nil {
		fmt.Fprintln(os.Stderr, "pico-personal:", loggingErr)
		os.Exit(2)
	}
	slog.SetDefault(config.NewLogger(os.Stderr, settings.Logging))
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
	case "healthcheck":
		token, err := os.ReadFile(defaultAPITokenPath())
		if err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:8787/api/v1/health", nil)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
		client := http.Client{Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return errors.New("API unavailable")
		}
		return nil
	case "version":
		fmt.Println(version)
		return nil
	case "mcp":
		return runMCP(ctx, currentConfig(), os.Stdin, os.Stdout)
	case "tool":
		return runNoteTool(ctx, args[1:])
	case "db":
		return runDB(ctx, args[1:])
	case "backup":
		return runBackup(ctx, args[1:])
	case "security":
		return runSecurity(args[1:])
	case "hook":
		return runHook(ctx, args[1:])
	case "capture":
		return runCapture(ctx, args[1:])
	case "credentials":
		return runCredentials(ctx, args[1:])
	case "approvals":
		return runApprovals(ctx, args[1:])
	case "api":
		return runAPI(ctx, args[1:])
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

func runBackup(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("expected backup command: create, verify or restore")
	}
	switch args[0] {
	case "create":
		return runBackupCreate(ctx, args[1:])
	case "verify":
		return runBackupVerify(ctx, args[1:])
	case "restore":
		return runBackupRestore(ctx, args[1:])
	default:
		return errors.New("expected backup command: create, verify or restore")
	}
}

func runBackupVerify(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("backup verify", flag.ContinueOnError)
	inputPath := flags.String("input", "", "system backup ZIP path (required)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("backup verify does not accept positional arguments")
	}
	if strings.TrimSpace(*inputPath) == "" {
		return errors.New("backup verify requires --input")
	}
	result, err := storage.VerifySystemBackup(ctx, *inputPath)
	if err != nil {
		return err
	}
	fmt.Printf("Backup verified: %s\nCreated at: %s\nSchema version: %d\nApplied migrations: %d\nAttachment blobs: %d\nData files: %d\nUncompressed bytes: %d\n",
		*inputPath, result.CreatedAt.Format(time.RFC3339), result.SchemaVersion,
		result.AppliedMigrations, result.Attachments, result.Files, result.Bytes)
	return nil
}

func runBackupRestore(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("backup restore", flag.ContinueOnError)
	inputPath := flags.String("input", "", "verified system backup ZIP path (required)")
	destination := flags.String("directory", "", "new application data directory (required; existing paths are never overwritten)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("backup restore does not accept positional arguments")
	}
	if strings.TrimSpace(*inputPath) == "" || strings.TrimSpace(*destination) == "" {
		return errors.New("backup restore requires both --input and --directory")
	}
	result, err := storage.RestoreSystemBackup(ctx, *inputPath, *destination)
	if err != nil {
		return err
	}
	fmt.Printf("Backup restored to a new directory.\nDatabase: %s\nAttachments: %s\nAttachment blobs: %d\nSchema version: %d\nRestored bytes: %d\nMaster key: not included; restore the matching key separately before using encrypted records.\n",
		result.DatabasePath, result.AttachmentDirectory, result.Attachments, result.SchemaVersion, result.Bytes)
	return nil
}

func runBackupCreate(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("backup create", flag.ContinueOnError)
	dbPath := flags.String("db", defaultDatabasePath(), "SQLite database path")
	attachmentPath := flags.String("attachments", defaultAttachmentPath(), "attachment storage directory")
	outputPath := flags.String("output", "", "new backup ZIP file path (required; existing files are never overwritten)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("backup create does not accept positional arguments")
	}
	if strings.TrimSpace(*outputPath) == "" {
		return errors.New("backup create requires --output")
	}

	absoluteDB, err := filepath.Abs(*dbPath)
	if err != nil {
		return fmt.Errorf("resolve database path: %w", err)
	}
	absoluteAttachments, err := filepath.Abs(*attachmentPath)
	if err != nil {
		return fmt.Errorf("resolve attachment directory: %w", err)
	}
	absoluteOutput, err := filepath.Abs(*outputPath)
	if err != nil {
		return fmt.Errorf("resolve backup output path: %w", err)
	}
	if absoluteOutput == absoluteDB {
		return errors.New("backup output cannot be the SQLite database path")
	}

	outputDirectory := filepath.Dir(absoluteOutput)
	if err := os.MkdirAll(outputDirectory, 0o700); err != nil {
		return fmt.Errorf("create backup output directory: %w", err)
	}
	if err := os.MkdirAll(absoluteAttachments, 0o700); err != nil {
		return fmt.Errorf("prepare attachment directory for path validation: %w", err)
	}
	resolvedOutputDirectory, err := filepath.EvalSymlinks(outputDirectory)
	if err != nil {
		return fmt.Errorf("resolve backup output directory: %w", err)
	}
	resolvedAttachmentDirectory, err := filepath.EvalSymlinks(absoluteAttachments)
	if err != nil {
		return fmt.Errorf("resolve attachment storage directory: %w", err)
	}
	resolvedOutput := filepath.Join(resolvedOutputDirectory, filepath.Base(absoluteOutput))
	if pathIsWithin(resolvedAttachmentDirectory, resolvedOutput) {
		return errors.New("backup output cannot be placed inside the attachment storage directory")
	}
	if _, err := os.Lstat(resolvedOutput); err == nil {
		return errors.New("backup output already exists; choose a new path")
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect backup output path: %w", err)
	}
	temporaryFile, err := os.CreateTemp(outputDirectory, ".pico-personal-backup-*")
	if err != nil {
		return fmt.Errorf("create temporary backup file: %w", err)
	}
	temporaryPath := temporaryFile.Name()
	defer os.Remove(temporaryPath)
	if err := temporaryFile.Chmod(0o600); err != nil {
		_ = temporaryFile.Close()
		return fmt.Errorf("secure temporary backup file: %w", err)
	}

	db, err := storage.Open(ctx, *dbPath)
	if err != nil {
		_ = temporaryFile.Close()
		return err
	}
	defer db.Close()
	store, err := storage.NewAttachmentStore(db, *attachmentPath)
	if err != nil {
		_ = temporaryFile.Close()
		return err
	}
	summary, backupErr := store.WriteSystemBackup(ctx, temporaryFile)
	if backupErr != nil {
		_ = temporaryFile.Close()
		return backupErr
	}
	if err := temporaryFile.Sync(); err != nil {
		_ = temporaryFile.Close()
		return fmt.Errorf("sync backup file: %w", err)
	}
	if err := temporaryFile.Close(); err != nil {
		return fmt.Errorf("close backup file: %w", err)
	}

	// A hard link publishes the completed file atomically and fails when the
	// destination already exists, avoiding accidental replacement of backups.
	if err := os.Link(temporaryPath, absoluteOutput); err != nil {
		return fmt.Errorf("publish backup without overwriting an existing file: %w", err)
	}
	if err := os.Remove(temporaryPath); err != nil {
		return fmt.Errorf("remove temporary backup link: %w", err)
	}
	fmt.Printf("Backup created: %s\nSchema version: %d\nAttachments: %d\nPayload bytes: %d\nMaster key: not included; keep a separate secure copy.\n",
		absoluteOutput, summary.SchemaVersion, summary.Attachments, summary.Bytes)
	return nil
}

func pathIsWithin(directory, candidate string) bool {
	relative, err := filepath.Rel(directory, candidate)
	if err != nil || relative == "." || filepath.IsAbs(relative) {
		return err == nil
	}
	return relative != ".." && !strings.HasPrefix(relative, ".."+string(os.PathSeparator))
}

func runHook(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("hook", flag.ContinueOnError)
	settings := currentConfig()
	managed := flags.String("managed-tools", "", "trusted PicoPersonal adapter: mcp or yaml")
	budget := flags.Int("context-tokens", settings.ContextTokens, "memory context token budget (0 disables enrichment)")
	modelPath := flags.String("embedding-model", settings.EmbeddingModelPath, "local Pititinga-1 directory for memory context")
	dbPath := flags.String("db", defaultDatabasePath(), "SQLite database path")
	keyPath := flags.String("key-file", defaultMasterKeyPath(), "master key file path")
	keyID := flags.String("key-id", defaultMasterKeyID(), "master key identifier")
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
	if err := recorder.ConfigureManagedTools(*managed, settings.TelegramOwnerID); err != nil {
		return err
	}
	if *budget != 0 {
		if err := recorder.EnableMemoryContext(settings.TelegramOwnerID, *budget, loadEmbeddingModel(*modelPath)); err != nil {
			return err
		}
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

func runCapture(ctx context.Context, args []string) error {
	if len(args) == 0 || (args[0] != "status" && args[0] != "retry") {
		return errors.New("expected capture command: status or retry")
	}
	command := args[0]
	flags := flag.NewFlagSet("capture "+command, flag.ContinueOnError)
	dbPath := flags.String("db", defaultDatabasePath(), "SQLite database path")
	keyPath := flags.String("key-file", defaultMasterKeyPath(), "master key file path")
	keyID := flags.String("key-id", defaultMasterKeyID(), "master key identifier")
	limit := flags.Int("limit", 20, "maximum number of queued events to retry")
	maxAttempts := flags.Int("max-attempts", 5, "maximum attempts before an event is marked failed")
	requeueFailed := flags.Bool("requeue-failed", false, "explicitly requeue terminal failures before retrying")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if *limit < 1 || *limit > 100 {
		return errors.New("capture retry limit must be between 1 and 100")
	}
	if *maxAttempts < 1 || *maxAttempts > 20 {
		return errors.New("capture maximum attempts must be between 1 and 20")
	}
	db, err := storage.Open(ctx, *dbPath)
	if err != nil { return err }
	defer db.Close()
	if err := db.Migrate(ctx); err != nil { return fmt.Errorf("prepare capture queue: %w", err) }

	if command == "status" {
		health, err := db.CaptureHealth(ctx)
		if err != nil { return err }
		fmt.Printf("Capture queue\nPending: %d\nRetrying: %d\nFailed: %d\nResolved: %d\n",
			health.Pending, health.Retrying, health.Failed, health.Resolved)
		if health.OldestPendingAt != nil { fmt.Printf("Oldest pending failure: %s\n", health.OldestPendingAt.Format(time.RFC3339)) }
		if health.LastFailureAt != nil { fmt.Printf("Last failure update: %s\n", health.LastFailureAt.Format(time.RFC3339)) }
		return nil
	}
	requeued := int64(0)
	if *requeueFailed {
		requeued, err = db.RequeueFailedCaptureFailures(ctx)
		if err != nil { return err }
	}
	keyring, err := security.LoadOrCreate(*keyPath, *keyID)
	if err != nil { return fmt.Errorf("load capture retry encryption key: %w", err) }
	recorder, err := capture.NewRecorder(db, keyring)
	if err != nil { return err }
	result, err := recorder.RetryPendingCaptureFailures(ctx, *limit, *maxAttempts)
	if err != nil { return err }
	fmt.Printf("Capture retry batch\nRequeued terminal failures: %d\nClaimed: %d\nSucceeded: %d\nRescheduled: %d\nFailed: %d\n",
		requeued, result.Claimed, result.Succeeded, result.Rescheduled, result.Failed)
	return nil
}

func runCredentials(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("expected credentials command: set, list, remove or exec-mcp")
	}
	switch args[0] {
	case "set":
		return runCredentialSet(ctx, args[1:])
	case "list":
		return runCredentialList(ctx, args[1:])
	case "remove":
		return runCredentialRemove(ctx, args[1:])
	case "exec-mcp":
		return runCredentialExecMCP(ctx, args[1:])
	default:
		return errors.New("expected credentials command: set, list, remove or exec-mcp")
	}
}

func runCredentialSet(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("credentials set", flag.ContinueOnError)
	provider := flags.String("provider", "", "MCP server alias")
	name := flags.String("name", "", "environment variable name used by the MCP server")
	fromEnv := flags.String("from-env", "", "read the credential from this existing process environment variable")
	dbPath := flags.String("db", defaultDatabasePath(), "SQLite database path")
	keyPath := flags.String("key-file", defaultMasterKeyPath(), "master key file path")
	keyID := flags.String("key-id", defaultMasterKeyID(), "master key identifier")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("credentials set does not accept positional arguments")
	}
	if strings.TrimSpace(*fromEnv) == "" {
		return errors.New("credentials set requires --from-env; secret values are never accepted as command-line arguments")
	}
	if !validEnvironmentName(*fromEnv) {
		return errors.New("--from-env must be a valid environment variable name")
	}
	value, ok := os.LookupEnv(*fromEnv)
	if !ok || value == "" {
		return fmt.Errorf("source environment variable %q is not set or empty", *fromEnv)
	}
	if len(value) > 64<<10 {
		_ = os.Unsetenv(*fromEnv)
		return errors.New("credential value exceeds the 64 KiB limit")
	}
	secret := []byte(value)
	_ = os.Unsetenv(*fromEnv)
	value = ""
	defer wipeSecret(secret)

	db, err := storage.Open(ctx, *dbPath)
	if err != nil {
		return err
	}
	defer db.Close()
	if err := db.Migrate(ctx); err != nil {
		return fmt.Errorf("prepare credential database: %w", err)
	}
	keyring, err := security.LoadOrCreate(*keyPath, *keyID)
	if err != nil {
		return fmt.Errorf("load credential encryption key: %w", err)
	}
	if err := db.SaveCredential(ctx, *provider, *name, secret, keyring); err != nil {
		return err
	}
	fmt.Printf("Stored encrypted credential reference %s/%s (value hidden).\n", *provider, *name)
	return nil
}

func runCredentialList(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("credentials list", flag.ContinueOnError)
	provider := flags.String("provider", "", "filter by MCP server alias")
	dbPath := flags.String("db", defaultDatabasePath(), "SQLite database path")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("credentials list does not accept positional arguments")
	}
	db, err := storage.Open(ctx, *dbPath)
	if err != nil {
		return err
	}
	defer db.Close()
	if err := db.Migrate(ctx); err != nil {
		return fmt.Errorf("prepare credential database: %w", err)
	}
	refs, err := db.ListCredentialReferences(ctx, *provider, 500)
	if err != nil {
		return err
	}
	fmt.Println("MCP credential references (values are never displayed)")
	if len(refs) == 0 {
		fmt.Println("No credential references registered.")
		return nil
	}
	for _, ref := range refs {
		fmt.Printf("%s  %s  [%s]  updated %s\n",
			ref.Provider, ref.ReferenceName, ref.SecretBackend, ref.UpdatedAt.Format(time.RFC3339))
	}
	return nil
}

func runCredentialRemove(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("credentials remove", flag.ContinueOnError)
	provider := flags.String("provider", "", "MCP server alias")
	name := flags.String("name", "", "environment variable name")
	dbPath := flags.String("db", defaultDatabasePath(), "SQLite database path")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("credentials remove does not accept positional arguments")
	}
	db, err := storage.Open(ctx, *dbPath)
	if err != nil {
		return err
	}
	defer db.Close()
	if err := db.Migrate(ctx); err != nil {
		return fmt.Errorf("prepare credential database: %w", err)
	}
	if err := db.DeleteCredentialReference(ctx, *provider, *name); err != nil {
		return err
	}
	fmt.Printf("Removed credential reference %s/%s and its encrypted value.\n", *provider, *name)
	return nil
}

func runCredentialExecMCP(ctx context.Context, args []string) error {
	separator := -1
	for i, arg := range args {
		if arg == "--" {
			separator = i
			break
		}
	}
	if separator < 0 || separator == len(args)-1 {
		return errors.New("usage: credentials exec-mcp --provider NAME [options] -- COMMAND [ARG...]")
	}
	flags := flag.NewFlagSet("credentials exec-mcp", flag.ContinueOnError)
	provider := flags.String("provider", "", "credential provider / PicoClaw MCP server alias")
	dbPath := flags.String("db", defaultDatabasePath(), "SQLite database path")
	keyPath := flags.String("key-file", defaultMasterKeyPath(), "master key file path")
	keyID := flags.String("key-id", defaultMasterKeyID(), "master key identifier")
	inheritEnv := flags.Bool("inherit-env", false, "inherit the full PicoClaw process environment (not recommended)")
	var passEnv repeatedStringFlag
	flags.Var(&passEnv, "pass-env", "explicitly pass one non-credential environment variable; repeatable")
	if err := flags.Parse(args[:separator]); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected arguments before the -- command separator")
	}
	commandArgs := args[separator+1:]
	if strings.TrimSpace(*provider) == "" {
		return errors.New("credentials exec-mcp requires --provider")
	}
	if err := validateMCPCommand(commandArgs[0]); err != nil {
		return err
	}

	db, err := storage.Open(ctx, *dbPath)
	if err != nil {
		return err
	}
	if err := db.Migrate(ctx); err != nil {
		_ = db.Close()
		return fmt.Errorf("prepare credential database: %w", err)
	}
	keyring, err := security.LoadOrCreate(*keyPath, *keyID)
	if err != nil {
		_ = db.Close()
		return fmt.Errorf("load credential encryption key: %w", err)
	}
	credentials, err := db.ResolveCredentialEnvironment(ctx, *provider, keyring)
	if err != nil {
		_ = db.Close()
		return err
	}
	if err := db.Close(); err != nil {
		wipeCredentialMap(credentials)
		return fmt.Errorf("close credential database before starting MCP process: %w", err)
	}
	defer wipeCredentialMap(credentials)

	childEnv, err := buildCredentialProcessEnvironment(os.Environ(), credentials, *inheritEnv, passEnv)
	if err != nil {
		return err
	}
	defer clearProcessEnvironmentReferences(childEnv)
	logger := slog.Default().With("component", "credential_mcp", "provider", *provider)
	logger.Info("starting MCP child process with isolated credential environment",
		"credential_count", len(credentials),
		"inherited_environment", *inheritEnv,
		"explicit_passthrough_count", len(passEnv),
	)

	command := exec.CommandContext(ctx, commandArgs[0], commandArgs[1:]...)
	command.Env = childEnv
	command.Stdin = os.Stdin
	command.Stdout = os.Stdout
	command.Stderr = os.Stderr
	if err := command.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return fmt.Errorf("MCP child process exited with status %d", exitErr.ExitCode())
		}
		return fmt.Errorf("start MCP child process: %w", err)
	}
	return nil
}

type repeatedStringFlag []string

func (values *repeatedStringFlag) String() string {
	return strings.Join(*values, ",")
}

func (values *repeatedStringFlag) Set(value string) error {
	if strings.TrimSpace(value) == "" {
		return errors.New("environment variable name cannot be empty")
	}
	*values = append(*values, strings.TrimSpace(value))
	return nil
}

func validEnvironmentName(value string) bool {
	if value == "" || len(value) > 128 {
		return false
	}
	for i, r := range value {
		if (r >= 'A' && r <= 'Z') || r == '_' || (i > 0 && r >= '0' && r <= '9') {
			continue
		}
		return false
	}
	return true
}

func validateMCPCommand(command string) error {
	if strings.TrimSpace(command) == "" {
		return errors.New("MCP child command is required")
	}
	if strings.ContainsRune(command, 0) {
		return errors.New("MCP child command contains an invalid NUL byte")
	}
	return nil
}

// buildCredentialProcessEnvironment inherits only a small OS baseline by
// default. Credentials are then added from the encrypted local vault. Other
// variables require either an explicit --pass-env or --inherit-env opt-in.
func buildCredentialProcessEnvironment(parent []string, credentials map[string][]byte, inherit bool, passEnv []string) ([]string, error) {
	parentMap := make(map[string]string)
	for _, entry := range parent {
		if index := strings.IndexByte(entry, '='); index > 0 {
			parentMap[entry[:index]] = entry[index+1:]
		}
	}

	child := make(map[string]string)
	if inherit {
		for key, value := range parentMap {
			child[key] = value
		}
	} else {
		for _, key := range []string{
			"PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL",
			"TMPDIR", "TMP", "TEMP", "SYSTEMROOT", "WINDIR",
			"APPDATA", "LOCALAPPDATA",
		} {
			if value, ok := parentMap[key]; ok {
				child[key] = value
			}
		}
	}

	for _, name := range passEnv {
		name = strings.TrimSpace(name)
		if err := storage.ValidateCredentialEnvironmentName(name); err != nil {
			return nil, fmt.Errorf("invalid --pass-env name: %w", err)
		}
		value, ok := parentMap[name]
		if !ok {
			return nil, fmt.Errorf("requested --pass-env variable %q is not set", name)
		}
		child[name] = value
	}
	for name, value := range credentials {
		if err := storage.ValidateCredentialEnvironmentName(name); err != nil {
			return nil, fmt.Errorf("invalid stored credential environment name: %w", err)
		}
		if len(value) == 0 || len(value) > 64<<10 {
			return nil, fmt.Errorf("stored credential %q has an invalid value", name)
		}
		for _, b := range value {
			if b == 0 {
				return nil, fmt.Errorf("stored credential %q has an invalid value", name)
			}
		}
		child[name] = string(value)
	}
	keys := make([]string, 0, len(child))
	for key := range child {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	result := make([]string, 0, len(keys))
	for _, key := range keys {
		result = append(result, key+"="+child[key])
	}
	return result, nil
}

func wipeSecret(value []byte) {
	for i := range value {
		value[i] = 0
	}
}

func wipeCredentialMap(values map[string][]byte) {
	for _, value := range values {
		wipeSecret(value)
	}
}

// clearProcessEnvironmentReferences drops Go string references after exec.Run.
// It is best-effort lifetime reduction, not a guarantee of physical memory erasure.
func clearProcessEnvironmentReferences(environment []string) {
	for i := range environment {
		environment[i] = ""
	}
}

func runApprovals(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] != "serve" {
		return errors.New("expected approvals command: serve")
	}
	flags := flag.NewFlagSet("approvals serve", flag.ContinueOnError)
	dbPath := flags.String("db", defaultDatabasePath(), "SQLite database path")
	keyPath := flags.String("key-file", defaultMasterKeyPath(), "master key file path")
	keyID := flags.String("key-id", "local-v1", "master key identifier")
	botToken := flags.String("bot-token", defaultTelegramApprovalBotToken(), "dedicated Telegram approval bot token")
	ownerID := flags.String("owner-id", defaultTelegramOwnerID(), "numeric Telegram owner user ID")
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
	logger := slog.Default().With("component", "telegram_approvals")
	return bot.Run(ctx, logger)
}

func runAPI(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] != "serve" {
		return errors.New("expected api command: serve")
	}
	flags := flag.NewFlagSet("api serve", flag.ContinueOnError)
	modelPath := flags.String("embedding-model", currentConfig().EmbeddingModelPath, "local Pititinga-1 directory for memory search")
	listenAddress := flags.String("listen", defaultAPIListenAddress(), "HTTP listen address (loopback by default)")
	dbPath := flags.String("db", defaultDatabasePath(), "SQLite database path")
	keyPath := flags.String("key-file", defaultMasterKeyPath(), "master key file path")
	keyID := flags.String("key-id", "local-v1", "master key identifier")
	tokenPath := flags.String("token-file", defaultAPITokenPath(), "owner-only API bearer token file")
	allowRemote := flags.Bool("allow-remote", false, "allow a non-loopback listener; place it behind TLS and a trusted proxy")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if err := validateAPIListenAddress(*listenAddress, *allowRemote); err != nil {
		return err
	}

	db, err := storage.Open(ctx, *dbPath)
	if err != nil {
		return err
	}
	defer db.Close()
	if err := db.Migrate(ctx); err != nil {
		return fmt.Errorf("prepare API database: %w", err)
	}
	keyring, err := security.LoadOrCreate(*keyPath, *keyID)
	if err != nil {
		return fmt.Errorf("load API encryption key: %w", err)
	}

	token := defaultAPIToken()
	tokenCreated := false
	if token == "" {
		token, tokenCreated, err = api.LoadOrCreateToken(*tokenPath)
		if err != nil {
			return err
		}
	} else if err := api.ValidateToken(token); err != nil {
		return fmt.Errorf("validate PICO_PERSONAL_API_TOKEN: %w", err)
	}

	model := loadEmbeddingModel(*modelPath)
	service, err := api.NewServer(db, keyring, defaultAttachmentPath(), token, model)
	if err != nil {
		return fmt.Errorf("initialize authenticated API: %w", err)
	}
	if err := service.SetSkillsDirectory(os.Getenv("PICO_PERSONAL_SKILLS_DIR")); err != nil {
		return fmt.Errorf("invalid skills directory: %w", err)
	}
	httpServer := &http.Server{
		Addr:              *listenAddress,
		Handler:           service.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       90 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	logger := slog.Default().With("component", "api")
	if tokenCreated {
		logger.Info(fmt.Sprintf("created owner-only bearer token at %s; read it locally to authorize API requests", *tokenPath))
	}
	if *allowRemote {
		logger.Info(fmt.Sprintf("remote listener enabled at %s; TLS and access restrictions must be provided by a trusted reverse proxy", *listenAddress))
	} else {
		logger.Info(fmt.Sprintf("listening on %s (loopback only)", *listenAddress))
	}

	if model != nil {
		workerCtx, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() {
			defer close(done)
			indexMemories(workerCtx, db, model, service.IndexRequests(), logger)
		}()
		defer func() {
			cancel()
			<-done
		}()
	}

	listenErrors := make(chan error, 1)
	go func() {
		listenErrors <- httpServer.ListenAndServe()
	}()
	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := httpServer.Shutdown(shutdownCtx); err != nil {
			_ = httpServer.Close()
			return fmt.Errorf("shut down API server: %w", err)
		}
		return nil
	case err := <-listenErrors:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("serve authenticated API: %w", err)
	}
}

func loadEmbeddingModel(path string) embedding.Encoder {
	if path == "" {
		return nil
	}
	model, err := embedding.Load(path)
	if err != nil {
		slog.Warn("embedding model unavailable, using lexical memory search", "error", err)
		return nil
	}
	return model
}

func indexMemories(ctx context.Context, db *storage.DB, model embedding.Encoder, requests <-chan struct{}, logger *slog.Logger) {
	for {
		if _, err := db.IndexMemories(ctx, model); err != nil && ctx.Err() == nil {
			logger.Warn("memory indexing failed, retrying in one minute")
		}
		select {
		case <-ctx.Done():
			return
		case <-requests:
		case <-time.After(time.Minute):
		}
	}
}

func validateAPIListenAddress(address string, allowRemote bool) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("invalid API listen address: %w", err)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return errors.New("API listen host must be an explicit IP address")
	}
	if !ip.IsLoopback() && !allowRemote {
		return errors.New("non-loopback API listeners require --allow-remote and a trusted TLS reverse proxy")
	}
	return nil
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

func defaultAPIListenAddress() string { return currentConfig().APIListenAddress }

func defaultAPIToken() string                 { return currentConfig().APIToken }
func defaultTelegramApprovalBotToken() string { return currentConfig().TelegramApprovalBotToken }
func defaultTelegramOwnerID() string          { return currentConfig().TelegramOwnerID }
func defaultMasterKeyID() string              { return currentConfig().MasterKeyID }
func defaultApprovalWait() time.Duration      { return currentConfig().ApprovalWait }
func defaultAPITokenPath() string             { return currentConfig().APITokenFile }
func defaultAttachmentPath() string           { return currentConfig().AttachmentDir }
func defaultMasterKeyPath() string            { return currentConfig().MasterKeyPath }
func currentConfig() config.Config {
	cfg, err := config.Load()
	if err == nil {
		return cfg
	}
	return config.Config{
		DatabasePath:     config.DefaultDatabasePath(),
		MasterKeyPath:    config.DefaultMasterKeyPath(),
		MasterKeyID:      "local-v1",
		AttachmentDir:    config.DefaultAttachmentPath(),
		APIListenAddress: "127.0.0.1:8787",
		APITokenFile:     config.DefaultAPITokenPath(),
		ApprovalWait:     90 * time.Second,
	}
}

func defaultDatabasePath() string { return currentConfig().DatabasePath }
func printUsage() {
	fmt.Println(`PicoPersonal

Usage:
  pico-personal version
  pico-personal mcp
  pico-personal tool save_note|append_note|add_tags|manage_file|save_files (ARG_* environment)
  pico-personal tool read_note|find_file|search_content|current_datetime (ARG_* environment)
  pico-personal db migrate [--path PATH]
  pico-personal db status  [--path PATH]
  pico-personal backup create --output PATH [--db PATH] [--attachments DIR]
  pico-personal backup verify --input PATH
  pico-personal backup restore --input PATH --directory NEW_DIRECTORY
  pico-personal security init-key [--path PATH] [--key-id ID]
  pico-personal hook [--managed-tools mcp|yaml] [--db PATH] [--key-file PATH] [--key-id ID] [--context-tokens N] [--embedding-model PATH]
  pico-personal capture status [--db PATH]
  pico-personal capture retry [--db PATH] [--key-file PATH] [--limit N] [--max-attempts N] [--requeue-failed]
  pico-personal credentials set --provider NAME --name ENV_NAME --from-env SOURCE_ENV
  pico-personal credentials list [--provider NAME]
  pico-personal credentials remove --provider NAME --name ENV_NAME
  pico-personal credentials exec-mcp --provider NAME [--pass-env NAME] [--inherit-env] -- COMMAND [ARG...]
  pico-personal approvals serve [--db PATH] [--key-file PATH] [--key-id ID] [--bot-token TOKEN] [--owner-id ID]
  pico-personal api serve [--listen 127.0.0.1:8787] [--db PATH] [--key-file PATH] [--token-file PATH] [--allow-remote]

Environment:
  PICO_PERSONAL_DB   SQLite database path
  XDG_DATA_HOME      Base directory for application data
  PICO_PERSONAL_KEY_FILE Master key file path (optional)
  XDG_CONFIG_HOME    Base directory for configuration
  PICO_PERSONAL_CONTEXT_TOKENS Memory context budget (0 disables enrichment)
  PICO_PERSONAL_EMBEDDING_MODEL Local Pititinga-1 directory (empty disables embeddings)
  PICO_PERSONAL_APPROVAL_WAIT Maximum hook wait (default 90s)
  PICO_PERSONAL_TELEGRAM_APPROVAL_BOT_TOKEN Dedicated Telegram approval bot token
  PICO_PERSONAL_TELEGRAM_OWNER_ID Numeric Telegram owner user ID
  PICO_PERSONAL_API_TOKEN  Optional 256-bit base64url API bearer token
  PICO_PERSONAL_API_TOKEN_FILE API token file path
  PICO_PERSONAL_ATTACHMENTS  Attachment storage directory`)
}
