package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/giovbon/pico_personal/internal/security"
	"github.com/giovbon/pico_personal/internal/storage"
)

func TestAPIListenAddressRequiresLoopbackByDefault(t *testing.T) {
	tests := []struct {
		name string
		address string
		allowRemote bool
		wantErr bool
	}{
		{name:"IPv4 loopback", address:"127.0.0.1:8787"},
		{name:"IPv6 loopback", address:"[::1]:8787"},
		{name:"wildcard requires explicit opt-in", address:"0.0.0.0:8787", wantErr:true},
		{name:"remote accepted only with opt-in", address:"0.0.0.0:8787", allowRemote:true},
		{name:"hostname rejected", address:"localhost:8787", wantErr:true},
		{name:"invalid address rejected", address:"not-an-address", wantErr:true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := validateAPIListenAddress(test.address, test.allowRemote)
			if (err != nil) != test.wantErr {
				t.Fatalf("validateAPIListenAddress(%q, %v) error = %v, wantErr %v",
					test.address, test.allowRemote, err, test.wantErr)
			}
		})
	}
}

func TestMCPCredentialProcessEnvironmentIsIsolatedByDefault(t *testing.T) {
	parent := []string{
		"PATH=/usr/bin",
		"HOME=/home/owner",
		"LANG=pt_BR.UTF-8",
		"OPENAI_API_KEY=parent-provider-secret",
		"PICO_PERSONAL_API_TOKEN=owner-api-secret",
		"CUSTOM_SETTING=custom-value",
		"CALENDAR_API_TOKEN=old-parent-value",
	}
	credentials := map[string][]byte{
		"CALENDAR_API_TOKEN": []byte("vault-calendar-secret"),
		"GOOGLE_REFRESH_TOKEN": []byte("vault-refresh-secret"),
	}
	env, err := buildCredentialProcessEnvironment(parent, credentials, false, nil)
	if err != nil {
		t.Fatalf("buildCredentialProcessEnvironment() error = %v", err)
	}
	values := parseEnvironmentForTest(env)
	if values["PATH"] != "/usr/bin" || values["HOME"] != "/home/owner" || values["LANG"] != "pt_BR.UTF-8" {
		t.Fatalf("safe process baseline missing: %+v", values)
	}
	if values["CALENDAR_API_TOKEN"] != "vault-calendar-secret" ||
		values["GOOGLE_REFRESH_TOKEN"] != "vault-refresh-secret" {
		t.Fatalf("vault credentials not injected into child environment: %+v", values)
	}
	if _, ok := values["OPENAI_API_KEY"]; ok {
		t.Fatal("unrelated model provider secret was inherited by the MCP child")
	}
	if _, ok := values["PICO_PERSONAL_API_TOKEN"]; ok {
		t.Fatal("PicoPersonal API bearer token was inherited by the MCP child")
	}
	if values["CUSTOM_SETTING"] != "" {
		t.Fatal("non-allowlisted parent setting was inherited without opt-in")
	}
}

func TestMCPCredentialProcessEnvironmentSupportsExplicitPassThrough(t *testing.T) {
	parent := []string{
		"PATH=/usr/bin",
		"CUSTOM_SETTING=custom-value",
		"OPENAI_API_KEY=parent-provider-secret",
	}
	credentials := map[string][]byte{"CALENDAR_API_TOKEN":[]byte("vault-secret")}
	env, err := buildCredentialProcessEnvironment(parent, credentials, false, []string{"CUSTOM_SETTING"})
	if err != nil {
		t.Fatalf("buildCredentialProcessEnvironment(pass-env) error = %v", err)
	}
	values := parseEnvironmentForTest(env)
	if values["CUSTOM_SETTING"] != "custom-value" {
		t.Fatalf("explicit pass-through missing: %+v", values)
	}
	if _, ok := values["OPENAI_API_KEY"]; ok {
		t.Fatal("unrequested provider secret was inherited")
	}
	if values["CALENDAR_API_TOKEN"] != "vault-secret" {
		t.Fatal("vault credential was not injected")
	}
	if _, err := buildCredentialProcessEnvironment(parent, credentials, false, []string{"PATH"}); err == nil {
		t.Fatal("reserved PATH was accepted as an explicit pass-through")
	}
	if _, err := buildCredentialProcessEnvironment(parent, credentials, false, []string{"MISSING_SETTING"}); err == nil {
		t.Fatal("missing pass-through variable was silently ignored")
	}
}

func TestMCPCredentialProcessEnvironmentRequiresExplicitFullInheritance(t *testing.T) {
	parent := []string{
		"PATH=/usr/bin",
		"OPENAI_API_KEY=parent-provider-secret",
		"PICO_PERSONAL_API_TOKEN=owner-api-secret",
	}
	env, err := buildCredentialProcessEnvironment(parent, nil, true, nil)
	if err != nil {
		t.Fatalf("buildCredentialProcessEnvironment(inherit) error = %v", err)
	}
	values := parseEnvironmentForTest(env)
	if values["OPENAI_API_KEY"] != "parent-provider-secret" ||
		values["PICO_PERSONAL_API_TOKEN"] != "owner-api-secret" {
		t.Fatalf("explicit full inheritance did not preserve parent environment: %+v", values)
	}
}

func TestMCPCredentialProcessEnvironmentRejectsInvalidCredentialValues(t *testing.T) {
	parent := []string{"PATH=/usr/bin"}
	for name, value := range map[string][]byte{
		"LD_PRELOAD": []byte("bad"),
		"CALENDAR_API_TOKEN": []byte{'a', 0, 'b'},
		"EMPTY_TOKEN": nil,
	} {
		if _, err := buildCredentialProcessEnvironment(parent, map[string][]byte{name:value}, false, nil); err == nil {
			t.Errorf("invalid credential %q was accepted", name)
		}
	}
}

func parseEnvironmentForTest(entries []string) map[string]string {
	values := make(map[string]string)
	for _, entry := range entries {
		key, value, ok := strings.Cut(entry, "=")
		if ok {
			values[key] = value
		}
	}
	return values
}

func TestCredentialSetImportsFromEnvironmentAndEncryptsValue(t *testing.T) {
	t.Setenv("PICO_IMPORT_CALENDAR_TOKEN", "calendar-token-from-environment")
	root := t.TempDir()
	dbPath := filepath.Join(root, "credentials.db")
	keyPath := filepath.Join(root, "config", "master.key")
	const keyID = "credential-cli-test-v1"

	err := runCredentialSet(context.Background(), []string{
		"--provider", "calendar",
		"--name", "CALENDAR_API_TOKEN",
		"--from-env", "PICO_IMPORT_CALENDAR_TOKEN",
		"--db", dbPath,
		"--key-file", keyPath,
		"--key-id", keyID,
	})
	if err != nil {
		t.Fatalf("runCredentialSet() error = %v", err)
	}
	if _, ok := os.LookupEnv("PICO_IMPORT_CALENDAR_TOKEN"); ok {
		t.Fatal("temporary credential import environment variable was not cleared")
	}

	db, err := storage.Open(context.Background(), dbPath)
	if err != nil {
		t.Fatalf("storage.Open() error = %v", err)
	}
	defer db.Close()
	keyring, err := security.LoadOrCreate(keyPath, keyID)
	if err != nil {
		t.Fatalf("LoadOrCreate() error = %v", err)
	}
	values, err := db.ResolveCredentialEnvironment(context.Background(), "calendar", keyring)
	if err != nil {
		t.Fatalf("ResolveCredentialEnvironment() error = %v", err)
	}
	defer wipeCredentialMap(values)
	if !bytes.Equal(values["CALENDAR_API_TOKEN"], []byte("calendar-token-from-environment")) {
		t.Fatal("credential CLI did not import the expected environment value")
	}
}
