package security

import (
	"strings"
	"testing"
)

func TestRedactSecretsPreservesJSONShape(t *testing.T) {
	input := `{"api_key":"secret-value-123","name":"project"}`
	got, changed := RedactSecrets(input)
	if !changed {
		t.Fatal("RedactSecrets() did not report a redaction")
	}
	if strings.Contains(got, "secret-value-123") {
		t.Fatal("RedactSecrets() left the secret value in output")
	}
	if !strings.Contains(got, `"api_key":"[REDACTED]"`) {
		t.Fatalf("RedactSecrets() = %s, expected JSON-shaped redaction", got)
	}
}

func TestRedactKnownTokenFormats(t *testing.T) {
	input := "Authorization: Bearer abcdefghijklmnopqrstuvwxyz123456 ghp_012345678901234567890123456789"
	got, changed := RedactSecrets(input)
	if !changed || strings.Contains(got, "abcdefghijklmnopqrstuvwxyz123456") || strings.Contains(got, "ghp_012345678901234567890123456789") {
		t.Fatalf("RedactSecrets() = %q, changed=%v", got, changed)
	}
}

func TestSanitizeTextClassifiesSensitiveIdentifiers(t *testing.T) {
	got := SanitizeText("Contato: pessoa@example.com")
	if !got.Sensitive {
		t.Fatal("SanitizeText() did not classify an e-mail address as sensitive")
	}

	cpf := SanitizeText("CPF 529.982.247-25")
	if !cpf.Sensitive {
		t.Fatal("SanitizeText() did not classify a valid CPF as sensitive")
	}

	invalid := SanitizeText("CPF 111.111.111-11")
	if invalid.Sensitive {
		t.Fatal("SanitizeText() classified an invalid repeated-digit CPF as sensitive")
	}
}

func TestSanitizeTextRedactsSecretBeforeClassification(t *testing.T) {
	got := SanitizeText("api_key=sk-abcdefghijklmnopqrstuvwxyz123456")
	if !got.SecretRedacted {
		t.Fatal("SanitizeText() did not report a secret redaction")
	}
	if strings.Contains(got.Text, "sk-abcdefghijklmnopqrstuvwxyz123456") {
		t.Fatal("SanitizeText() retained the secret")
	}
}
