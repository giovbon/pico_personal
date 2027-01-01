package security

import (
	"regexp"
	"strings"
)

var (
	credentialAssignmentPattern = regexp.MustCompile("(?i)([\\\"']?)(api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|password|passwd|secret|authorization|token)([\\\"']?)\\s*([:=])\\s*(\\\"[^\\\"]*\\\"|'[^']*'|[^\\s,;]+)")
	bearerTokenPattern = regexp.MustCompile("(?i)\\bBearer\\s+[A-Za-z0-9._~+/=-]{12,}")
	openAITokenPattern = regexp.MustCompile("\\bsk-[A-Za-z0-9_-]{20,}\\b")
	githubTokenPattern = regexp.MustCompile("\\bgh[pousr]_[A-Za-z0-9]{20,}\\b")
	slackTokenPattern = regexp.MustCompile("\\bxox[baprs]-[A-Za-z0-9-]{20,}\\b")
	googleAPIKeyPattern = regexp.MustCompile("\\bAIza[0-9A-Za-z_-]{30,}\\b")
	awsAccessKeyPattern = regexp.MustCompile("\\bAKIA[0-9A-Z]{16}\\b")
	privateKeyPattern = regexp.MustCompile("(?s)-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----.*?-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")
	cpfCandidatePattern = regexp.MustCompile("\\b\\d{3}\\.?(?:\\d{3})\\.?(?:\\d{3})-?\\d{2}\\b")
	emailCandidatePattern = regexp.MustCompile("(?i)\\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\\.[A-Z]{2,}\\b")
)

type SanitizedText struct {
	Text           string
	Sensitive      bool
	SecretRedacted bool
}

// SanitizeText removes obvious credential material before persistence and
// identifies a small set of high-confidence personal identifiers for
// encrypted storage. It is a conservative heuristic, not a full DLP engine.
func SanitizeText(input string) SanitizedText {
	text, redacted := RedactSecrets(input)
	return SanitizedText{
		Text:           text,
		Sensitive:      ContainsSensitiveIdentifier(text),
		SecretRedacted: redacted,
	}
}

// RedactSecrets removes common API tokens, private-key blocks, bearer tokens,
// and values assigned to credential-like field names.
func RedactSecrets(input string) (string, bool) {
	text := input
	redacted := false

	// Remove recognizable token formats first. In particular, a Bearer token
	// following an Authorization field must be removed as a single value before
	// the generic key/value pass runs.
	patterns := []*regexp.Regexp{
		bearerTokenPattern,
		openAITokenPattern,
		githubTokenPattern,
		slackTokenPattern,
		googleAPIKeyPattern,
		awsAccessKeyPattern,
		privateKeyPattern,
	}
	for _, pattern := range patterns {
		if pattern.MatchString(text) {
			text = pattern.ReplaceAllString(text, "[REDACTED_SECRET]")
			redacted = true
		}
	}

	text = credentialAssignmentPattern.ReplaceAllStringFunc(text, func(match string) string {
		parts := credentialAssignmentPattern.FindStringSubmatch(match)
		if len(parts) != 6 {
			return match
		}
		redacted = true
		value := "[REDACTED]"
		if strings.HasPrefix(parts[3], "\"") {
			value = "\"[REDACTED]\""
		} else if strings.HasPrefix(parts[3], "'") {
			value = "'[REDACTED]'"
		}
		return parts[1] + parts[2] + parts[3] + parts[4] + value
	})
	return text, redacted
}

// ContainsSensitiveIdentifier recognizes CPF values with valid check digits
// and e-mail addresses. Additional classifications can be configured later.
func ContainsSensitiveIdentifier(input string) bool {
	for _, candidate := range cpfCandidatePattern.FindAllString(input, -1) {
		if validCPF(candidate) {
			return true
		}
	}
	return emailCandidatePattern.MatchString(input)
}

func validCPF(candidate string) bool {
	digits := make([]int, 0, 11)
	for _, r := range candidate {
		if r >= '0' && r <= '9' {
			digits = append(digits, int(r-'0'))
		}
	}
	if len(digits) != 11 {
		return false
	}

	allEqual := true
	for i := 1; i < len(digits); i++ {
		if digits[i] != digits[0] {
			allEqual = false
			break
		}
	}
	if allEqual {
		return false
	}

	sum := 0
	for i := 0; i < 9; i++ {
		sum += digits[i] * (10 - i)
	}
	first := (sum * 10) % 11
	if first == 10 {
		first = 0
	}
	if first != digits[9] {
		return false
	}

	sum = 0
	for i := 0; i < 10; i++ {
		sum += digits[i] * (11 - i)
	}
	second := (sum * 10) % 11
	if second == 10 {
		second = 0
	}
	return second == digits[10]
}
