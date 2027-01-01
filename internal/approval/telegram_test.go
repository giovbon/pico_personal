package approval

import "testing"

func TestParseApprovalCallback(t *testing.T) {
	validID := "apr_0123456789abcdef0123456789abcdef"
	tests := []struct {
		name string
		data string
		wantAction string
		wantOK bool
	}{
		{name: "approve", data: "a:" + validID, wantAction: "approve", wantOK: true},
		{name: "reject", data: "r:" + validID, wantAction: "reject", wantOK: true},
		{name: "unknown action", data: "x:" + validID},
		{name: "missing ID", data: "a:"},
		{name: "wrong prefix", data: "a:grant_0123456789abcdef0123456789abcdef"},
		{name: "malformed hex", data: "a:apr_0123456789abcdef0123456789abcdeg"},
		{name: "extra separator", data: "a:" + validID + ":other"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			action, id, ok := parseApprovalCallback(test.data)
			if ok != test.wantOK {
				t.Fatalf("parseApprovalCallback() ok=%v, want %v", ok, test.wantOK)
			}
			if test.wantOK && (action != test.wantAction || id != validID) {
				t.Fatalf("parseApprovalCallback() = %q, %q; want %q, %q", action, id, test.wantAction, validID)
			}
		})
	}
}

func TestTelegramApprovalCallbackRequiresOwnerInPrivateChat(t *testing.T) {
	const ownerID int64 = 123456789
	ownerPrivate := &telegramCallbackQuery{
		From: telegramUser{ID: ownerID},
		Message: &telegramMessage{Chat: telegramChat{ID: ownerID, Type: "private"}},
	}
	if !isOwnerPrivateCallback(ownerPrivate, ownerID) {
		t.Fatal("owner callback in the private chat was rejected")
	}

	attacker := *ownerPrivate
	attacker.From.ID = ownerID + 1
	if isOwnerPrivateCallback(&attacker, ownerID) {
		t.Fatal("callback from another Telegram user was accepted")
	}

	groupMessage := *ownerPrivate
	groupMessage.Message = &telegramMessage{Chat: telegramChat{ID: -100123, Type: "supergroup"}}
	if isOwnerPrivateCallback(&groupMessage, ownerID) {
		t.Fatal("callback from a group was accepted")
	}

	otherPrivateChat := *ownerPrivate
	otherPrivateChat.Message = &telegramMessage{Chat: telegramChat{ID: ownerID + 1, Type: "private"}}
	if isOwnerPrivateCallback(&otherPrivateChat, ownerID) {
		t.Fatal("callback from another private chat was accepted")
	}
	if isOwnerPrivateCallback(nil, ownerID) {
		t.Fatal("nil callback was accepted")
	}
}

func TestNormalizeTelegramOwnerID(t *testing.T) {
	got, err := normalizeOwnerID(" 123456 ")
	if err != nil || got != "123456" {
		t.Fatalf("normalizeOwnerID() = %q, %v", got, err)
	}
	for _, invalid := range []string{"", "0", "-1", "user", "123 456"} {
		if _, err := normalizeOwnerID(invalid); err == nil {
			t.Fatalf("normalizeOwnerID(%q) succeeded; want error", invalid)
		}
	}
}
