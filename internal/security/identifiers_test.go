package security

import (
	"bytes"
	"testing"
)


func TestTokenIsStableAndDomainSeparated(t *testing.T) {
	ring, err := NewKeyring("local-v1", bytes.Repeat([]byte{0x5a}, 32))
	if err != nil {
		t.Fatalf("NewKeyring() error = %v", err)
	}

	first, err := ring.Token("conversation", "telegram:chat-123")
	if err != nil {
		t.Fatalf("Token() error = %v", err)
	}
	second, err := ring.Token("conversation", "telegram:chat-123")
	if err != nil {
		t.Fatalf("Token() second call error = %v", err)
	}
	otherDomain, err := ring.Token("attachment", "telegram:chat-123")
	if err != nil {
		t.Fatalf("Token() other domain error = %v", err)
	}
	if first != second {
		t.Fatal("Token() is not stable for the same domain and value")
	}
	if first == otherDomain {
		t.Fatal("Token() did not separate different domains")
	}
	if first == "telegram:chat-123" || len(first) < 64 {
		t.Fatal("Token() did not return an opaque pseudonym")
	}
}

func TestTokenChangesWithMasterKey(t *testing.T) {
	firstRing, err := NewKeyring("local-v1", bytes.Repeat([]byte{0x11}, 32))
	if err != nil {
		t.Fatalf("first NewKeyring() error = %v", err)
	}
	secondRing, err := NewKeyring("local-v1", bytes.Repeat([]byte{0x22}, 32))
	if err != nil {
		t.Fatalf("second NewKeyring() error = %v", err)
	}
	first, err := firstRing.Token("conversation", "same-id")
	if err != nil {
		t.Fatalf("first Token() error = %v", err)
	}
	second, err := secondRing.Token("conversation", "same-id")
	if err != nil {
		t.Fatalf("second Token() error = %v", err)
	}
	if first == second {
		t.Fatal("Token() was identical for different master keys")
	}
}
