package googleauth

import (
	"testing"
	"time"
)

func tokenEntry(alias string, n int) TokenEntry {
	return TokenEntry{
		Alias:       alias,
		AccessToken: "token-" + alias,
		Expiry:      time.Now().Add(time.Duration(n) * time.Hour),
	}
}

func TestSetTokenAppendsWhenAliasAbsent(t *testing.T) {
	acct := &Account{Account: "test@google.com"}
	got := acct.SetToken(tokenEntry(TokenAliasGoogleReadonly, 1))

	if len(acct.Tokens) != 1 {
		t.Fatalf("len(Tokens) = %d, want 1", len(acct.Tokens))
	}
	if got != &acct.Tokens[0] {
		t.Fatal("SetToken() returned entry not stored in account")
	}
	if got.Alias != TokenAliasGoogleReadonly {
		t.Fatalf("stored alias = %q, want %q", got.Alias, TokenAliasGoogleReadonly)
	}
}

func TestSetTokenReplacesExistingAlias(t *testing.T) {
	acct := &Account{Account: "test@google.com"}
	acct.SetToken(tokenEntry(TokenAliasGoogleReadonly, 1))

	replacement := tokenEntry(TokenAliasGoogleReadonly, 2)
	replacement.RefreshToken = "refresh-2"
	got := acct.SetToken(replacement)

	if len(acct.Tokens) != 1 {
		t.Fatalf("len(Tokens) = %d, want 1 (replacement, not append)", len(acct.Tokens))
	}
	if got != &acct.Tokens[0] {
		t.Fatal("SetToken() returned entry not stored in account")
	}
	if got.RefreshToken != "refresh-2" {
		t.Fatalf("stored refresh token = %q, want %q (old entry not replaced)", got.RefreshToken, "refresh-2")
	}
}

func TestSetTokenKeepsOtherAliases(t *testing.T) {
	acct := &Account{Account: "test@google.com"}
	acct.SetToken(tokenEntry("alias-a", 1))
	acct.SetToken(tokenEntry("alias-b", 2))

	got := acct.SetToken(tokenEntry("alias-a", 3))

	if len(acct.Tokens) != 2 {
		t.Fatalf("len(Tokens) = %d, want 2", len(acct.Tokens))
	}
	if got.Alias != "alias-a" {
		t.Fatalf("stored alias = %q, want alias-a", got.Alias)
	}
	if b := acct.FindToken("alias-b"); b == nil {
		t.Fatal("FindToken(alias-b) = nil, want preserved entry")
	}
}

func TestSetTokenMultipleDistinctAliasesAppend(t *testing.T) {
	acct := &Account{Account: "test@google.com"}
	for i := 0; i < 3; i++ {
		acct.SetToken(tokenEntry(TokenAliasGoogleReadonly, i))
	}
	if len(acct.Tokens) != 1 {
		t.Fatalf("len(Tokens) = %d, want 1 after repeated same-alias SetToken", len(acct.Tokens))
	}

	acct.SetToken(tokenEntry("alias-other", 4))
	if len(acct.Tokens) != 2 {
		t.Fatalf("len(Tokens) = %d, want 2 after adding distinct alias", len(acct.Tokens))
	}
}
