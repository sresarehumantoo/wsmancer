package session

import (
	"errors"
	"testing"
)

func TestSafeForHereString(t *testing.T) {
	cases := []struct {
		name string
		cmd  string
		want bool
	}{
		{"ordinary command", "Get-Process", true},
		{"multiline safe", "line1\nline2\nline3", true},
		{"terminator at start", "'@ | malicious", false},
		{"leading spaces before terminator", "  '@ oops", true},
		{"terminator with trailing whitespace", "'@ \t", false},
		{"terminator mid-line is safe", "echo 'something'@ here", true},
		{"empty", "", true},
		{"only newlines", "\n\n\n", true},
		{"pipe after safe quote", "echo 'hello' | sort", true},
		{"terminator on second line", "line1\n'@\nline3", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := safeForHereString(c.cmd); got != c.want {
				t.Errorf("safeForHereString(%q) = %v, want %v", c.cmd, got, c.want)
			}
		})
	}
}

func TestIsAuthError(t *testing.T) {
	auth := []struct {
		name string
		err  error
	}{
		{
			"ntlm leg1 no challenge",
			errors.New("ntlm leg1: 401 but no Negotiate challenge; server may require a different auth scheme"),
		},
		{
			"ntlm leg1 wrong status",
			errors.New("ntlm leg1: server returned HTTP 401 (expected 401 challenge)"),
		},
		{
			"access denied",
			errors.New("wsman create: HTTP 500: Access Denied"),
		},
		{
			"access is denied",
			errors.New("connect: Access is denied."),
		},
		{
			"logon failure",
			errors.New("connect: Logon failure: unknown user name or bad password"),
		},
		{
			"authentication failed",
			errors.New("connect: authentication failed"),
		},
		{
			"different auth scheme",
			errors.New("ntlm leg1: 401 but no Negotiate challenge; server may require a different auth scheme"),
		},
	}
	for _, tc := range auth {
		t.Run(tc.name, func(t *testing.T) {
			if !isAuthError(tc.err) {
				t.Errorf("isAuthError() = false for %q", tc.err)
			}
		})
	}

	notAuth := []struct {
		name string
		err  error
	}{
		{"nil", nil},
		{
			"connection reset",
			errors.New("read response: read tcp 10.0.0.2:46572->10.0.0.1:5985: read: connection reset by peer"),
		},
		{
			"i/o timeout",
			errors.New(`Post "http://10.0.0.1:5985/wsman": dial tcp 10.0.0.1:5985: i/o timeout`),
		},
		{
			"connection refused",
			errors.New("dial tcp 10.0.0.1:5985: connect: connection refused"),
		},
		{
			"dns resolution",
			errors.New("dial tcp: lookup host.example.com: no such host"),
		},
		{
			"tls handshake",
			errors.New("tls: handshake failure"),
		},
		{
			"eof",
			errors.New("read response: unexpected EOF"),
		},
	}
	for _, tc := range notAuth {
		t.Run(tc.name, func(t *testing.T) {
			if isAuthError(tc.err) {
				t.Errorf("isAuthError() = true for %q", tc.err)
			}
		})
	}
}

func TestIsAuthErrorAndNetworkErrorAreDisjoint(t *testing.T) {
	networkErrors := []error{
		errors.New("dial tcp 10.0.0.1:5985: i/o timeout"),
		errors.New("read: connection reset by peer"),
		errors.New("unexpected EOF"),
	}
	for _, err := range networkErrors {
		if isAuthError(err) {
			t.Errorf("isAuthError() = true for a network error: %v", err)
		}
	}
}
