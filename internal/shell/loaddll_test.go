package shell

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/sresarehumantoo/wsmancer/internal/cli"
)

func TestLoadDLLCommand(t *testing.T) {
	got := loadDLLCommand()
	for _, want := range []string{
		"[Convert]::FromBase64String($global:" + loadDLLVar + ")",
		"[System.Reflection.Assembly]::Load(",
		"Import-Module -Assembly",
	} {
		if !contains(got, want) {
			t.Errorf("loadDLLCommand() missing %q;\ngot: %s", want, got)
		}
	}
}

func contains(s, substr string) bool {
	return len(s) >= len(substr) && searchString(s, substr)
}

func searchString(s, sub string) bool {
	for i := 0; i <= len(s)-len(sub); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestCompleteDLL(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{"PowerView.dll", "SharpHound.dll", "notes.txt", "Rubeus.exe"} {
		if err := os.WriteFile(filepath.Join(dir, f), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	sh := &Shell{o: &cli.Options{Executables: dir}}

	// Bare prefix matches only .dll files in -e, case-insensitively.
	if got := sh.completeDLL("p"); !reflect.DeepEqual(got, []string{"PowerView.dll"}) {
		t.Errorf(`completeDLL("p") = %v, want [PowerView.dll]`, got)
	}
	// Empty prefix lists every .dll (sorted), never the .txt or .exe.
	if got := sh.completeDLL(""); !reflect.DeepEqual(got, []string{"PowerView.dll", "SharpHound.dll"}) {
		t.Errorf(`completeDLL("") = %v, want [PowerView.dll SharpHound.dll]`, got)
	}
}

func TestCompleteDLLFallsBackToLocal(t *testing.T) {
	sh := &Shell{o: &cli.Options{}}
	// Without -e, completeDLL falls back to LocalPaths, which returns nil for
	// a non-existent prefix rather than panicking.
	got := sh.completeDLL("/nonexistent/path/x")
	if got != nil {
		t.Errorf("expected nil for nonexistent path, got %v", got)
	}
}
