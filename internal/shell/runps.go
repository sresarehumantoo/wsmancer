package shell

import (
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
)

// runPS implements `runps <local .ps1>`: read a local PowerShell script, send
// it to the target and execute it in a child scope so its functions and
// variables do not persist in the runspace. This is the "run once and discard"
// counterpart to the `-s` script-loading mechanism, which dot-sources and
// deliberately keeps definitions alive.
//
// The script is wrapped in `& { ... }` so it runs in its own scope: variables
// assigned and functions defined inside the block are discarded when it
// returns. The output streams back normally.
func (sh *Shell) runPS(ctx context.Context, sigs <-chan os.Signal, line string) error {
	args := splitArgs(line)[1:]
	if len(args) != 1 {
		return fmt.Errorf("usage: runps <local .ps1 file>")
	}

	path := args[0]
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if len(data) == 0 {
		return fmt.Errorf("%s is empty", path)
	}

	b64 := base64.StdEncoding.EncodeToString(data)
	if err := sh.sendB64Var(ctx, sigs, "__wsm", b64); err != nil {
		_, _ = sh.s.RunRaw(ctx, cleanupScriptVar)
		return fmt.Errorf("sending %s: %w", filepath.Base(path), err)
	}

	run := `& { Invoke-Expression ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($global:__wsm))) }`
	defer func() { _, _ = sh.s.RunRaw(ctx, cleanupScriptVar) }()

	sh.log.Event("[runps] %s (%d bytes)", path, len(data))
	return sh.executeAs(ctx, sigs, run, "runps "+filepath.Base(path))
}
