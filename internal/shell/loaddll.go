package shell

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/sresarehumantoo/wsmancer/internal/complete"
	"github.com/sresarehumantoo/wsmancer/internal/output"
)

// loadDLLVar is the global that holds the base64 DLL while it is streamed to
// the target in envelope-sized chunks.
const loadDLLVar = "__ewdll"

const cleanupLoadDLLVar = `Remove-Variable ` + loadDLLVar + ` -Scope Global -ErrorAction SilentlyContinue`

// loadDLL implements `loaddll <local .dll>`: read a local .NET DLL, stream it
// to the target as base64, then load it as a PowerShell module in memory via
// .NET Reflection. The DLL bytes stay in memory and are never written to disk
// on the target.
func (sh *Shell) loadDLL(ctx context.Context, sigs <-chan os.Signal, line string) error {
	args := splitArgs(line)[1:]
	if len(args) == 0 {
		return errors.New(`usage: loaddll <local .NET DLL>`)
	}
	if len(args) > 1 {
		return errors.New(`usage: loaddll <local .NET DLL>   (one argument only)`)
	}

	dll, err := sh.resolveExecutable(args[0])
	if err != nil {
		return err
	}
	data, err := os.ReadFile(dll)
	if err != nil {
		return err
	}
	if len(data) == 0 {
		return fmt.Errorf("%s is empty", dll)
	}

	b64 := base64.StdEncoding.EncodeToString(data)
	if err := sh.sendB64Var(ctx, sigs, loadDLLVar, b64); err != nil {
		_, _ = sh.s.RunRaw(ctx, cleanupLoadDLLVar)
		return fmt.Errorf("sending %s: %w", filepath.Base(dll), err)
	}

	sh.log.Event("[loaddll] %s (%d bytes)", dll, len(data))
	if !sh.json && !sh.quiet {
		fmt.Fprintf(sh.out, "%s loading %s (%d bytes) as module\n",
			sh.c.Blue("Info:"), filepath.Base(dll), len(data))
	}

	res, err := sh.s.RunRaw(ctx, loadDLLCommand())
	_, _ = sh.s.RunRaw(ctx, cleanupLoadDLLVar)
	if err != nil {
		return fmt.Errorf("loading %s: %w", filepath.Base(dll), err)
	}
	if len(res.Errors) > 0 {
		return fmt.Errorf("loading %s: %s", filepath.Base(dll),
			sanitizeTerminal(output.Text(res.Errors[0])))
	}

	sh.invalidateRemoteCommands()
	return nil
}

// loadDLLCommand builds the PowerShell that reflection-loads a DLL from the
// base64 variable and imports it as a module. The assembly stays in memory.
func loadDLLCommand() string {
	return fmt.Sprintf(
		`$__ewdllBytes = [Convert]::FromBase64String($global:%s); `+
			`$__ewdllAsm = [System.Reflection.Assembly]::Load($__ewdllBytes); `+
			`Import-Module -Assembly $__ewdllAsm; `+
			`Remove-Variable __ewdllBytes, __ewdllAsm -ErrorAction SilentlyContinue`,
		loadDLLVar)
}

// completeDLL completes the DLL argument of loaddll. Like completeExecutable, a
// bare name is offered from the -e/--executables directory (its .dll files); a
// path-shaped word falls back to the local filesystem.
func (sh *Shell) completeDLL(word string) []string {
	if sh.o.Executables == "" || strings.ContainsAny(word, `/\`) {
		return complete.LocalPaths(word)
	}
	ents, err := os.ReadDir(sh.o.Executables)
	if err != nil {
		return nil
	}
	lw := strings.ToLower(word)
	var out []string
	for _, e := range ents {
		if e.IsDir() || !strings.EqualFold(filepath.Ext(e.Name()), ".dll") {
			continue
		}
		if strings.HasPrefix(strings.ToLower(e.Name()), lw) {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out
}
