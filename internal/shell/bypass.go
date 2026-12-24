package shell

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/sresarehumantoo/wsmancer/internal/output"
)

func (sh *Shell) runBypassSteps(ctx context.Context, sigs <-chan os.Signal, steps []string, cancelMsg string, marker string) (markerSeen bool, err error) {
	for i, step := range steps {
		if strings.TrimSpace(step) == "" {
			continue
		}
		res, err := sh.s.RunRaw(ctx, step)
		if err != nil {
			return markerSeen, fmt.Errorf("step %d/%d: %w", i+1, len(steps), err)
		}
		if len(res.Errors) > 0 {
			return markerSeen, fmt.Errorf("step %d/%d: %s", i+1, len(steps),
				sanitizeTerminal(output.Text(res.Errors[0])))
		}
		for _, v := range res.Output {
			if s := strings.TrimSpace(output.Text(v)); s != "" {
				if marker != "" && s == marker {
					markerSeen = true
					continue
				}
				return markerSeen, fmt.Errorf("step %d/%d: %s", i+1, len(steps), sanitizeTerminal(s))
			}
		}
		if i == len(steps)-1 {
			break
		}
		select {
		case <-sigs:
			if !sh.json {
				fmt.Fprintln(sh.out, sh.c.Yellow(cancelMsg))
			}
			return markerSeen, errPayloadCanceled
		case <-time.After(bypassStepPause):
		}
	}
	return markerSeen, nil
}
