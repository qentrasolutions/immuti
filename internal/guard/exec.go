package guard

import (
	"bytes"
	"context"
	"os/exec"
	"strings"
	"time"
)

// run executes a program without a shell and returns stdout.
func run(timeout time.Duration, name string, args ...string) (string, error) {
	return runIn(timeout, "", name, args...)
}

func runIn(timeout time.Duration, stdin, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "TZ=UTC"}
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if msg == "" {
			msg = err.Error()
		}
		return out.String(), errf(CodeInternal, "%s: %s", name, msg)
	}
	return out.String(), nil
}
