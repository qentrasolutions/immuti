// Command immuti contains all services of the appliance.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"immuti/internal/app"
	"immuti/internal/guard"
	"immuti/internal/tui"
)

var version = "0.0.0"

const usage = `usage: immuti <command> [flags]

  guard     privileged service: WORM, ZFS, Samba, clock, updates
  serve     unprivileged service: web console, REST API, S3
  console   local text console for the initial setup
  health    check that both services answer
  bundle    create a signed update bundle
  keygen    create an update signing key
  version
`

func main() {
	log.SetFlags(0)
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	cmd, args := os.Args[1], os.Args[2:]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	mount := fs.String("mount", "/immuti", "pool mountpoint")
	socket := fs.String("socket", "/run/immuti/guard.sock", "guard socket")
	var err error
	switch cmd {
	case "guard":
		state := fs.String("state", "/var/lib/immuti/guard", "state directory")
		extra := fs.String("extrausers", "/var/lib/extrausers", "directory of the SMB accounts")
		user := fs.String("user", "immuti", "account of the unprivileged service")
		dev := fs.Bool("dev", false, "emulate the pool with directories; for development only")
		fs.Parse(args)
		var g *guard.Guard
		if g, err = guard.New(guard.Config{Version: version, State: *state, Mount: *mount, Socket: *socket, Extra: *extra, User: *user, Dev: *dev}); err == nil {
			err = g.Serve(ctx)
		}
	case "serve":
		state := fs.String("state", "/var/lib/immuti/app", "state directory")
		web := fs.String("web", ":443", "console and API address")
		s3 := fs.String("s3", ":9000", "S3 address")
		tls12 := fs.Bool("s3-tls12", false, "also accept TLS 1.2 on the S3 port, for old clients")
		reset := fs.String("reset-token", "/run/immuti/reset-token", "file with the administrator reset code")
		fs.Parse(args)
		var a *app.App
		if a, err = app.New(app.Config{Version: version, State: *state, Mount: *mount, Socket: *socket, Web: *web, S3: *s3, S3TLS12: *tls12, ResetTok: *reset}); err == nil {
			err = a.Run(ctx)
		}
	case "console":
		fs.Parse(args)
		err = tui.Run(ctx, *socket)
	case "health":
		fs.Parse(args)
		err = app.Health(*socket)
	case "bundle":
		err = guard.BuildBundle(args)
	case "keygen":
		err = guard.Keygen(args)
	case "version":
		fmt.Println(version)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		log.Fatal(err)
	}
}
