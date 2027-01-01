// Package tui is the local console on the first virtual terminal and the serial
// port (IPMI). It offers network setup only: no shell, no data access, no clock.
package tui

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"os/user"
	"slices"
	"strconv"
	"strings"
	"time"

	"immuti/internal/guard"
)

const (
	setupToken = "/var/lib/immuti/app/setup-token"
	resetToken = "/run/immuti/reset-token"
)

type ui struct {
	g     *guard.Client
	lines chan string
	ctx   context.Context
}

// Run shows the console until ctx ends.
func Run(ctx context.Context, socket string) error {
	u := &ui{g: guard.NewClient(socket), lines: make(chan string), ctx: ctx}
	go func() {
		sc := bufio.NewScanner(os.Stdin)
		for sc.Scan() {
			u.lines <- sc.Text()
		}
		close(u.lines)
	}()
	for ctx.Err() == nil {
		u.status()
		l, ok := u.read(30 * time.Second)
		if !ok {
			if ctx.Err() == nil && l == "eof" {
				return nil
			}
			continue
		}
		switch strings.TrimSpace(l) {
		case "1":
			u.network()
		case "2":
			u.ping()
		case "3":
			u.reset()
		case "4":
			u.power("reboot", "Neu starten")
		case "5":
			u.power("poweroff", "Herunterfahren")
		}
	}
	return nil
}

func (u *ui) read(d time.Duration) (string, bool) {
	var t <-chan time.Time
	if d > 0 {
		t = time.After(d)
	}
	select {
	case l, ok := <-u.lines:
		if !ok {
			return "eof", false
		}
		return l, true
	case <-t:
	case <-u.ctx.Done():
	}
	return "", false
}

func (u *ui) ask(q, def string) string {
	if def != "" {
		q += " [" + def + "]"
	}
	fmt.Print("  " + q + ": ")
	l, _ := u.read(5 * time.Minute)
	if l = strings.TrimSpace(l); l == "" || l == "eof" {
		return def
	}
	return l
}

func (u *ui) pause() { fmt.Print("\n  Weiter mit Enter "); u.read(time.Minute) }

func (u *ui) status() {
	var b strings.Builder
	b.WriteString("\x1b[2J\x1b[H\n  I M M U T I   Immutable Backup Storage\n  " + strings.Repeat("-", 60) + "\n")
	var st guard.SystemStatus
	if err := u.g.Call("Status", nil, &st); err != nil {
		b.WriteString("  Dienst startet noch: " + err.Error() + "\n")
	} else {
		pool := "noch nicht eingerichtet"
		if st.Pool.Exists {
			pool = st.Pool.State
		}
		sync := "nicht bestätigt"
		if st.Clock.Synced {
			sync = "NTS bestätigt"
		}
		if st.Notice != "" {
			b.WriteString("  *** " + st.Notice + " ***\n\n")
		}
		fmt.Fprintf(&b, "  Version    %s (Slot %s)\n  Hostname   %s\n  Speicher   %s\n  Zeit       %s UTC, %s\n", st.Version, strings.ToUpper(st.Update.Slot), st.Hostname, pool,
			st.Clock.Trusted.UTC().Format("2006-01-02 15:04:05"), sync)
	}
	var n guard.NetStatus
	if u.g.Call("NetGet", nil, &n) == nil {
		b.WriteString("\n  Netzwerk\n")
		for _, i := range n.Interfaces {
			state := "kein Link"
			if i.Up {
				state = "aktiv"
			}
			fmt.Fprintf(&b, "    %-12s %-10s %s\n", i.Name, state, strings.Join(i.Addrs, " "))
		}
		for _, i := range n.Interfaces {
			for _, a := range i.Addrs {
				if ip := strings.SplitN(a, "/", 2)[0]; !strings.Contains(ip, ":") {
					fmt.Fprintf(&b, "\n  Web-Konsole   https://%s\n", ip)
				}
			}
		}
	}
	if t, err := os.ReadFile(setupToken); err == nil {
		fmt.Fprintf(&b, "\n  >> Einrichtungscode: %s\n     Bitte im Browser eingeben, um den Administrator anzulegen.\n", strings.TrimSpace(string(t)))
	} else if t, err := os.ReadFile(resetToken); err == nil && len(t) > 0 {
		fmt.Fprintf(&b, "\n  >> Einmalcode für neuen Administrator: %s (30 Minuten gültig)\n", strings.TrimSpace(string(t)))
	}
	b.WriteString("\n  1 Netzwerk einrichten    2 Gateway und DNS prüfen    3 Administrator verloren\n  4 Neustart               5 Herunterfahren\n\n  Auswahl: ")
	fmt.Print(b.String())
}

func (u *ui) network() {
	var n guard.NetStatus
	if err := u.g.Call("NetGet", nil, &n); err != nil {
		fmt.Println("  " + err.Error())
		u.pause()
		return
	}
	c := guard.NetConfig{Hostname: u.ask("Hostname", n.Config.Hostname)}
	fmt.Println("\n  Schnittstellen:")
	var names []string
	for _, i := range n.Interfaces {
		if strings.HasPrefix(i.Name, "bond") {
			continue
		}
		names = append(names, i.Name)
		fmt.Printf("    %-12s %s  %d Mbit/s\n", i.Name, i.MAC, max(i.Speed, 0))
	}
	roles := []string{"all"}
	if len(names) > 1 && strings.HasPrefix(strings.ToLower(u.ask("Management und Backup-Daten trennen? (j/n)", "n")), "j") {
		roles = []string{"management", "data"}
	}
	label := map[string]string{"all": "Verbindung", "management": "Management", "data": "Backup-Daten"}
	for i, r := range roles {
		fmt.Println("\n  " + label[r])
		def := ""
		if i < len(names) {
			def = names[i]
		}
		l := guard.Link{Role: r, Members: strings.Fields(strings.ReplaceAll(u.ask("Schnittstellen (mehrere = Bond)", def), ",", " "))}
		if len(l.Members) > 1 {
			l.BondMode = u.ask("Bond-Modus (802.3ad oder active-backup)", "active-backup")
		}
		l.DHCP = !strings.HasPrefix(strings.ToLower(u.ask("Adresse per DHCP? (j/n)", "j")), "n")
		if !l.DHCP {
			l.Address = u.ask("Adresse mit Präfix, z. B. 192.168.1.10/24", "")
			l.Gateway = u.ask("Gateway (leer = keines)", "")
		}
		l.MTU, _ = strconv.Atoi(u.ask("MTU", "1500"))
		c.Links = append(c.Links, l)
	}
	if d := u.ask("DNS-Server (leer = per DHCP)", ""); d != "" {
		c.DNS = strings.Fields(strings.ReplaceAll(d, ",", " "))
	}
	if !strings.HasPrefix(strings.ToLower(u.ask("Übernehmen? (j/n)", "j")), "j") {
		return
	}
	if err := u.g.Call("NetSet", map[string]any{"config": c, "actor": "console"}, nil); err != nil {
		fmt.Println("\n  Nicht übernommen: " + err.Error())
	} else {
		fmt.Println("\n  Übernommen.")
	}
	u.pause()
}

func (u *ui) ping() {
	for _, l := range guard.NetCheck() {
		fmt.Println("  " + l)
	}
	u.pause()
}

func (u *ui) reset() {
	fmt.Println("\n  Erzeugt einen Einmalcode, mit dem im Browser ein zusätzlicher Administrator")
	fmt.Println("  angelegt wird. Gesperrte Daten bleiben gesperrt. Der Vorgang wird protokolliert.")
	if u.ask("Zum Fortfahren JA eingeben", "") != "JA" {
		return
	}
	b := make([]byte, 6)
	rand.Read(b)
	t := strings.ToUpper(hex.EncodeToString(b))
	t = t[:4] + "-" + t[4:8] + "-" + t[8:]
	gid := 0
	if g, err := user.LookupGroup("immuti"); err == nil {
		gid, _ = strconv.Atoi(g.Gid)
	}
	err := os.WriteFile(resetToken, []byte(t+"\n"), 0o660)
	if err == nil {
		err = os.Chown(resetToken, 0, gid)
	}
	if err == nil {
		err = os.Chmod(resetToken, 0o660) // the service empties it after use
	}
	if err != nil {
		fmt.Println("  " + err.Error())
	}
	u.g.Log(guard.Event{Kind: "admin.reset", Severity: "critical", Actor: "console", Msg: "Einmalcode für neuen Administrator an der lokalen Konsole erzeugt"})
	u.pause()
}

func (u *ui) power(what, label string) {
	if slices.Contains([]string{"j", "ja"}, strings.ToLower(u.ask(label+"? (j/n)", "n"))) {
		if err := u.g.Call("Power", guard.NameReq{Name: what, Actor: "console"}, nil); err != nil {
			fmt.Println("  " + err.Error())
		}
		u.pause()
	}
}
