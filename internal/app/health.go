package app

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"time"

	"immuti/internal/guard"
)

// Health reports whether the guard and the web service work. It decides whether
// a freshly installed version is kept.
func Health(socket string) error {
	var st guard.SystemStatus
	if err := guard.NewClient(socket).Call("Status", nil, &st); err != nil {
		return err
	}
	if st.Pool.State == "UNAVAIL" {
		return fmt.Errorf("pool: %s", st.Pool.StatusMsg)
	}
	// Local liveness probe; the certificate may be issued for another name.
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	res, err := c.Get("https://127.0.0.1/api/v1/setup")
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return fmt.Errorf("web service: status %d", res.StatusCode)
	}
	return nil
}
