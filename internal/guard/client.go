package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"time"
)

// Client talks to the guard over its unix socket.
type Client struct{ c *http.Client }

func NewClient(socket string) *Client {
	return &Client{&http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		},
		MaxIdleConns: 256, MaxIdleConnsPerHost: 256, IdleConnTimeout: time.Minute,
	}}}
}

func (c *Client) post(path, actor string, body io.Reader, out any) error {
	req, _ := http.NewRequest("POST", "http://guard"+path, body)
	req.Header.Set("X-Actor", actor)
	res, err := c.c.Do(req)
	if err != nil {
		return errf(CodeInternal, "Wächterdienst nicht erreichbar: %v", err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		return err
	}
	if res.StatusCode != 200 {
		var e Error
		if json.Unmarshal(b, &e) != nil || e.Code == "" {
			return errf(CodeInternal, "Wächterdienst: Status %d", res.StatusCode)
		}
		return &e
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(b, out)
}

// Call invokes a method; in and out may be nil.
func (c *Client) Call(method string, in, out any) error {
	var body []byte
	if in != nil {
		var err error
		if body, err = json.Marshal(in); err != nil {
			return err
		}
	}
	return c.post("/rpc/"+method, "", bytes.NewReader(body), out)
}

// Update streams a bundle to the guard.
func (c *Client) Update(actor string, r io.Reader) (string, error) {
	var out struct{ Version string }
	err := c.post("/update", actor, r, &out)
	return out.Version, err
}

// Log appends an audit event and ignores transport errors.
func (c *Client) Log(e Event) { c.Call("AuditAppend", e, nil) }
