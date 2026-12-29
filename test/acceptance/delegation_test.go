//go:build acceptance

package acceptance_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/rogpeppe/go-internal/testscript"

	"github.com/keycardai/egress-proxy/internal/delegation"
	"github.com/keycardai/egress-proxy/test/fakeas"
)

// cmdOwner decides the device authorization a delegation status names, the
// way the owner does on the zone's verification page:
//
//	owner approve|deny ZONEDIR STATUS
//
// STATUS is a file with the answer of "egress-proxy delegation status".
// ZONEDIR is the directory of the fakeas command, which holds the zone's CA
// certificate. The command posts the user code to the control route of the
// zone at 127.0.0.1:$ZONE_PORT and exports the user code as $USER_CODE.
func cmdOwner(ts *testscript.TestScript, neg bool, args []string) {
	routes := map[string]string{"approve": fakeas.ApprovePath, "deny": fakeas.DenyPath}
	if neg || len(args) != 3 || routes[args[0]] == "" {
		ts.Fatalf("usage: owner approve|deny ZONEDIR STATUS")
	}
	var status delegation.Status
	ts.Check(json.Unmarshal([]byte(ts.ReadFile(args[2])), &status))
	if status.UserCode == "" {
		ts.Fatalf("owner: %s names no user code", args[2])
	}
	roots := x509.NewCertPool()
	authority, err := os.ReadFile(filepath.Join(ts.MkAbs(args[1]), "ca.crt"))
	ts.Check(err)
	if !roots.AppendCertsFromPEM(authority) {
		ts.Fatalf("owner: %s/ca.crt holds no certificate", args[1])
	}
	client := &http.Client{
		Timeout:   waitFor,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}},
	}
	target := "https://" + net.JoinHostPort("127.0.0.1", ts.Getenv("ZONE_PORT")) + routes[args[0]]
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, target,
		strings.NewReader(url.Values{"user_code": {status.UserCode}}.Encode()))
	ts.Check(err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	ts.Check(err)
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	ts.Check(err)
	if resp.StatusCode != http.StatusNoContent {
		ts.Fatalf("owner: the zone answered %d to %s: %s", resp.StatusCode, args[0], body)
	}
	ts.Setenv("USER_CODE", status.UserCode)
}

// cmdWaitState waits until the proxy on an admin socket reports a delegation
// state:
//
//	waitstate SOCKET STATE
//
// The proxy learns the owner's decision from its next poll of the zone, so
// the script waits for the state before it sends the request that depends on
// it.
func cmdWaitState(ts *testscript.TestScript, neg bool, args []string) {
	if neg || len(args) != 2 {
		ts.Fatalf("usage: waitstate SOCKET STATE")
	}
	socket := ts.MkAbs(args[0])
	client := &http.Client{Timeout: waitFor, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		},
	}}
	defer client.CloseIdleConnections()
	wait(ts, "delegation state "+args[1], func() bool {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://admin/delegation", nil)
		ts.Check(err)
		resp, err := client.Do(req)
		if err != nil {
			return false
		}
		defer func() { _ = resp.Body.Close() }()
		var status delegation.Status
		return json.NewDecoder(resp.Body).Decode(&status) == nil && string(status.State) == args[1]
	})
}
