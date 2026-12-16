package coretest

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func nativeBinary(t *testing.T) string {
	t.Helper()
	name := os.Getenv("SMARTDNS_C11_BINARY")
	if name == "" {
		t.Skip("set SMARTDNS_C11_BINARY for native core tests")
	}
	path, err := filepath.Abs(name)
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func launchNative(t *testing.T, binary, config string) (*http.Client, func()) {
	t.Helper()
	command := exec.Command(binary, "-c", config)
	command.Env = append(os.Environ(), "SDM_NO_NETWORK_PROBES=1")
	var output bytes.Buffer
	command.Stderr = &output
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	stopped := false
	stop := func() {
		if stopped {
			return
		}
		stopped = true
		command.Process.Signal(os.Interrupt)
		command.Wait()
		if text := output.String(); strings.Contains(text, "Sanitizer") || strings.Contains(text, "runtime error:") {
			t.Errorf("native instrumentation failure\n%s", text)
		}
	}
	t.Cleanup(stop)
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", config+".sock")
	}}
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second}
	t.Cleanup(transport.CloseIdleConnections)
	for i := 0; i < 100; i++ {
		response, err := client.Get("http://localhost/snapshot?summary=1")
		if err == nil {
			response.Body.Close()
			if response.StatusCode == 200 {
				return client, stop
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	stop()
	t.Fatalf("native service not ready\n%s", output.String())
	return nil, nil
}

func TestNativeGrokProfiles(t *testing.T) {
	binary := nativeBinary(t)
	dir := t.TempDir()
	write := func(name, contents string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	hosts := write("active.hosts", "# smartdns-group chatgpt.com chat\n# smartdns-group-ai chat 1\n"+
		"# smartdns-group grok.com grok\n# smartdns-group-ai grok 40\n"+
		"# smartdns-group *.grok.com mixed\n# smartdns-group-ai mixed 79\n")
	write("active.hosts.dns-ai.json", `{"1":{"url":"https://previous.example.net/dns-query"},`+
		`"40":{"url":"https://grok.example.net/dns-query"},"79":{"url":"tls://mixed.example.net"}}`)
	port, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := port.Addr().String()
	port.Close()
	config := write("dns.conf", fmt.Sprintf("listen %s\nhosts %s\nupstream https://192.0.2.1/dns-query\n", address, hosts))
	control, stop := launchNative(t, binary, config)
	defer stop()
	r, err := control.Get("http://localhost/ai-profiles")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	var state struct {
		Legacy uint64 `json:"profiles"`
		Grok   uint64 `json:"profiles_grok"`
		Chat   string `json:"1"`
		Web    string `json:"40"`
		Mixed  string `json:"79"`
	}
	if err := json.NewDecoder(r.Body).Decode(&state); err != nil {
		t.Fatal(err)
	}
	if r.StatusCode != 200 || state.Legacy != 1<<1 || state.Grok != (1|uint64(1)<<39) ||
		state.Chat != "https://previous.example.net/dns-query" || state.Web != "https://grok.example.net/dns-query" ||
		state.Mixed != "tls://mixed.example.net" {
		t.Fatalf("legacy and Grok profiles did not load together: %+v", state)
	}
}

func TestNativeGatewayPolicyAndNTP(t *testing.T) {
	binary := nativeBinary(t)
	dir := t.TempDir()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certificate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Native DNS test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage:    x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    []string{"location.cloudflare-gateway.com"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.IPv6loopback},
	}
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, public, private)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := x509.MarshalPKCS8PrivateKey(private)
	pair, err := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
	if err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(dir, "ca.pem")
	os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600)
	var failed atomic.Bool
	var fallbackCalls atomic.Int64
	newServer := func(fallback bool) *httptest.Server {
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !fallback && failed.Load() {
				w.WriteHeader(503)
				return
			}
			if fallback {
				fallbackCalls.Add(1)
			}
			wire, _ := io.ReadAll(r.Body)
			q := new(dns.Msg)
			if q.Unpack(wire) != nil || len(q.Question) != 1 {
				w.WriteHeader(400)
				return
			}
			if fallback && q.Question[0].Name == "failure.routed.test." {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			answer := new(dns.Msg).SetReply(q)
			if q.Question[0].Name == "blocked.test." {
				answer.Rcode = dns.RcodeNameError
			} else {
				address := "203.0.113.50"
				if fallback {
					address = "4.4.4.4"
				}
				answer.Answer = []dns.RR{&dns.A{
					Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.ParseIP(address),
				}}
			}
			wire, _ = answer.Pack()
			w.Header().Set("Content-Type", "application/dns-message")
			w.Write(wire)
		}))
		server.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
		server.Listener.Close()
		server.Listener, err = net.Listen("tcp6", "[::1]:0")
		if err != nil {
			t.Fatal(err)
		}
		server.StartTLS()
		t.Cleanup(server.Close)
		return server
	}
	gateway, fallback := newServer(false), newServer(true)
	dotSocket, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	var dotFailed atomic.Bool
	dot := &dns.Server{Listener: tls.NewListener(dotSocket, &tls.Config{Certificates: []tls.Certificate{pair}}),
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
			if dotFailed.Load() {
				w.Close()
				return
			}
			answer := new(dns.Msg).SetReply(q)
			if q.Question[0].Qtype == dns.TypeA {
				answer.Answer = []dns.RR{&dns.A{
					Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.ParseIP("203.0.113.51"),
				}}
			}
			w.WriteMsg(answer)
		})}
	go dot.ActivateAndServe()
	defer dot.Shutdown()
	bootstrapSocket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var clockCalls atomic.Int64
	bootstrap := &dns.Server{PacketConn: bootstrapSocket, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		answer := new(dns.Msg).SetReply(q)
		address := "192.0.2.1"
		if q.Question[0].Name == "ai-down.example.net." || q.Question[0].Name == "ai-new.example.net." {
			address = "127.0.0.1"
		}
		if q.Question[0].Name == "clock.example.org." {
			clockCalls.Add(1)
			address = "9.9.9.9"
		}
		if q.Question[0].Qtype == dns.TypeA {
			answer.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP(address),
			}}
		} else if q.Question[0].Qtype == dns.TypeAAAA {
			answer.Answer = []dns.RR{&dns.AAAA{
				Hdr:  dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60},
				AAAA: net.IPv6loopback,
			}}
		}
		w.WriteMsg(answer)
	})}
	go bootstrap.ActivateAndServe()
	defer bootstrap.Shutdown()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()
	hosts, config := filepath.Join(dir, "hosts"), filepath.Join(dir, "dns.conf")
	os.WriteFile(hosts, []byte("1.1.1.1 local.test\n"), 0600)
	_, gatewayPort, _ := net.SplitHostPort(strings.TrimPrefix(gateway.URL, "https://"))
	dotPort := dotSocket.Addr().(*net.TCPAddr).Port
	var extraGateway string
	writeConfig := func(allowFallback, local bool) {
		text := fmt.Sprintf("listen %s\nhosts %s\nupstream %s/dns-query\nbootstrap %s\n"+
			"dns_profile gateway\ngateway_endpoint https://location.cloudflare-gateway.com:%s/dns-query\n"+
			"gateway_local %t\ngateway_fallback %t\nntp_bootstrap off\nntp_bootstrap clock.example.org\nca_file %s\n",
			address, hosts, fallback.URL, bootstrapSocket.LocalAddr(), gatewayPort, local, allowFallback, ca) + extraGateway
		if err := os.WriteFile(config, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	query := func(name string, code int, ip string) {
		t.Helper()
		client := &dns.Client{Timeout: 5 * time.Second}
		answer, _, err := client.Exchange(new(dns.Msg).SetQuestion(name, dns.TypeA), address)
		if err != nil || answer == nil || answer.Rcode != code {
			t.Fatalf("%s: %v, %v", name, answer, err)
		}
		if ip != "" && (len(answer.Answer) != 1 || answer.Answer[0].(*dns.A).A.String() != ip) {
			t.Fatalf("%s: wrong answer %v", name, answer)
		}
	}
	writeConfig(false, false)
	control, stop := launchNative(t, binary, config)
	query("local.test.", dns.RcodeSuccess, "203.0.113.50")
	query("blocked.test.", dns.RcodeNameError, "")
	failed.Store(true)
	query("failure.test.", dns.RcodeServerFailure, "")
	query("clock.example.org.", dns.RcodeSuccess, "9.9.9.9")
	clocks := clockCalls.Load()
	query("evil.clock.example.org.", dns.RcodeServerFailure, "")
	if clocks != clockCalls.Load() || fallbackCalls.Load() != 0 {
		t.Fatal("strict Gateway or exact NTP allowlist was bypassed")
	}
	response, err := control.Get("http://localhost/snapshot?summary=1")
	if err != nil {
		t.Fatal(err)
	}
	var state struct{ Total int }
	err = json.NewDecoder(response.Body).Decode(&state)
	response.Body.Close()
	if err != nil || state.Total != 5 {
		t.Fatalf("incorrect native counters: %+v, %v", state, err)
	}
	stop()

	extraGateway = fmt.Sprintf("gateway_endpoint tls://location.cloudflare-gateway.com:%d\n", dotPort)
	failed.Store(false)
	fallbackCount := fallbackCalls.Load()
	writeConfig(false, false)
	_, stop = launchNative(t, binary, config)
	query("ordered.test.", dns.RcodeSuccess, "203.0.113.50")
	query("blocked.test.", dns.RcodeNameError, "")
	failed.Store(true)
	query("next-gateway.test.", dns.RcodeSuccess, "203.0.113.51")
	dotFailed.Store(true)
	query("all-down.test.", dns.RcodeServerFailure, "")
	if fallbackCalls.Load() != fallbackCount {
		t.Fatal("strict Gateway list fell back to the ordinary pool")
	}
	stop()

	dotFailed.Store(false)
	extraGateway += "gateway_selection fastest\n"
	writeConfig(false, false)
	control, stop = launchNative(t, binary, config)
	query("auto-gateway.test.", dns.RcodeSuccess, "203.0.113.51")
	response, err = control.Get("http://localhost/snapshot?summary=1")
	if err != nil {
		t.Fatal(err)
	}
	var pool struct {
		Upstreams []struct {
			Server          string
			Gateway         bool
			PreferredReason string `json:"preferred_reason"`
		}
	}
	err = json.NewDecoder(response.Body).Decode(&pool)
	response.Body.Close()
	if err != nil || len(pool.Upstreams) != 2 || !pool.Upstreams[0].Gateway || !pool.Upstreams[1].Gateway ||
		!strings.HasPrefix(pool.Upstreams[1].Server, "tls://") || pool.Upstreams[1].PreferredReason != "failure" {
		t.Fatalf("incorrect preferred Gateway server: %+v, %v", pool, err)
	}
	stop()

	extraGateway = ""
	writeConfig(true, true)
	_, stop = launchNative(t, binary, config)
	query("local.test.", dns.RcodeSuccess, "1.1.1.1")
	query("fallback.test.", dns.RcodeSuccess, "4.4.4.4")
	if fallbackCalls.Load() == 0 {
		t.Fatal("allowed Gateway fallback did not use the ordinary pool")
	}
	stop()

	// The snapshot marker advances on each reload, so assertions run against
	// the new table and cannot accidentally accept the previous cached answer.
	failed.Store(false)
	groupRules := "# smartdns-group local.test rules\n" +
		"# smartdns-exclude *.example.com\n" +
		"1.0.0.1 *.smartdns.example.com\n" +
		"# smartdns-group *.routed.test rules\n" +
		"# smartdns-group imported.routed.test auto:001\n" +
		"# smartdns-group plain.routed.test ordinary\n" +
		"# smartdns-group-dns rules %s/dns-query\n" +
		"# smartdns-group-dns shared %s/dns-query\n"
	writeHosts := func(disabled bool, marker, server string) {
		t.Helper()
		alias := strings.Replace(server, "[::1]", "[0:0:0:0:0:0:0:1]", 1)
		text := fmt.Sprintf(groupRules, server, alias) + "1.1.1.1 local.test\n1.0.0.1 " + marker + ".snapshot.smartdns.example.com\n"
		if disabled {
			text = "# smartdns-disable-local\n" + text
		}
		if err := os.WriteFile(hosts+".new", []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(hosts+".new", hosts); err != nil {
			t.Fatal(err)
		}
	}
	const first = "0123456789abcdef0123456789abcdef"
	const second = "abcdef0123456789abcdef0123456789"
	type serverStatus struct {
		Server, Pool, State string
		Checks, Failures    int
	}
	snapshotServers := func() []serverStatus {
		t.Helper()
		resp, err := control.Get("http://localhost/snapshot?summary=1")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var snapshot struct{ Upstreams []serverStatus }
		if err := json.NewDecoder(resp.Body).Decode(&snapshot); err != nil || resp.StatusCode != 200 {
			t.Fatalf("server snapshot status %d: %v", resp.StatusCode, err)
		}
		return snapshot.Upstreams
	}
	writeHosts(false, first, fallback.URL)
	for _, local := range []bool{true, false} {
		writeConfig(false, local)
		control, stop = launchNative(t, binary, config)
		query("check-1."+first+".snapshot.smartdns.example.com.", dns.RcodeSuccess, "1.0.0.1")
		query("check-1."+second+".snapshot.smartdns.example.com.", dns.RcodeNameError, "")
		if local {
			query("local.test.", dns.RcodeSuccess, "1.1.1.1")
		} else {
			query("local.test.", dns.RcodeSuccess, "4.4.4.4")
		}
		query("one.routed.test.", dns.RcodeSuccess, "4.4.4.4")
		query("imported.routed.test.", dns.RcodeSuccess, "4.4.4.4")
		query("plain.routed.test.", dns.RcodeSuccess, "203.0.113.50")
		query("blocked.test.", dns.RcodeNameError, "")
		query("failure.routed.test.", dns.RcodeServerFailure, "")
		if servers := snapshotServers(); len(servers) != 2 || servers[0].Pool != "primary" || servers[1].Pool != "group" {
			t.Fatalf("unexpected Gateway server list: %+v", servers)
		}
		stop()
	}
	normal := fmt.Sprintf("listen %s\nhosts %s\nupstream %s/dns-query\nfallback %s/reserve\n"+
		"bootstrap %s\nca_file %s\n", address, hosts, fallback.URL, fallback.URL, bootstrapSocket.LocalAddr(), ca)
	if err := os.WriteFile(config, []byte(normal), 0600); err != nil {
		t.Fatal(err)
	}
	writeHosts(false, first, gateway.URL)
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"query_log_enabled":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	control, stop = launchNative(t, binary, config)
	query("local.test.", dns.RcodeSuccess, "1.1.1.1")
	query("before-reload.routed.test.", dns.RcodeSuccess, "203.0.113.50")
	if servers := snapshotServers(); len(servers) != 3 || servers[2].Pool != "group" {
		t.Fatalf("group DNS missing with HOSTS enabled: %+v", servers)
	}
	writeHosts(true, second, gateway.URL)
	response, err = control.Post("http://localhost/reload", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != 200 {
		t.Fatalf("reload status %d", response.StatusCode)
	}
	ready := false
	for i := 0; i < 100; i++ {
		check := new(dns.Msg).SetQuestion("check-1."+second+".snapshot.smartdns.example.com.", dns.TypeA)
		answer, _, err := (&dns.Client{Timeout: 500 * time.Millisecond}).Exchange(check, address)
		if err == nil && answer != nil && len(answer.Answer) == 1 {
			if record, ok := answer.Answer[0].(*dns.A); ok && record.A.String() == "1.0.0.1" {
				ready = true
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !ready {
		t.Fatal("group routing snapshot did not reload")
	}
	deadline := time.Now().Add(8 * time.Second)
	for {
		servers := snapshotServers()
		if len(servers) != 3 || servers[0].Pool != "primary" || servers[1].Pool != "reserve" ||
			servers[2].Pool != "group" || servers[2].Server != gateway.URL+"/dns-query" {
			t.Fatalf("expected one group server after the ordinary pools: %+v", servers)
		}
		if servers[2].State == "up" && servers[2].Checks == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("group DNS was not checked in the background: %+v", servers)
		}
		time.Sleep(50 * time.Millisecond)
	}
	query("local.test.", dns.RcodeSuccess, "203.0.113.50")
	query("one.routed.test.", dns.RcodeSuccess, "203.0.113.50")
	query("one.routed.test.", dns.RcodeSuccess, "203.0.113.50")
	query("plain.routed.test.", dns.RcodeSuccess, "4.4.4.4")
	query("not-matched.test.", dns.RcodeSuccess, "4.4.4.4")
	response, err = control.Get("http://localhost/snapshot?limit=20")
	if err != nil {
		t.Fatal(err)
	}
	var journal struct {
		Rows []struct{ Domain, Path, Group, Origin, Upstream string }
	}
	err = json.NewDecoder(response.Body).Decode(&journal)
	response.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	groupHits, cacheHits := 0, 0
	for _, event := range journal.Rows {
		if event.Domain != "one.routed.test" || event.Group != "rules" || event.Upstream != gateway.URL+"/dns-query" {
			continue
		}
		if event.Path == "group" {
			groupHits++
		}
		if event.Path == "cache" && event.Origin == "group" {
			cacheHits++
		}
	}
	if groupHits != 1 || cacheHits != 1 {
		t.Fatalf("expected group and group-cache telemetry, got %+v", journal.Rows)
	}
	failed.Store(true)
	query("failure.routed.test.", dns.RcodeServerFailure, "")
	if servers := snapshotServers(); len(servers) != 3 || servers[2].State != "down" || servers[2].Failures != 1 {
		t.Fatalf("group failure was not reported: %+v", servers)
	}
	stop()

	// A public-only AI upstream rejects the loopback bootstrap answer. Exercise
	// the real client path and private control socket with query logging disabled.
	write := func(path, text string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(dir, "config.json"), `{"query_log_enabled":false}`)
	write(hosts, "# smartdns-disable-local\n# smartdns-group ws.chatgpt.com chat\n# smartdns-group-ai chat 1\n"+
		"# smartdns-group gemini.google.com gemini\n# smartdns-group-ai gemini 4\n")
	write(hosts+".dns-ai.json", `{"1":{"url":"https://ai-down.example.net/dns-query"},"4":{"url":"https://AI-DOWN.example.net:443/dns-query"}}`)
	control, stop = launchNative(t, binary, config)
	defer stop()
	type sample struct {
		Name string
		Type int
	}
	profiles := func() (string, map[string]sample) {
		t.Helper()
		res, err := control.Get("http://localhost/ai-profiles")
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var state struct {
			URL    string `json:"1"`
			Gemini string `json:"4"`
			Errors map[string]sample
		}
		if err := json.NewDecoder(res.Body).Decode(&state); err != nil || state.URL == "" {
			t.Fatalf("invalid AI profile response %v: %+v", err, state)
		}
		if state.URL == "https://ai-down.example.net/dns-query" && state.Gemini != "https://AI-DOWN.example.net:443/dns-query" {
			t.Fatal("both AI routes must be active before testing shared recovery")
		}
		return state.URL, state.Errors
	}
	for i := 1; i <= 2; i++ {
		query("ws.chatgpt.com.", dns.RcodeServerFailure, "")
		_, signals := profiles()
		if len(signals) != 0 {
			t.Fatalf("wrong AI failure signal after %d queries: %+v", i, signals)
		}
	}
	before := snapshotServers()
	for i := 0; i < 4; i++ {
		query("gemini.google.com.", dns.RcodeServerFailure, "")
	}
	after := snapshotServers()
	if len(before) != 3 || len(after) != 3 || after[2].Checks != before[2].Checks {
		t.Fatal("Gemini did not reuse the ChatGPT endpoint cooldown")
	}
	if _, signals := profiles(); len(signals) != 0 {
		t.Fatal("suppressed exchanges triggered an AI failure signal")
	}
	for deadline := time.Now().Add(8 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		query("ws.chatgpt.com.", dns.RcodeServerFailure, "")
		_, signals := profiles()
		if signals["1"] == (sample{"ws.chatgpt.com", 1}) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("real recovery failure did not trigger the AI failure signal")
		}
	}
	write(hosts+".dns-ai.json", `{"1":{"url":"https://ai-new.example.net/dns-query"}}`)
	response, err = control.Post("http://localhost/reload", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		url, signals := profiles()
		if url == "https://ai-new.example.net/dns-query" && len(signals) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("stale signal after route change: %s %+v", url, signals)
		}
	}
}
