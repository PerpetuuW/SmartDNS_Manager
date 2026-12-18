package coretest

import (
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Six healthy routed PTRs occupy half of the expanded pool. The ordinary resolvers
// receive the queued PTR only near expiry. The control repeats it unqueued.
func TestQueuedPTRTimeoutAttribution(t *testing.T) {
	for _, logging := range []bool{true, false} {
		t.Run(fmt.Sprintf("journal=%t", logging), func(t *testing.T) { checkQueuedPTR(t, logging, "") })
	}
}
func TestShortQueuedPTRUsesResponsiveReserve(t *testing.T) {
	for _, profile := range []string{"default", "named"} {
		t.Run(profile, func(t *testing.T) { checkQueuedPTR(t, true, profile) })
	}
}
func checkQueuedPTR(t *testing.T, logging bool, profile string) {
	entered := make(chan struct{}, 6)
	release := make(chan struct{})
	blocker := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		q := new(dns.Msg)
		if q.Unpack(b) != nil {
			http.Error(w, "bad question", 400)
			return
		}
		if r.URL.Path == "/unavailable" {
			http.Error(w, "unavailable", 503)
			return
		}
		if r.URL.Path == "/dns" && q.Question[0].Qtype == dns.TypePTR {
			entered <- struct{}{}
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
		}
		b, _ = new(dns.Msg).SetReply(q).Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(b)
	}))
	defer blocker.Close()
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: blocker.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	conf := "ca_file " + ca + "\n"
	for i := 1; i <= 2; i++ {
		sock, err := net.ListenPacket("udp4", fmt.Sprintf("127.0.0.%d:0", i))
		if err != nil {
			t.Fatal(err)
		}
		defer sock.Close()
		conf += "upstream quic://" + sock.LocalAddr().String() + "\n"
	}
	stall, err := net.Listen("tcp4", "127.0.0.3:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stall.Close()
	conf += "fallback tls://" + stall.Addr().String() + "\n"
	hosts := "# smartdns-group *.hold.test hold\n# smartdns-group-dns hold " + blocker.URL + "/dns\n"
	if profile != "" {
		primary, reserve := blocker.URL+"/unavailable", blocker.URL+"/confirmed"
		conf = "ca_file " + ca + "\nupstream " + primary + "\nfallback " + reserve + "\n"
		if profile == "named" {
			hosts += "# smartdns-profile reverse ordered 1 " + primary + " " + reserve + "\n# smartdns-group-profile reverse reverse\n# smartdns-group *.in-addr.arpa reverse\n"
		}
	}
	addr, ctl := testResolver(t, hosts, conf)
	if !logging {
		resp, err := ctl.Post("http://localhost/journal", "application/json", strings.NewReader(`{"enabled":false}`))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatal(resp.Status)
		}
	}
	ask := func(name string) <-chan int {
		result := make(chan int, 1)
		go func() {
			r, _, err := (&dns.Client{Timeout: 4 * time.Second}).Exchange(new(dns.Msg).SetQuestion(name, dns.TypePTR), addr)
			if err != nil {
				result <- -1
			} else {
				result <- r.Rcode
			}
		}()
		return result
	}
	read := func(path string, value any) {
		t.Helper()
		r, err := ctl.Get("http://localhost/" + path)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		if err = json.NewDecoder(r.Body).Decode(value); err != nil {
			t.Fatal(err)
		}
	}
	snapshot := func() ([]int, int, int) {
		var s struct {
			Upstreams []struct {
				Pool     string
				Timeouts int
			}
			Incidents int               `json:"network_incidents"`
			History   []json.RawMessage `json:"network_history"`
		}
		read("runtime", &s)
		var counts []int
		for _, u := range s.Upstreams {
			if u.Pool == "primary" || u.Pool == "reserve" {
				counts = append(counts, u.Timeouts)
			}
		}
		return counts, s.Incidents, len(s.History)
	}
	if profile != "" && <-ask("2.2.3.8.in-addr.arpa.") != dns.RcodeSuccess {
		t.Fatal("failed to seed reserve health")
	}
	var blockers []<-chan int
	for i := 0; i < 6; i++ {
		blockers = append(blockers, ask(fmt.Sprintf("%d.hold.test.", i)))
	}
	// Start the queued client's clock when all six workers are occupied.
	// Waiting for six TLS handshakes first consumes the blockers' own budgets
	// on emulated CPUs and shifts the test away from the queue deadline.
	until := time.Now().Add(time.Second)
	for {
		state := readNetwork(t, ctl)
		pool := state["worker_pool"].(map[string]any)
		if pool["ptr_busy"].(float64) == 6 {
			break
		}
		if time.Now().After(until) {
			t.Fatal("PTR slots not occupied")
		}
		time.Sleep(time.Millisecond)
	}
	const name = "1.2.3.8.in-addr.arpa"
	queued := ask(name + ".")
	releaseAt := time.Now().Add(1260 * time.Millisecond)
	for range blockers {
		select {
		case <-entered:
		case <-time.After(time.Until(releaseAt)):
			t.Fatal("PTR requests did not reach upstream")
		}
	}
	time.Sleep(time.Until(releaseAt))
	close(release)
	for _, b := range blockers {
		if <-b != dns.RcodeSuccess {
			t.Fatal("blocker timed out")
		}
	}
	want := dns.RcodeServerFailure
	if profile != "" {
		want = dns.RcodeSuccess
	}
	if <-queued != want {
		t.Fatal("unexpected client replies")
	}
	counts, incidents, history := snapshot()
	var rows []struct {
		Domain   string
		Queue    int `json:"queue_ms"`
		Attempts []struct {
			Server  string
			Failure string
			Budget  int `json:"timeout_ms"`
		}
	}
	read("journal", &rows)
	found := false
	for _, row := range rows {
		if row.Domain != name {
			continue
		}
		found = true
		t.Logf("queued %d ms, attempts %v, upstream timeouts %v, incidents %d, history %d", row.Queue, row.Attempts, counts, incidents, history)
		if row.Queue < 1000 || len(row.Attempts) != 1 {
			t.Fatalf("queue or transport path not exercised: %+v", row)
		}
		for _, leg := range row.Attempts {
			if profile != "" {
				if leg.Server != blocker.URL+"/confirmed" || leg.Failure != "" {
					t.Fatalf("wrong reserve: %+v", leg)
				}
				continue
			}
			if leg.Failure != "queue_timeout" {
				t.Errorf("wrong attribution: %+v", leg)
			}
		}
	}
	if profile != "" {
		if !found {
			t.Fatal("missing PTR journal row")
		}
		return
	}
	if found != logging || !slices.Equal(counts, []int{0, 0, 0}) || incidents != 0 || history != 0 {
		t.Errorf("queued request: found=%v timeouts=%v incidents=%d history=%d", found, counts, incidents, history)
	}
	// Same question catches accidental caching of the queue-induced failure.
	if <-ask(name+".") != dns.RcodeServerFailure {
		t.Fatal("missing client SERVFAIL")
	}
	counts, incidents, history = snapshot()
	t.Logf("unqueued, upstream timeouts %v, incidents %d, history %d", counts, incidents, history)
	if !slices.Equal(counts, []int{1, 1, 1}) || incidents != 1 || history != 1 {
		t.Fatalf("genuine mixed outage missing: %v %d %d", counts, incidents, history)
	}
}
