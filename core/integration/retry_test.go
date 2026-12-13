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
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestProfileRetryBudget(t *testing.T) {
	binary := nativeBinary(t)
	for _, tc := range []struct {
		test                    string
		typ                     uint16
		primary, attempts, code int
		network                 string
	}{
		{"negative", dns.TypePTR, 2, 1, dns.RcodeNameError, "udp"},
		{"refused", dns.TypePTR, 2, 3, dns.RcodeRefused, "tcp"},
		{"servfail", dns.TypeA, 2, 4, dns.RcodeServerFailure, "udp"},
		{"servfail", dns.TypePTR, 2, 3, dns.RcodeServerFailure, "udp"},
		{"reserve", dns.TypePTR, 4, 3, dns.RcodeSuccess, "udp"},
		{"reserve", dns.TypeA, 2, 3, dns.RcodeSuccess, "tcp"},
		{"silent", dns.TypePTR, 2, 3, dns.RcodeServerFailure, "udp"},
		{"silent", dns.TypeA, 2, 4, dns.RcodeServerFailure, "tcp"},
	} {
		t.Run(tc.test+"-"+dns.TypeToString[tc.typ], func(t *testing.T) {
			var hits [8]atomic.Int32
			name := "budget.test."
			if tc.typ == dns.TypePTR {
				name = "8.2.0.192.in-addr.arpa."
			}
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				packet, _ := io.ReadAll(r.Body)
				q := new(dns.Msg)
				var i int
				if q.Unpack(packet) != nil || len(q.Question) != 1 {
					t.Error("bad question")
					return
				}
				if _, err := fmt.Sscanf(r.URL.Path, "/dns/%d", &i); err != nil || i < 0 || i >= len(hits) {
					t.Error("bad server")
					return
				}
				reply := new(dns.Msg).SetReply(q)
				if q.Question[0].Name == name {
					hits[i].Add(1)
					if tc.test == "silent" || (tc.test == "reserve" && i < tc.primary) {
						select {
						case <-r.Context().Done():
						case <-time.After(5 * time.Second):
						}
						return
					}
					reply.SetRcode(q, tc.code)
					if tc.code == dns.RcodeSuccess {
						h := dns.RR_Header{Name: name, Rrtype: tc.typ, Class: dns.ClassINET, Ttl: 60}
						if tc.typ == dns.TypePTR {
							reply.Answer = []dns.RR{&dns.PTR{Hdr: h, Ptr: "ok.test."}}
						} else {
							reply.Answer = []dns.RR{&dns.A{Hdr: h, A: net.IPv4(192, 0, 2, 8)}}
						}
					}
				}
				wire, err := reply.Pack()
				if err != nil {
					t.Error(err)
					return
				}
				w.Header().Set("Content-Type", "application/dns-message")
				w.Write(wire)
			}))
			defer srv.Close()
			dir := t.TempDir()
			put := func(n, v string) string {
				path := filepath.Join(dir, n)
				if err := os.WriteFile(path, []byte(v), 0600); err != nil {
					t.Fatal(err)
				}
				return path
			}
			port, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			address := port.Addr().String()
			port.Close()
			put("config.json", `{"query_log_enabled":true}`)
			ca := put("ca.pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})))
			config := fmt.Sprintf("listen %s\nhosts %s\nca_file %s\n", address, put("hosts", "192.0.2.9 local.test\n"), ca)
			for i := range hits {
				pool := "upstream"
				if i >= tc.primary {
					pool = "fallback"
				}
				config += fmt.Sprintf("%s %s/dns/%d\n", pool, srv.URL, i)
			}
			control, stop := launchNative(t, binary, put("dns.conf", config))
			defer stop()
			client := &dns.Client{Net: tc.network, Timeout: 10 * time.Second}
			q := new(dns.Msg).SetQuestion(name, tc.typ)
			reply, elapsed, err := client.Exchange(q, address)
			count := 0
			for i := range hits {
				count += int(hits[i].Load())
			}
			t.Logf("%s %v, %d exchanges", tc.network, elapsed, count)
			limit := 3 * time.Second
			if tc.typ == dns.TypePTR {
				limit = 1500 * time.Millisecond
			}
			if err != nil || reply.Rcode != tc.code || count != tc.attempts || elapsed > limit+100*time.Millisecond {
				t.Fatalf("want rcode %d in %d attempts within %v, got %v (%v)", tc.code, tc.attempts, limit, reply, err)
			}
			if tc.code == dns.RcodeSuccess {
				if len(reply.Answer) != 1 || hits[tc.primary].Load() != 1 {
					t.Fatalf("missing reserve answer: %v", reply)
				}
				if tc.typ == dns.TypePTR && reply.Answer[0].(*dns.PTR).Ptr != "ok.test." {
					t.Fatal("wrong PTR")
				}
				if tc.typ == dns.TypeA && reply.Answer[0].(*dns.A).A.String() != "192.0.2.8" {
					t.Fatal("wrong A")
				}
			}
			res, err := control.Get("http://localhost/journal")
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			var journal []struct {
				Path     string
				Attempts []json.RawMessage
			}
			if err := json.NewDecoder(res.Body).Decode(&journal); err != nil {
				t.Fatal(err)
			}
			if len(journal) != 1 || len(journal[0].Attempts) != count || (tc.code == dns.RcodeSuccess && journal[0].Path != "fallback") {
				t.Fatalf("journal disagrees with wire: %+v", journal)
			}
			if tc.code == dns.RcodeServerFailure && tc.typ == dns.TypePTR {
				q.Id++
				client.Net = "tcp"
				again, wait, err := client.Exchange(q, address)
				if err != nil || again.Id != q.Id || again.Rcode != dns.RcodeServerFailure || wait > 500*time.Millisecond {
					t.Fatalf("repeated PTR: %v, %v, %v", again, wait, err)
				}
				for i := range hits {
					count -= int(hits[i].Load())
				}
				if count != 0 {
					t.Fatal("repeated PTR made another upstream request")
				}
				t.Logf("repeat over TCP in %v, no new exchanges", wait)
				res, err := control.Get("http://localhost/runtime?summary=1")
				if err != nil {
					t.Fatal(err)
				}
				defer res.Body.Close()
				var stats struct {
					Errors int
					Counts map[string]int `json:"error_counts"`
					Cached int            `json:"cached_ptr_errors"`
				}
				if err := json.NewDecoder(res.Body).Decode(&stats); err != nil {
					t.Fatal(err)
				}
				if stats.Errors != 2 || stats.Cached != 1 || len(stats.Counts) != 3 || stats.Counts["ptr"] != 2 || stats.Counts["dns_ai"]+stats.Counts["other"] != 0 {
					t.Fatalf("wrong failure breakdown: %+v", stats)
				}
			}
		})
	}
}
