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
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestDoHNegotiation(t *testing.T) {
	for _, major := range []int{2, 1} {
		t.Run(fmt.Sprintf("HTTP%d", major), func(t *testing.T) {
			var probes, rejects atomic.Int32
			peers := make(chan string, 64)
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.ProtoMajor != major || r.Method != "POST" || r.URL.Path != "/dns-query" || r.Header.Get("Content-Type") != "application/dns-message" {
					t.Errorf("unexpected request %s %s %s", r.Proto, r.Method, r.URL)
					w.WriteHeader(400)
					return
				}
				b, _ := io.ReadAll(r.Body)
				q := new(dns.Msg)
				if q.Unpack(b) != nil || len(q.Question) != 1 {
					t.Error("bad DNS body")
					return
				}
				name := q.Question[0].Name
				switch name {
				case "reject.test.":
					rejects.Add(1)
					w.WriteHeader(403)
					return
				case "mime.test.":
					w.Header().Set("Content-Type", "text/html")
				default:
					w.Header().Set("Content-Type", "application/dns-message")
				}
				if name == "example.com." {
					probes.Add(1)
				}
				peers <- r.RemoteAddr
				a := new(dns.Msg).SetReply(q)
				a.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, 1)}}
				data, _ := a.Pack()
				w.Write(data[:8])
				w.(http.Flusher).Flush()
				w.Write(data[8:])
			}))
			srv.EnableHTTP2 = major == 2
			srv.StartTLS()
			defer srv.Close()
			ca := filepath.Join(t.TempDir(), "ca.pem")
			if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); err != nil {
				t.Fatal(err)
			}
			addr, control := testResolver(t, "", "ca_file "+ca+"\nupstream "+srv.URL+"/dns-query\n")
			until := time.Now().Add(6 * time.Second)
			for probes.Load() == 0 && time.Now().Before(until) {
				time.Sleep(50 * time.Millisecond)
			}
			if probes.Load() == 0 {
				t.Fatal("no background probe")
			}
			want := map[int]string{1: "HTTP/1.1", 2: "HTTP/2"}[major]
			for {
				res, err := control.Get("http://localhost/snapshot?summary=1")
				if err != nil {
					t.Fatal(err)
				}
				var snap struct {
					Upstreams []struct {
						State string
						HTTP  string `json:"probe_http_version"`
					}
				}
				err = json.NewDecoder(res.Body).Decode(&snap)
				res.Body.Close()
				if err != nil {
					t.Fatal(err)
				}
				if len(snap.Upstreams) == 1 && snap.Upstreams[0].State == "up" && snap.Upstreams[0].HTTP == want {
					break
				}
				if time.Now().After(until) {
					t.Fatalf("expected up via %s, got %+v", want, snap)
				}
				time.Sleep(50 * time.Millisecond)
			}
			check := func(name string, ok bool) {
				t.Helper()
				q := new(dns.Msg).SetQuestion(name, dns.TypeA)
				a, _, err := (&dns.Client{Timeout: 4 * time.Second}).Exchange(q, addr)
				if err != nil || (ok && (a.Rcode != dns.RcodeSuccess || len(a.Answer) != 1)) || (!ok && a.Rcode != dns.RcodeServerFailure) {
					t.Fatalf("%s %v %v", name, a, err)
				}
			}
			for i := 0; i < 16; i++ {
				check(fmt.Sprintf("request%d.test.", i), true)
			}
			seen := map[string]bool{}
			for len(peers) > 0 {
				seen[<-peers] = true
			}
			if len(seen) >= 16 {
				t.Fatal("TLS connection not reused")
			}
			// The server expires keep-alive without a Connection: close header.
			srv.CloseClientConnections()
			for i := 0; i < 8; i++ {
				check(fmt.Sprintf("after-idle%d.test.", i), true)
			}
			check("reject.test.", false)
			if rejects.Load() != 1 {
				t.Fatalf("one DNS question sent %d times after HTTP 403", rejects.Load())
			}
			check("mime.test.", false)
		})
	}
}

func TestDoHReserveCloseNotify(t *testing.T) {
	for _, mode := range []string{"once", "always", "http-error"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			var hits atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				q := new(dns.Msg)
				if q.Unpack(b) != nil {
					t.Error("bad request")
					return
				}
				if r.URL.Path == "/reserve" {
					n := hits.Add(1)
					if mode == "always" || (mode == "once" && n == 1) {
						conn, _, err := w.(http.Hijacker).Hijack()
						if err != nil {
							t.Error(err)
							return
						}
						conn.Close() // TLS close_notify before the HTTP status line
						return
					}
					if mode == "http-error" {
						w.WriteHeader(403)
						return
					}
				}
				a := new(dns.Msg).SetReply(q)
				a.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, 1)}}
				data, _ := a.Pack()
				w.Header().Set("Content-Type", "application/dns-message")
				w.Write(data)
			}))
			defer srv.Close()
			ca := filepath.Join(t.TempDir(), "ca.pem")
			if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); err != nil {
				t.Fatal(err)
			}
			_, control := testResolver(t, "", "ca_file "+ca+"\nupstream "+srv.URL+"/main\nfallback "+srv.URL+"/reserve\n")
			until := time.Now().Add(8 * time.Second)
			for time.Now().Before(until) {
				res, err := control.Get("http://localhost/snapshot?summary=1")
				if err != nil {
					t.Fatal(err)
				}
				var snap struct {
					Upstreams []struct {
						Pool, State string
						Failures    int
						TLS         string `json:"last_probe_tls_error"`
					}
				}
				err = json.NewDecoder(res.Body).Decode(&snap)
				res.Body.Close()
				if err != nil {
					t.Fatal(err)
				}
				for _, s := range snap.Upstreams {
					if s.Pool != "reserve" || s.State == "unknown" {
						continue
					}
					up := mode == "once"
					want := int32(2)
					if mode == "http-error" {
						want = 1
					}
					if (s.State == "up") != up || hits.Load() != want || (up && (s.Failures != 0 || s.TLS != "")) || (mode == "always" && !strings.Contains(s.TLS, "close_notify")) {
						t.Fatalf("requests=%d health=%+v", hits.Load(), s)
					}
					return
				}
				time.Sleep(50 * time.Millisecond)
			}
			t.Fatal("no reserve probe")
		})
	}
}
