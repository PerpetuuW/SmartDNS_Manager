// SPDX-License-Identifier: MIT
package coretest

import (
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Prime a complete transport outage. Only the last reserve comes back.
// The controls have no access to the client's question or its cache.
func TestParallelProfileRecovery(t *testing.T) {
	for _, named := range []bool{false, true} {
		for _, size := range []int{0, 3, 5, 8, 9, 21} {
			t.Run(fmt.Sprintf("named-%t/last-%d", named, size), func(t *testing.T) {
				last := size
				if size == 0 {
					last = 3
				} // complete outage
				var armed atomic.Bool
				var mu sync.Mutex
				probes := make([]int, last+1)
				active, peak, clients := 0, 0, 0
				var leaked atomic.Int32
				srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					wire, _ := io.ReadAll(r.Body)
					q := new(dns.Msg)
					var n int
					if _, e := fmt.Sscanf(r.URL.Path, "/dns/%d", &n); e != nil || q.Unpack(wire) != nil || len(q.Question) != 1 {
						t.Error("invalid DoH")
						http.Error(w, "bad query", 400)
						return
					}
					name := q.Question[0].Name
					if n == 99 {
						if name != "example.com." {
							leaked.Add(1)
						}
						w.WriteHeader(503)
						return
					}
					if !armed.Load() {
						w.WriteHeader(http.StatusServiceUnavailable)
						return
					}
					mu.Lock()
					if name == "example.com." {
						probes[n]++
						active++
						if active > peak {
							peak = active
						}
						defer func() { mu.Lock(); active--; mu.Unlock() }()
					} else if strings.HasSuffix(name, ".media.test.") {
						clients++
						if n != last {
							t.Errorf("request on dead server %d", n)
						}
					}
					mu.Unlock()
					if n != last || size == 0 {
						<-r.Context().Done()
						return
					}
					delay := 60 * time.Millisecond
					if last == 3 {
						delay = 150 * time.Millisecond
					}
					time.Sleep(delay)
					a := new(dns.Msg).SetReply(q)
					a.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: 1, Ttl: 60}, A: net.IPv4(192, 0, 2, byte(n))}}
					wire, _ = a.Pack()
					w.Header().Set("Content-Type", "application/dns-message")
					w.Write(wire)
				}))
				t.Cleanup(srv.Close)
				ca := filepath.Join(t.TempDir(), "ca.pem")
				if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); err != nil {
					t.Fatal(err)
				}
				conf := "ca_file " + ca + "\n"
				hosts := "192.0.2.1 local.test\n"
				var urls []string
				for i := 0; i <= last; i++ {
					urls = append(urls, fmt.Sprintf("%s/dns/%d", srv.URL, i))
				}
				if named {
					conf += "upstream " + srv.URL + "/dns/99\n"
					hosts += "# smartdns-profile media ordered 1 " + strings.Join(urls, " ") + "\n# smartdns-group-profile video media\n# smartdns-group *media.test video\n"
				} else {
					conf += "upstream " + urls[0] + "\n"
					for _, u := range urls[1:] {
						conf += "fallback " + u + "\n"
					}
				}
				addr, _ := testResolver(t, hosts, conf)
				type sample struct {
					code    int
					elapsed time.Duration
				}
				ask := func(i int) sample {
					q := new(dns.Msg).SetQuestion(fmt.Sprintf("q%d.media.test.", i), dns.TypeA)
					a, d, err := (&dns.Client{Timeout: 4 * time.Second}).Exchange(q, addr)
					if err != nil {
						t.Error(err)
						return sample{-1, d}
					}
					if a.Rcode == 0 && (len(a.Answer) != 1 || !a.Answer[0].(*dns.A).A.Equal(net.IPv4(192, 0, 2, byte(last)))) {
						t.Error("wrong reserve")
					}
					return sample{a.Rcode, d}
				}
				for i := 0; i < 2; i++ {
					if ask(i).code != dns.RcodeServerFailure {
						t.Fatal("cannot prime")
					}
				}
				armed.Store(true)
				start := make(chan struct{})
				replies := make(chan sample, 32)
				for i := 0; i < cap(replies); i++ {
					go func(i int) { <-start; replies <- ask(i + 10) }(i)
				}
				close(start)
				var longest time.Duration
				ok := 0
				for i := 0; i < cap(replies); i++ {
					x := <-replies
					if x.code == 0 {
						ok++
					} else if x.code != dns.RcodeServerFailure {
						t.Error(x.code)
					}
					if x.elapsed > longest {
						longest = x.elapsed
					}
				}
				if last == 21 {
					time.Sleep(1300 * time.Millisecond)
				}
				var next sample
				if size != 0 {
					next = ask(100)
				}
				mu.Lock()
				defer mu.Unlock()
				t.Logf("success %d/32, max %v, next %v, peak %d, attempts %v, clients %d", ok, longest, next.elapsed, peak, probes, clients)
				if next.code != 0 || leaked.Load() != 0 || longest > 3100*time.Millisecond || peak != 2 {
					t.Error("recovery failed")
				}
				if size == 0 && (ok != 0 || clients != 0 || longest > 2250*time.Millisecond) {
					t.Error("complete outage did not fail promptly")
				}
				if size != 0 && last < 21 && ok != 32 {
					t.Error("missed recovery")
				}
				if last == 21 && ok != 0 {
					t.Error("expected background completion after client wait")
				}
				for i, n := range probes {
					if n != 1 {
						t.Errorf("server %d checked %d times", i, n)
					}
				}
			})
		}
	}
}
