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
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Run the same loopback workload against either executable. No public DNS.
func TestPoolLoad(t *testing.T) {
	for _, mode := range []string{"burst", "repeat", "ptr", "outage"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				wire, _ := io.ReadAll(r.Body)
				q := new(dns.Msg)
				if q.Unpack(wire) != nil || len(q.Question) != 1 {
					w.WriteHeader(400)
					return
				}
				name := q.Question[0].Name
				if strings.HasPrefix(name, "same.") {
					calls.Add(1)
				}
				delay := 45 * time.Millisecond
				if q.Question[0].Qtype == dns.TypePTR || mode == "outage" {
					delay = 4 * time.Second
				}
				select {
				case <-r.Context().Done():
					return
				case <-time.After(delay):
				}
				a := new(dns.Msg).SetReply(q)
				ttl := uint32(60)
				if mode == "repeat" {
					ttl = 0
				}
				a.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: 1, Ttl: ttl}, A: net.IPv4(192, 0, 2, 1)}}
				wire, _ = a.Pack()
				w.Header().Set("Content-Type", "application/dns-message")
				w.Write(wire)
			}))
			t.Cleanup(srv.Close)
			ca := filepath.Join(t.TempDir(), "ca.pem")
			if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); err != nil {
				t.Fatal(err)
			}
			addr, client := testResolver(t, "192.0.2.1 local.test\n", "ca_file "+ca+"\nupstream "+srv.URL+"/dns-query\n")
			ask := func(name string, typ uint16) bool {
				q := new(dns.Msg).SetQuestion(name, typ)
				a, _, err := (&dns.Client{Timeout: 4 * time.Second}).Exchange(q, addr)
				return err == nil && a.Rcode == 0 && len(a.Answer) > 0 && a.Id == q.Id
			}
			if mode == "ptr" {
				if !ask("warm.test.", 1) {
					t.Fatal("warm")
				}
				for i := 1; i <= 2; i++ {
					go ask(fmt.Sprintf("%d.8.8.8.in-addr.arpa.", i), 12)
				}
				time.Sleep(30 * time.Millisecond)
			}
			sizes := []int{32}
			if mode == "burst" {
				sizes = []int{8, 16, 32, 64, 128}
			}
			for _, n := range sizes {
				results := make(chan time.Duration, n)
				start := make(chan struct{})
				for i := 0; i < n; i++ {
					name := fmt.Sprintf("q%d-%d.test.", n, i)
					if mode == "repeat" {
						name = "same.test."
					}
					if mode == "ptr" {
						name = "warm.test."
					}
					go func() {
						<-start
						now := time.Now()
						if !ask(name, 1) {
							results <- -time.Since(now)
							return
						}
						results <- time.Since(now)
					}()
				}
				close(start)
				var times []int
				errors := 0
				for range n {
					d := <-results
					if d < 0 {
						errors++
						if mode == "outage" {
							times = append(times, int(-d.Microseconds()))
						}
					} else {
						times = append(times, int(d.Microseconds()))
					}
				}
				sort.Ints(times)
				if len(times) == 0 {
					times = append(times, 0)
				}
				r := readNetwork(t, client)
				t.Logf("%s n=%d errors=%d p50/p95 us=%d/%d rssKiB=%v pool=%v", mode, n, errors, times[len(times)/2], times[(len(times)*95-1)/100], r["rss_kib"], r["worker_pool"])
				pool, _ := r["worker_pool"].(map[string]any)
				if pool != nil {
					peak := pool["peak"].(float64)
					if peak < 4 || peak > 12 || (mode == "repeat" || mode == "ptr") && peak != 4 {
						t.Errorf("wrong worker count %v", peak)
					}
					if mode == "burst" && n == 128 && os.Getenv("SDM_POOL_IDLE") != "" {
						if peak != 12 {
							t.Errorf("peak %v", peak)
						}
						time.Sleep(33 * time.Second)
						idle := readNetwork(t, client)
						t.Logf("idle rssKiB=%v pool=%v", idle["rss_kib"], idle["worker_pool"])
						if idle["worker_pool"].(map[string]any)["workers"] != float64(4) || !ask("after.test.", 1) {
							t.Error("idle shrink failed")
						}
					}
				}
				if mode == "outage" && errors != n || mode != "outage" && (pool != nil || n <= 64) && errors != 0 {
					t.Errorf("unexpected failures %d", errors)
				}
				if mode == "repeat" && calls.Load() != 1 {
					t.Errorf("repeated upstream calls %d", calls.Load())
				}
			}
		})
	}
}
