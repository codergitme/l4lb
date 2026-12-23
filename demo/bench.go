package main

import (
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

func extractName(body string) string {
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, "Name:") {
			return strings.TrimSpace(strings.TrimPrefix(line, "Name:"))
		}
	}
	return "unknown"
}

func percentile(sorted []time.Duration, p float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(float64(len(sorted)) * p)
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

func main() {
	url := flag.String("url", "http://127.0.0.1:20080/", "Target URL")
	total := flag.Int("n", 100000, "Total number of requests")
	conc := flag.Int("c", 64, "Number of concurrent workers")
	keepAlive := flag.Bool("keepalive", true, "Use HTTP keep-alive connections")
	flag.Parse()

	transport := &http.Transport{
		DisableKeepAlives:   !*keepAlive,
		MaxIdleConns:        *conc * 2,
		MaxIdleConnsPerHost: *conc * 2,
		MaxConnsPerHost:     0,
		IdleConnTimeout:     30 * time.Second,
		DialContext: (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   10 * time.Second,
	}

	var next atomic.Int64
	var okCount atomic.Int64
	var errCount atomic.Int64

	type workerResult struct {
		latencies []time.Duration
		dist      map[string]int64
	}
	results := make([]workerResult, *conc)

	start := time.Now()
	var wg sync.WaitGroup
	wg.Add(*conc)
	for w := 0; w < *conc; w++ {
		go func(id int) {
			defer wg.Done()
			lats := make([]time.Duration, 0, (*total / *conc)+64)
			dist := make(map[string]int64)
			for {
				i := next.Add(1)
				if i > int64(*total) {
					break
				}
				t0 := time.Now()
				resp, err := client.Get(*url)
				if err != nil {
					errCount.Add(1)
					continue
				}
				bodyBytes, err := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if err != nil || resp.StatusCode != http.StatusOK {
					errCount.Add(1)
					continue
				}
				dt := time.Since(t0)
				okCount.Add(1)
				lats = append(lats, dt)
				if *keepAlive {
					// With keep-alive, a single TCP connection stays pinned to one L4 backend.
					dist[extractName(string(bodyBytes))]++
				} else {
					dist[extractName(string(bodyBytes))]++
				}
			}
			results[id] = workerResult{latencies: lats, dist: dist}
		}(w)
	}
	wg.Wait()
	elapsed := time.Since(start)

	allLats := make([]time.Duration, 0, okCount.Load())
	totalDist := make(map[string]int64)
	for _, r := range results {
		allLats = append(allLats, r.latencies...)
		for k, v := range r.dist {
			totalDist[k] += v
		}
	}
	sort.Slice(allLats, func(i, j int) bool { return allLats[i] < allLats[j] })

	mode := "new-conn (Connection: close)"
	if *keepAlive {
		mode = "keep-alive"
	}
	fmt.Printf("Mode: %s | Requests: %d | Concurrency: %d\n", mode, *total, *conc)
	fmt.Printf("Succeeded: %d | Failed: %d | Elapsed: %.3fs | Throughput: %.1f req/s\n",
		okCount.Load(), errCount.Load(), elapsed.Seconds(), float64(okCount.Load())/elapsed.Seconds())
	if len(allLats) > 0 {
		fmt.Printf("Latency: min=%.2fms  p50=%.2fms  p95=%.2fms  p99=%.2fms  max=%.2fms\n",
			float64(allLats[0].Microseconds())/1000.0,
			float64(percentile(allLats, 0.50).Microseconds())/1000.0,
			float64(percentile(allLats, 0.95).Microseconds())/1000.0,
			float64(percentile(allLats, 0.99).Microseconds())/1000.0,
			float64(allLats[len(allLats)-1].Microseconds())/1000.0)
	}
	keys := make([]string, 0, len(totalDist))
	for k := range totalDist {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	fmt.Println("Backend distribution:")
	for _, k := range keys {
		fmt.Printf("  %-14s %d (%.1f%%)\n", k, totalDist[k], 100.0*float64(totalDist[k])/float64(okCount.Load()))
	}
}
