package main

import (
	"context"
	"log"
	"sync"
	"time"

	"github.com/certforge-llc/certforge-discovery/internal/client"
	"github.com/certforge-llc/certforge-discovery/internal/scan"
)

const (
	livePollInterval = 30 * time.Second // how often the agent asks for queued live checks
	liveWorkers      = 10               // hosts checked at once
	liveBatch        = 50               // results per POST
)

// liveCheckLoop asks CertGov every 30 seconds whether someone started a
// "Check which are live" run for this agent, and runs it.
func liveCheckLoop(ctx context.Context, opts scanOpts) {
	c, err := newClient(opts.cfg)
	if err != nil {
		log.Printf("[live] client setup failed, live checks disabled: %v", err)
		return
	}
	t := time.NewTicker(livePollInterval)
	defer t.Stop()
	lastErr := ""
	for {
		work, err := c.ClaimLiveCheck()
		if err != nil {
			// Log a failure once, not every 30 seconds (older CertGov servers
			// don't have the endpoint at all).
			if err.Error() != lastErr {
				log.Printf("[live] poll: %v", err)
				lastErr = err.Error()
			}
		} else if lastErr = ""; work.RunID != "" {
			runLiveCheck(ctx, c, work, opts)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func runLiveCheck(ctx context.Context, c *client.Client, work *client.LiveCheckWork, opts scanOpts) {
	pqc, fp := opts.pqcOptions(), opts.fingerprintOptions(work.HTTPProbe)
	if pqc.Enabled {
		pqc.HostLibs = scan.DetectCryptoLibs()
	}
	log.Printf("[live] run %s: checking %d host(s)", work.RunID, len(work.Hosts))
	start := time.Now()
	jobs := make(chan string)
	out := make(chan client.LiveHostResult)
	var wg sync.WaitGroup
	for i := 0; i < liveWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for h := range jobs {
				out <- scan.CheckLiveHost(ctx, h, work.Ports, pqc, fp)
			}
		}()
	}
	go func() {
		for _, h := range work.Hosts {
			if ctx.Err() != nil {
				break
			}
			jobs <- h
		}
		close(jobs)
		wg.Wait()
		close(out)
	}()

	var batch []client.LiveHostResult
	live := 0
	for r := range out {
		if r.Status == "serving" {
			live++
		}
		batch = append(batch, r)
		if len(batch) >= liveBatch {
			if err := c.PostLiveCheck(work.RunID, batch, false); err != nil {
				log.Printf("[live] run %s: post: %v", work.RunID, err)
			}
			batch = nil
		}
	}
	if ctx.Err() != nil {
		return // shutting down; CertGov hands the run out again after 10 minutes
	}
	if err := c.PostLiveCheck(work.RunID, batch, true); err != nil {
		log.Printf("[live] run %s: final post: %v", work.RunID, err)
		return
	}
	log.Printf("[live] run %s: done in %s, %d of %d host(s) answered", work.RunID,
		time.Since(start).Round(time.Second), live, len(work.Hosts))
}
