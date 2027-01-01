package main

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestGracefulShutdownSeparateTimeouts(t *testing.T) {
	var bgFinished atomic.Bool
	httpStarted := time.Now()
	var httpElapsed time.Duration

	gracefulShutdown(
		nil,
		func(ctx context.Context) error {
			<-ctx.Done()
			httpElapsed = time.Since(httpStarted)
			return ctx.Err()
		},
		func() {
			time.Sleep(60 * time.Millisecond)
			bgFinished.Store(true)
		},
		40*time.Millisecond,
		500*time.Millisecond,
	)

	if httpElapsed < 35*time.Millisecond {
		t.Fatalf("expected HTTP shutdown to wait for its timeout, elapsed=%v", httpElapsed)
	}
	if !bgFinished.Load() {
		t.Fatal("background workers were starved by slow HTTP shutdown timeout")
	}
}

func TestGracefulShutdownRespectsBGTimeout(t *testing.T) {
	releaseBG := make(chan struct{})
	defer close(releaseBG)

	start := time.Now()
	gracefulShutdown(
		nil,
		func(ctx context.Context) error { return nil },
		func() { <-releaseBG },
		100*time.Millisecond,
		50*time.Millisecond,
	)
	elapsed := time.Since(start)
	if elapsed < 45*time.Millisecond || elapsed > 400*time.Millisecond {
		t.Fatalf("expected gracefulShutdown to bound background wait near 50ms, elapsed=%v", elapsed)
	}
}
