package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func postKey(handler http.Handler, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body)))
	return w
}

func TestKeyHandler(t *testing.T) {
	key := "ssh-mldsa44-ed25519 " + testPQKey
	var writes []string
	handler := keyHandler(func(k string) { writes = append(writes, k) }, make(chan struct{}))
	for _, tc := range []struct {
		body   string
		status int
		count  int
	}{
		{key + " " + strings.Repeat("a", maxKeyBodySize-len(key)), 400, 0},
		{"invalid", 400, 0},
		{key + " searcher@test", 200, 1},
		{key, 409, 1},
	} {
		w := postKey(handler, tc.body)
		if w.Code != tc.status || len(writes) != tc.count {
			t.Fatalf("got status %d and %d writes, want %d and %d", w.Code, len(writes), tc.status, tc.count)
		}
	}
	if writes[0] != key {
		t.Error("stored key differs from submitted key")
	}
}

func TestConcurrentKeyUploads(t *testing.T) {
	var writes atomic.Int32
	handler := keyHandler(func(string) { writes.Add(1) }, make(chan struct{}))
	const requests = 16
	start := make(chan struct{})
	status := make(chan int, requests)
	for i := 0; i < requests; i++ {
		go func() {
			<-start
			status <- postKey(handler, "ssh-mldsa44-ed25519 "+testPQKey).Code
		}()
	}
	close(start)
	var successes int
	for i := 0; i < requests; i++ {
		switch code := <-status; code {
		case 200:
			successes++
		case 409:
		default:
			t.Errorf("unexpected status %d", code)
		}
	}
	if successes != 1 || writes.Load() != 1 {
		t.Errorf("got %d successes and %d writes, want one each", successes, writes.Load())
	}
}
