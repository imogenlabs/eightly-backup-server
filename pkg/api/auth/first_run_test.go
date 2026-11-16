package auth

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func TestFirstRun_StatusAndSetup(t *testing.T) {
	svc := tempService(t)
	mux := http.NewServeMux()
	svc.RegisterRoutes(mux)
	handler := svc.Middleware(mux)

	checkStatus := func(want bool) {
		t.Helper()
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/auth/status", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("status check: got %d, want 200", rec.Code)
		}
		var body struct {
			Configured *bool `json:"configured"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if body.Configured == nil || *body.Configured != want {
			t.Fatalf("status check: configured = %v, want %v", body.Configured, want)
		}
	}

	checkStatus(false)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/auth/setup",
		strings.NewReader(`{"username":"owner","password":"test-password","email":"owner@example.com"}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("first setup: got %d, want 200", rec.Code)
	}
	var body struct {
		Data PublicUser `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Data.Username != "owner" || body.Data.Role != "admin" {
		t.Fatalf("setup did not create the owner as admin: %+v", body.Data)
	}
	me := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	for _, cookie := range rec.Result().Cookies() {
		me.AddCookie(cookie)
	}
	meRec := httptest.NewRecorder()
	handler.ServeHTTP(meRec, me)
	if meRec.Code != http.StatusOK {
		t.Fatalf("owner session after setup: got %d, want 200", meRec.Code)
	}
	checkStatus(true)

	repeat := httptest.NewRecorder()
	handler.ServeHTTP(repeat, httptest.NewRequest(http.MethodPost, "/api/auth/setup",
		strings.NewReader(`{"username":"another-owner","password":"test-password"}`)))
	if repeat.Code != http.StatusConflict {
		t.Fatalf("repeat setup: got %d, want 409", repeat.Code)
	}
	if svc.Store.Count() != 1 {
		t.Fatalf("repeat setup created another account: got %d users, want 1", svc.Store.Count())
	}
}

func TestFirstRun_SlowSetupRefusedAfterAnotherCompletes(t *testing.T) {
	svc := tempService(t)
	mux := http.NewServeMux()
	svc.RegisterRoutes(mux)
	handler := svc.Middleware(mux)

	reader, writer := io.Pipe()
	t.Cleanup(func() {
		_ = reader.Close()
		_ = writer.Close()
	})
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/auth/setup", reader))
		done <- rec
	}()
	// Hold the first request inside JSON decoding while another completes setup.
	if _, err := io.WriteString(writer, `{"username":"slow-owner",`); err != nil {
		t.Fatal(err)
	}
	fast := httptest.NewRecorder()
	handler.ServeHTTP(fast, httptest.NewRequest(http.MethodPost, "/api/auth/setup",
		strings.NewReader(`{"username":"owner","password":"test-password"}`)))
	if fast.Code != http.StatusOK {
		t.Fatalf("first completed setup: got %d, want 200", fast.Code)
	}
	if _, err := io.WriteString(writer, `"password":"test-password"}`); err != nil {
		t.Fatal(err)
	}
	_ = writer.Close()
	slow := <-done
	if slow.Code != http.StatusConflict {
		t.Errorf("overlapping setup: got %d, want 409", slow.Code)
	}
	if svc.Store.Count() != 1 {
		t.Errorf("overlapping setup created %d users, want 1", svc.Store.Count())
	}
}

func TestFirstRun_ConcurrentSetupCreatesOnlyOneAdmin(t *testing.T) {
	svc := tempService(t)
	mux := http.NewServeMux()
	svc.RegisterRoutes(mux)
	handler := svc.Middleware(mux)

	const requests = 16
	ready := make(chan struct{}, requests)
	start := make(chan struct{})
	results := make(chan int, requests)
	for i := range requests {
		go func() {
			req := httptest.NewRequest(http.MethodPost, "/api/auth/setup",
				strings.NewReader(`{"username":"owner-`+strconv.Itoa(i)+`","password":"test-password"}`))
			rec := httptest.NewRecorder()
			ready <- struct{}{}
			<-start
			handler.ServeHTTP(rec, req)
			results <- rec.Code
		}()
	}
	for range requests {
		<-ready
	}
	close(start)
	successes := 0
	for range requests {
		switch code := <-results; code {
		case http.StatusOK:
			successes++
		case http.StatusConflict:
		default:
			t.Errorf("setup: got %d, want 200 or 409", code)
		}
	}
	if successes != 1 || svc.Store.Count() != 1 {
		t.Fatalf("concurrent setup: got %d successes and %d users, want 1 each", successes, svc.Store.Count())
	}
}
