package oneaddress

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"testing"
	"time"
)

func serveVersion(t *testing.T, body string, hits *int) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*hits++
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "" {
			t.Errorf("unexpected request %s %v", r.Method, r.Header)
		}
		_, _ = w.Write([]byte(body))
	}))
}

func noEnv(string) string { return "" }

func TestSDKVersionMatchesChangelog(t *testing.T) {
	b, err := os.ReadFile("CHANGELOG.md")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^## \[(\d+\.\d+\.\d+)\]`).FindSubmatch(b)
	if m == nil || string(m[1]) != SDKVersion {
		t.Fatalf("SDKVersion %s, newest CHANGELOG heading %q", SDKVersion, m)
	}
}

func TestIsNewerVersionNumeric(t *testing.T) {
	if !IsNewerVersion("1.10.0", "1.9.0") || IsNewerVersion("1.9.0", "1.10.0") || IsNewerVersion("1.1.0", "1.1.0") {
		t.Fatal("numeric compare wrong")
	}
	if IsNewerVersion("2.0.0-rc1", "1.0.0") {
		t.Fatal("pre-release must not parse")
	}
}

func TestCheckForUpdateAvailable(t *testing.T) {
	hits := 0
	srv := serveVersion(t, `{"Version":"v1.2.0","Time":"2026-11-01T00:00:00Z"}`, &hits)
	defer srv.Close()
	r := CheckForUpdate(context.Background(), UpdateCheckOptions{Running: "1.1.0", URL: srv.URL, Getenv: noEnv})
	if r.State != "available" || r.Latest != "1.2.0" {
		t.Fatalf("got %+v", r)
	}
	want := "update available: 1.1.0 -> 1.2.0, see https://partners.oneaddress.io/#updating-safely"
	if got := UpdateAvailableLine("1.1.0", "1.2.0"); got != want {
		t.Fatalf("line %q", got)
	}
	if got := UpdateCheckMetric(r); got != `oneaddress_update_available{product="partner-sdk-go",running="1.1.0",latest="1.2.0"} 1` {
		t.Fatalf("metric %q", got)
	}
}

func TestCheckForUpdateHostileOrFailed(t *testing.T) {
	hits := 0
	srv := serveVersion(t, "{\"Version\":\"v9.9.9\\u001b]0;x\"}", &hits)
	defer srv.Close()
	if r := CheckForUpdate(context.Background(), UpdateCheckOptions{URL: srv.URL, Getenv: noEnv}); r.State != "unknown" {
		t.Fatalf("hostile version accepted: %+v", r)
	}
	if r := CheckForUpdate(context.Background(), UpdateCheckOptions{URL: "http://127.0.0.1:1", Getenv: noEnv}); r.State != "unknown" {
		t.Fatalf("refused connection: %+v", r)
	}
}

func TestOffSwitchMakesNoRequest(t *testing.T) {
	hits := 0
	srv := serveVersion(t, `{"Version":"v9.0.0"}`, &hits)
	defer srv.Close()
	for _, v := range []string{"off", "OFF", "0", "false", "never"} {
		env := func(string) string { return v }
		if r := CheckForUpdate(context.Background(), UpdateCheckOptions{URL: srv.URL, Getenv: env}); r.State != "disabled" {
			t.Fatalf("%s: %+v", v, r)
		}
		StartUpdateCheck(UpdateCheckOptions{URL: srv.URL, Getenv: env}).Stop()
	}
	if hits != 0 {
		t.Fatalf("%d requests with the check off", hits)
	}
}

func TestStartUpdateCheckLogsOnce(t *testing.T) {
	hits := 0
	srv := serveVersion(t, `{"Version":"v1.2.0"}`, &hits)
	defer srv.Close()
	lines := make(chan string, 4)
	done := make(chan UpdateCheckResult, 4)
	u := StartUpdateCheck(UpdateCheckOptions{
		Running: "1.1.0", URL: srv.URL, Getenv: noEnv,
		Log: func(s string) { lines <- s }, OnResult: func(r UpdateCheckResult) { done <- r },
	})
	defer u.Stop()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("no result")
	}
	if got := <-lines; got != UpdateAvailableLine("1.1.0", "1.2.0") {
		t.Fatalf("line %q", got)
	}
	if u.Current().State != "available" {
		t.Fatalf("current %+v", u.Current())
	}
}
