package oneaddress

// A read-only update check. It tells a partner that a newer SDK exists and
// never installs anything: a receiver built on this SDK holds a decryption
// key, so it must not update itself. It asks the Go module proxy for one
// version, at most once a day, and logs one line when it is behind. What goes
// out is a GET of a public document with no partner id and no identifying
// header. A failure is "unknown" and logs nothing. ONEADDRESS_UPDATE_CHECK=off
// turns it off.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// SDKVersion is the version of this SDK. It must equal the newest version
// heading in CHANGELOG.md; pinned by test.
const SDKVersion = "1.1.1"

// UpdateGuideURL is the partner guide's page on updating safely.
const UpdateGuideURL = "https://partners.oneaddress.io/#updating-safely"

const updateRegistryURL = "https://proxy.golang.org/github.com/!one!address-!a!u/oneaddress-go-sdk/@latest"

var versionPattern = regexp.MustCompile(`^v?(\d{1,6})\.(\d{1,6})\.(\d{1,6})$`)

// UpdateCheckResult is one answer. State is "current", "available",
// "unknown" or "disabled".
type UpdateCheckResult struct {
	State   string
	Running string
	Latest  string
}

// UpdateCheckEnabled reports whether ONEADDRESS_UPDATE_CHECK leaves the check on.
func UpdateCheckEnabled(setting string) bool {
	switch strings.ToLower(strings.TrimSpace(setting)) {
	case "off", "never", "0", "false":
		return false
	}
	return true
}

func parseSemver(v string) ([3]int, bool) {
	m := versionPattern.FindStringSubmatch(v)
	if m == nil {
		return [3]int{}, false
	}
	var out [3]int
	for i := 0; i < 3; i++ {
		out[i], _ = strconv.Atoi(m[i+1])
	}
	return out, true
}

// IsNewerVersion compares numerically per field, so 1.10.0 is newer than 1.9.0.
func IsNewerVersion(latest, running string) bool {
	a, ok1 := parseSemver(latest)
	b, ok2 := parseSemver(running)
	if !ok1 || !ok2 {
		return false
	}
	for i := 0; i < 3; i++ {
		if a[i] != b[i] {
			return a[i] > b[i]
		}
	}
	return false
}

// UpdateAvailableLine is the one line logged when an update exists.
func UpdateAvailableLine(running, latest string) string {
	return fmt.Sprintf("update available: %s -> %s, see %s", running, latest, UpdateGuideURL)
}

// UpdateCheckMetric renders a Prometheus line: 1 when available, 0 otherwise.
func UpdateCheckMetric(r UpdateCheckResult) string {
	latest := r.Latest
	if latest == "" {
		latest = "unknown"
	}
	v := 0
	if r.State == "available" {
		v = 1
	}
	return fmt.Sprintf(`oneaddress_update_available{product="partner-sdk-go",running="%s",latest="%s"} %d`, r.Running, latest, v)
}

// UpdateCheckOptions configures CheckForUpdate. Zero values use the defaults.
type UpdateCheckOptions struct {
	Running  string
	Client   *http.Client
	URL      string
	Getenv   func(string) string
	Log      func(string)
	OnResult func(UpdateCheckResult)
	Interval time.Duration
}

func (o UpdateCheckOptions) withDefaults() UpdateCheckOptions {
	if o.Running == "" {
		o.Running = SDKVersion
	}
	if o.Client == nil {
		o.Client = &http.Client{Timeout: 5 * time.Second}
	}
	if o.URL == "" {
		o.URL = updateRegistryURL
	}
	if o.Getenv == nil {
		o.Getenv = os.Getenv
	}
	if o.Interval < time.Hour {
		o.Interval = 24 * time.Hour
	}
	return o
}

// CheckForUpdate makes one bounded request. It never returns an error: a
// failure is State "unknown".
func CheckForUpdate(ctx context.Context, opts UpdateCheckOptions) UpdateCheckResult {
	o := opts.withDefaults()
	if !UpdateCheckEnabled(o.Getenv("ONEADDRESS_UPDATE_CHECK")) {
		return UpdateCheckResult{State: "disabled", Running: o.Running}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, o.URL, nil)
	if err != nil {
		return UpdateCheckResult{State: "unknown", Running: o.Running}
	}
	res, err := o.Client.Do(req)
	if err != nil {
		return UpdateCheckResult{State: "unknown", Running: o.Running}
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return UpdateCheckResult{State: "unknown", Running: o.Running}
	}
	var body struct{ Version string }
	if err := json.NewDecoder(io.LimitReader(res.Body, 64*1024)).Decode(&body); err != nil {
		return UpdateCheckResult{State: "unknown", Running: o.Running}
	}
	if _, ok := parseSemver(body.Version); !ok {
		return UpdateCheckResult{State: "unknown", Running: o.Running}
	}
	latest := strings.TrimPrefix(body.Version, "v")
	state := "current"
	if IsNewerVersion(latest, o.Running) {
		state = "available"
	}
	return UpdateCheckResult{State: state, Running: o.Running, Latest: latest}
}

// UpdateCheck is a running daily check.
type UpdateCheck struct {
	mu     sync.Mutex
	last   UpdateCheckResult
	cancel context.CancelFunc
}

// Current returns the most recent result.
func (u *UpdateCheck) Current() UpdateCheckResult {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.last
}

// Stop ends the daily check.
func (u *UpdateCheck) Stop() { u.cancel() }

// StartUpdateCheck checks now, then daily, on a goroutine. It logs once per
// newer version, and a failed check keeps the last good answer.
func StartUpdateCheck(opts UpdateCheckOptions) *UpdateCheck {
	o := opts.withDefaults()
	if o.Log == nil {
		o.Log = func(s string) { fmt.Fprintln(os.Stderr, s) }
	}
	ctx, cancel := context.WithCancel(context.Background())
	u := &UpdateCheck{last: UpdateCheckResult{State: "unknown", Running: o.Running}, cancel: cancel}
	if !UpdateCheckEnabled(o.Getenv("ONEADDRESS_UPDATE_CHECK")) {
		u.last = UpdateCheckResult{State: "disabled", Running: o.Running}
		if o.OnResult != nil {
			o.OnResult(u.last)
		}
		return u
	}
	announced := ""
	run := func() {
		r := CheckForUpdate(ctx, o)
		u.mu.Lock()
		if r.State != "unknown" || u.last.State == "unknown" {
			u.last = r
		}
		last := u.last
		u.mu.Unlock()
		if last.State == "available" && last.Latest != announced {
			announced = last.Latest
			o.Log(UpdateAvailableLine(o.Running, last.Latest))
		}
		if o.OnResult != nil {
			o.OnResult(last)
		}
	}
	go func() {
		t := time.NewTicker(o.Interval)
		defer t.Stop()
		run()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				run()
			}
		}
	}()
	return u
}
