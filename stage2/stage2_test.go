package stage2

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"testing"

	"impostor/internal/envfile"
)

// Tests read the real answers from .env, so no answer is written in source code.
// Run from the project root after creating .env.
func loadTestConfig(t *testing.T) Config {
	t.Helper()
	_ = envfile.Load("../.env")
	cfg, err := LoadConfig()
	if err != nil {
		t.Skipf("ข้ามเทสต์: %v", err)
	}
	return cfg
}

func setup(t *testing.T) (string, *http.Client, Config) {
	t.Helper()
	cfg := loadTestConfig(t)
	mux := http.NewServeMux()
	New(cfg).Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	jar, _ := cookiejar.New(nil)
	return srv.URL + "/api/stage2", &http.Client{Jar: jar}, cfg
}

func post(t *testing.T, c *http.Client, url string, body interface{}) (int, map[string]interface{}) {
	t.Helper()
	raw, _ := json.Marshal(body)
	resp, err := c.Post(url, "application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	return decodeResp(t, resp)
}

func get(t *testing.T, c *http.Client, url string) (int, map[string]interface{}) {
	t.Helper()
	resp, err := c.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	return decodeResp(t, resp)
}

func decodeResp(t *testing.T, resp *http.Response) (int, map[string]interface{}) {
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]interface{}
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out
}

// completeUntilToken runs steps 1-5 with the configured answers and registers the given log.
func completeUntilToken(t *testing.T, base string, c *http.Client, cfg Config, tokenLog string) {
	t.Helper()
	code, _ := post(t, c, base+"/case", map[string]string{"code": cfg.CodeFromStage1})
	if code != http.StatusOK {
		t.Fatalf("case: %d", code)
	}
	post(t, c, base+"/field", map[string]string{"coverway": cfg.CoverwayCode, "statue": cfg.StatueCount, "garden": cfg.GardenPaths})
	post(t, c, base+"/analysis", map[string]interface{}{"verdicts": cfg.Verdicts})
	post(t, c, base+"/owner", map[string]string{"owner": cfg.OwnerID})
	post(t, c, base+"/token", map[string]string{"log": tokenLog})
}

func TestHappyPath(t *testing.T) {
	base, c, cfg := setup(t)
	owner, _ := cfg.OwnerToken()
	completeUntilToken(t, base, c, cfg, owner.Log)

	_, otp := get(t, c, base+"/otp")
	code := otp["data"].(map[string]interface{})["code"].(string)

	status, out := post(t, c, base+"/login", map[string]string{"password": cfg.PasswordFor(cfg.OwnerID), "otp": code})
	if status != http.StatusOK || out["ok"] != true {
		t.Fatalf("login failed: %d %v", status, out)
	}
}

func TestOrderIsEnforced(t *testing.T) {
	base, c, cfg := setup(t)
	status, _ := post(t, c, base+"/field", map[string]string{"coverway": cfg.CoverwayCode, "statue": cfg.StatueCount, "garden": cfg.GardenPaths})
	if status != http.StatusConflict {
		t.Fatalf("expected 409 when skipping the case step, got %d", status)
	}
}

func TestWrongTokenIsRejectedAtLogin(t *testing.T) {
	base, c, cfg := setup(t)
	var wrong string
	for _, tk := range cfg.Tokens {
		if tk.Owner != cfg.OwnerID {
			wrong = tk.Log
			break
		}
	}
	if wrong == "" {
		t.Skip("ไม่มี Token ของคนอื่นให้ทดสอบ")
	}
	completeUntilToken(t, base, c, cfg, wrong)

	_, otp := get(t, c, base+"/otp")
	code := otp["data"].(map[string]interface{})["code"].(string)
	status, out := post(t, c, base+"/login", map[string]string{"password": cfg.PasswordFor(cfg.OwnerID), "otp": code})
	if status == http.StatusOK {
		t.Fatalf("wrong token should not unlock: %v", out)
	}
}

func TestLockoutAfterThreeFailures(t *testing.T) {
	base, c, cfg := setup(t)
	owner, _ := cfg.OwnerToken()
	completeUntilToken(t, base, c, cfg, owner.Log)

	for i := 0; i < cfg.MaxFailures; i++ {
		post(t, c, base+"/login", map[string]string{"password": "wrong", "otp": "000000"})
	}
	status, _ := post(t, c, base+"/login", map[string]string{"password": "wrong", "otp": "000000"})
	if status != http.StatusTooManyRequests {
		t.Fatalf("expected lockout (429), got %d", status)
	}
}
