// Package stage2 implements Entity Authentication: the Impostor case file.
//
// Steps must be completed in order. All answers stay on the server.
package stage2

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"io/fs"
	"net/http"
	"strings"
	"sync"
	"time"

	"impostor/internal/httpx"
	"impostor/internal/stage"
)

const cookieName = "sid_stage2"

// Module is the stage2 implementation of stage.Module.
type Module struct {
	cfg      Config
	mu       sync.Mutex
	sessions map[string]*session
}

var _ stage.Module = (*Module)(nil)

// New creates the module with the given configuration.
func New(cfg Config) *Module {
	return &Module{cfg: cfg, sessions: map[string]*session{}}
}

func (m *Module) Name() string { return "stage2" }

func (m *Module) Assets() fs.FS {
	sub, err := fs.Sub(webFS, "web")
	if err != nil {
		panic(err)
	}
	return sub
}

type session struct {
	mu          sync.Mutex
	caseOpen    bool
	fieldOK     bool
	analysisOK  bool
	ownerOK     bool
	registered  string // Audit Log ID of the token the player registered
	failures    int
	lockedUntil time.Time
	unlocked    bool
	lastSeen    time.Time
}

func (m *Module) Register(mux *http.ServeMux) {
	base := "/api/" + m.Name()
	mux.HandleFunc(base+"/status", m.handleStatus)
	mux.HandleFunc(base+"/case", m.handleCase)
	mux.HandleFunc(base+"/field", m.handleField)
	mux.HandleFunc(base+"/analysis", m.handleAnalysis)
	mux.HandleFunc(base+"/owner", m.handleOwner)
	mux.HandleFunc(base+"/token", m.handleToken)
	mux.HandleFunc(base+"/otp", m.handleOTP)
	mux.HandleFunc(base+"/login", m.handleLogin)
}

// sessionFor returns the player's session, creating one and setting the cookie if needed.
func (m *Module) sessionFor(w http.ResponseWriter, r *http.Request) *session {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, s := range m.sessions {
		if time.Since(s.lastSeen) > m.cfg.SessionTTL {
			delete(m.sessions, id)
		}
	}
	if c, err := r.Cookie(cookieName); err == nil {
		if s, ok := m.sessions[c.Value]; ok {
			s.lastSeen = time.Now()
			return s
		}
	}
	id := newSID()
	s := &session{lastSeen: time.Now()}
	m.sessions[id] = s
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: id, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode})
	return s
}

func newSID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (m *Module) handleStatus(w http.ResponseWriter, r *http.Request) {
	if !httpx.Method(w, r, http.MethodGet) {
		return
	}
	s := m.sessionFor(w, r)
	s.mu.Lock()
	defer s.mu.Unlock()
	httpx.JSON(w, http.StatusOK, httpx.Result{OK: true, Data: map[string]interface{}{
		"caseOpen":   s.caseOpen,
		"fieldOK":    s.fieldOK,
		"analysisOK": s.analysisOK,
		"ownerOK":    s.ownerOK,
		"registered": s.registered,
		"unlocked":   s.unlocked,
	}})
}

func (m *Module) handleCase(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Code string `json:"code"`
	}
	s := m.sessionFor(w, r)
	if !httpx.DecodeBody(w, r, &in) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if strings.ToUpper(strings.TrimSpace(in.Code)) != m.cfg.CodeFromStage1 {
		httpx.JSON(w, http.StatusOK, httpx.Result{Message: "รหัสไม่ถูกต้อง ลองตรวจสอบอีกครั้ง"})
		return
	}
	s.caseOpen = true
	httpx.JSON(w, http.StatusOK, httpx.Result{OK: true, Message: "เปิดแฟ้มคดีแล้ว"})
}

func (m *Module) handleField(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Coverway string `json:"coverway"`
		Statue   string `json:"statue"`
		Garden   string `json:"garden"`
	}
	s := m.sessionFor(w, r)
	if !httpx.DecodeBody(w, r, &in) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.caseOpen {
		httpx.JSON(w, http.StatusConflict, httpx.Result{Message: "ต้องเปิดแฟ้มคดีก่อน"})
		return
	}
	ok := strings.ToUpper(strings.TrimSpace(in.Coverway)) == m.cfg.CoverwayCode &&
		strings.TrimSpace(in.Statue) == m.cfg.StatueCount &&
		strings.TrimSpace(in.Garden) == m.cfg.GardenPaths
	if !ok {
		httpx.JSON(w, http.StatusOK, httpx.Result{Message: "ค่าบางอย่างยังไม่ตรงกับหลักฐาน ลองไปตรวจอีกครั้ง"})
		return
	}
	s.fieldOK = true
	httpx.JSON(w, http.StatusOK, httpx.Result{OK: true, Message: "หลักฐานครบและตรงกัน"})
}

func (m *Module) handleAnalysis(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Verdicts map[string]string `json:"verdicts"`
	}
	s := m.sessionFor(w, r)
	if !httpx.DecodeBody(w, r, &in) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.fieldOK {
		httpx.JSON(w, http.StatusConflict, httpx.Result{Message: "ต้องลงพื้นที่เก็บหลักฐานก่อน"})
		return
	}
	var wrong []string
	for id, want := range m.cfg.Verdicts {
		if in.Verdicts[id] != want {
			wrong = append(wrong, id)
		}
	}
	if len(wrong) > 0 {
		httpx.JSON(w, http.StatusOK, httpx.Result{Message: "ยังไม่ถูกต้องสำหรับ: " + strings.Join(wrong, ", ")})
		return
	}
	s.analysisOK = true
	httpx.JSON(w, http.StatusOK, httpx.Result{OK: true, Message: "ถูกต้อง ทุกคำให้การถูกเทียบกับหลักฐานแล้ว"})
}

func (m *Module) handleOwner(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Owner string `json:"owner"`
	}
	s := m.sessionFor(w, r)
	if !httpx.DecodeBody(w, r, &in) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.analysisOK {
		httpx.JSON(w, http.StatusConflict, httpx.Result{Message: "ต้องวิเคราะห์คำให้การก่อน"})
		return
	}
	if in.Owner != m.cfg.OwnerID {
		httpx.JSON(w, http.StatusOK, httpx.Result{Message: "หลักฐานยังไม่สนับสนุนคนนี้ ลองพิจารณา Log และคำให้การอีกครั้ง"})
		return
	}
	s.ownerOK = true
	owner, _ := m.cfg.OwnerToken()
	logs := make([]string, 0, len(m.cfg.Tokens))
	for _, t := range m.cfg.Tokens {
		logs = append(logs, t.Log)
	}
	httpx.JSON(w, http.StatusOK, httpx.Result{OK: true,
		Message: "ถูกต้อง หลักฐานทั้งหมดชี้ไปที่เจ้าของบัญชีคนนี้",
		Data:    map[string]interface{}{"ownerLog": owner.Log, "tokenLogs": logs}})
}

// handleToken registers the chosen token and returns its secret for the player to add.
// Choosing a token that is not the owner's is allowed; login will reject its codes.
func (m *Module) handleToken(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Log string `json:"log"`
	}
	s := m.sessionFor(w, r)
	if !httpx.DecodeBody(w, r, &in) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.ownerOK {
		httpx.JSON(w, http.StatusConflict, httpx.Result{Message: "ต้องระบุเจ้าของบัญชีก่อน"})
		return
	}
	t, ok := m.cfg.TokenByLog(in.Log)
	if !ok {
		httpx.JSON(w, http.StatusBadRequest, httpx.Result{Message: "ไม่พบ Token นี้"})
		return
	}
	s.registered = t.Log
	owner, _ := m.cfg.OwnerToken()
	msg := "ลงทะเบียนแล้ว Token นี้ไม่ได้ผูกกับบัญชี ลองดูตอนยืนยันตัวตน"
	if t.Log == owner.Log {
		msg = "ลงทะเบียนสำเร็จ Token นี้ผูกกับบัญชีแล้ว"
	}
	httpx.JSON(w, http.StatusOK, httpx.Result{OK: true, Message: msg, Data: map[string]string{"secret": t.Secret}})
}

// handleOTP returns the current code of the registered token, computed on the server.
func (m *Module) handleOTP(w http.ResponseWriter, r *http.Request) {
	if !httpx.Method(w, r, http.MethodGet) {
		return
	}
	s := m.sessionFor(w, r)
	s.mu.Lock()
	reg := s.registered
	s.mu.Unlock()
	if reg == "" {
		httpx.JSON(w, http.StatusConflict, httpx.Result{Message: "ยังไม่ได้ลงทะเบียน Token"})
		return
	}
	t, _ := m.cfg.TokenByLog(reg)
	now := time.Now()
	code, err := m.cfg.OTPAt(t.Secret, now)
	if err != nil {
		httpx.JSON(w, http.StatusInternalServerError, httpx.Result{Message: "ตั้งค่า Token ไม่ถูกต้อง"})
		return
	}
	httpx.JSON(w, http.StatusOK, httpx.Result{OK: true, Data: map[string]interface{}{
		"code":      code,
		"remaining": m.cfg.RemainingSeconds(now),
		"log":       reg,
	}})
}

func (m *Module) handleLogin(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Password string `json:"password"`
		OTP      string `json:"otp"`
	}
	s := m.sessionFor(w, r)
	if !httpx.DecodeBody(w, r, &in) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.registered == "" {
		httpx.JSON(w, http.StatusConflict, httpx.Result{Message: "ต้องลงทะเบียน Token ก่อน"})
		return
	}
	now := time.Now()
	if now.Before(s.lockedUntil) {
		httpx.JSON(w, http.StatusTooManyRequests, httpx.Result{Message: "ล็อกชั่วคราว ลองใหม่ในอีกสักครู่"})
		return
	}

	owner, _ := m.cfg.OwnerToken()
	pwOK := subtle.ConstantTimeCompare([]byte(in.Password), []byte(m.cfg.PasswordFor(m.cfg.OwnerID))) == 1
	otpOK := m.otpAccepted(owner.Secret, strings.TrimSpace(in.OTP), now)
	correctToken := s.registered == owner.Log

	if pwOK && otpOK && correctToken {
		s.unlocked = true
		httpx.JSON(w, http.StatusOK, httpx.Result{OK: true, Message: "Authentication Successful · Access Granted"})
		return
	}

	s.failures++
	msg := "OTP ไม่ตรงหรือหมดอายุแล้ว ลองรอรหัสรอบใหม่"
	switch {
	case !pwOK:
		msg = "รหัสผ่านไม่ถูกต้อง ลองนึกถึงข้อมูลที่ได้จากการสอบปากคำของเจ้าของบัญชี"
	case !correctToken:
		msg = "OTP ไม่ตรง ดูเหมือนว่าลงทะเบียน Token ผิดอัน ลองกลับไปดูว่าอันไหนตรงกับเจ้าของบัญชี"
	}
	if s.failures >= m.cfg.MaxFailures {
		s.lockedUntil = now.Add(m.cfg.LockFor)
		s.failures = 0
		msg = "ผิดเกิน 3 ครั้ง ล็อก 30 วินาที"
	}
	httpx.JSON(w, http.StatusUnauthorized, httpx.Result{Message: msg})
}

// otpAccepted checks the current window and the earlier ones allowed by the config.
func (m *Module) otpAccepted(secret, code string, now time.Time) bool {
	for k := 0; k <= m.cfg.TOTPAcceptBack; k++ {
		want, err := m.cfg.OTPAt(secret, now.Add(-time.Duration(k*m.cfg.TOTPPeriod)*time.Second))
		if err != nil {
			return false
		}
		if subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 {
			return true
		}
	}
	return false
}
