package stage2

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"os"
	"strings"
	"time"
)

// Token is an authenticator secret that appears in the Audit Log.
type Token struct {
	Log    string
	Secret string // base32
	Owner  string // suspect ID this token belongs to
}

// Config holds every answer and rule for the stage. Only the server knows it.
// Answers are loaded from environment variables (see .env.example), never from source code.
type Config struct {
	CodeFromStage1 string
	CoverwayCode   string
	StatueCount    string
	GardenPaths    string
	OwnerID        string
	Pets           map[string]string
	Verdicts       map[string]string
	Tokens         []Token

	TOTPPeriod     int // seconds per code (the game uses 120; authenticator apps use 30)
	TOTPAcceptBack int // earlier windows still accepted

	MaxFailures int
	LockFor     time.Duration
	SessionTTL  time.Duration
}

// suspectIDs lists the suspects. The IDs are public; their answers come from the environment.
var suspectIDs = []string{"alex", "bella", "chris", "dana"}

// LoadConfig reads every secret answer from environment variables.
// It returns an error listing anything missing, so a misconfigured server does not start.
func LoadConfig() (Config, error) {
	var missing []string
	get := func(key string) string {
		v := strings.TrimSpace(os.Getenv(key))
		if v == "" {
			missing = append(missing, key)
		}
		return v
	}

	c := Config{
		CodeFromStage1: get("STAGE1_CODE"),
		CoverwayCode:   get("STAGE2_COVERWAY"),
		StatueCount:    get("STAGE2_STATUE"),
		GardenPaths:    get("STAGE2_GARDEN"),
		OwnerID:        get("STAGE2_OWNER"),
		Pets:           map[string]string{},
		Verdicts:       map[string]string{},

		TOTPPeriod:     120,
		TOTPAcceptBack: 2,
		MaxFailures:    3,
		LockFor:        30 * time.Second,
		SessionTTL:     2 * time.Hour,
	}
	for _, id := range suspectIDs {
		upper := strings.ToUpper(id)
		c.Pets[id] = get("STAGE2_PET_" + upper)
		c.Verdicts[id] = get("STAGE2_VERDICT_" + upper)
	}

	tokenList := get("STAGE2_TOKENS")
	if len(missing) > 0 {
		return Config{}, fmt.Errorf("ยังไม่ได้ตั้งค่า: %s", strings.Join(missing, ", "))
	}

	tokens, err := parseTokens(tokenList)
	if err != nil {
		return Config{}, err
	}
	c.Tokens = tokens

	if _, ok := c.OwnerToken(); !ok {
		return Config{}, fmt.Errorf("STAGE2_OWNER ต้องตรงกับเจ้าของ Token อย่างน้อยหนึ่งอัน")
	}
	return c, nil
}

// parseTokens reads "LOG:SECRET:OWNER,LOG:SECRET:OWNER,...".
func parseTokens(s string) ([]Token, error) {
	var out []Token
	for _, item := range strings.Split(s, ",") {
		parts := strings.Split(strings.TrimSpace(item), ":")
		if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
			return nil, fmt.Errorf("รูปแบบ STAGE2_TOKENS ไม่ถูกต้อง ควรเป็น LOG:SECRET:OWNER")
		}
		out = append(out, Token{Log: parts[0], Secret: parts[1], Owner: parts[2]})
	}
	return out, nil
}

// OwnerToken returns the token that belongs to the real owner.
func (c Config) OwnerToken() (Token, bool) {
	for _, t := range c.Tokens {
		if t.Owner == c.OwnerID {
			return t, true
		}
	}
	return Token{}, false
}

// TokenByLog finds a token by its Audit Log ID.
func (c Config) TokenByLog(l string) (Token, bool) {
	for _, t := range c.Tokens {
		if t.Log == l {
			return t, true
		}
	}
	return Token{}, false
}

// PasswordFor builds the account password for an owner.
func (c Config) PasswordFor(owner string) string {
	return fmt.Sprintf("%s-%s-%s-%s", c.CodeFromStage1, c.Pets[owner], c.StatueCount, c.GardenPaths)
}

// OTPAt computes the code for one time window (RFC 6238, HMAC-SHA1, 6 digits).
func (c Config) OTPAt(secret string, t time.Time) (string, error) {
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(secret))
	if err != nil {
		return "", err
	}
	counter := uint64(t.Unix() / int64(c.TOTPPeriod))
	msg := make([]byte, 8)
	binary.BigEndian.PutUint64(msg, counter)

	mac := hmac.New(sha1.New, key)
	mac.Write(msg)
	sum := mac.Sum(nil)

	off := sum[len(sum)-1] & 0x0f
	code := (uint32(sum[off]&0x7f)<<24 | uint32(sum[off+1])<<16 | uint32(sum[off+2])<<8 | uint32(sum[off+3])) % 1000000
	return fmt.Sprintf("%06d", code), nil
}

// RemainingSeconds is how long the current code stays on screen.
func (c Config) RemainingSeconds(now time.Time) int {
	return c.TOTPPeriod - int(now.Unix()%int64(c.TOTPPeriod))
}
