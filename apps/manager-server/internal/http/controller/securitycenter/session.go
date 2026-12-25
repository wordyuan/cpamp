package securitycenter

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"net/http"
	"time"

	"github.com/hashicorp/golang-lru/v2"
)

const settingsSessionTTL = 8 * time.Hour

// 设置会话仅在当前进程中有效。服务端只保留与管理员凭据绑定的令牌摘要和固定过期时间。
type settingsSessions struct {
	required bool
	password [32]byte
	tokens   *lru.Cache[[32]byte, time.Time]
}

func newSettingsSessions(password string) *settingsSessions {
	tokens, err := lru.New[[32]byte, time.Time](256)
	if err != nil {
		panic(err) // 固定的正数容量是缓存的构造约束。
	}
	return &settingsSessions{required: password != "", password: sha256.Sum256([]byte(password)), tokens: tokens}
}

// 管理员密钥轮换后，旧令牌即使仍在有效期内也不能复用。
func sessionKey(r *http.Request, token string) [32]byte {
	return sha256.Sum256([]byte(r.Header.Get("Authorization") + "\x00" + token))
}

// 每次通过密码验证都签发独立随机令牌，不把密码用作会话凭据。
func (s *settingsSessions) unlock(r *http.Request, password string) (string, bool) {
	got := sha256.Sum256([]byte(password))
	if !s.required || subtle.ConstantTimeCompare(got[:], s.password[:]) != 1 {
		return "", false
	}
	token := rand.Text()
	s.tokens.Add(sessionKey(r, token), time.Now().Add(settingsSessionTTL))
	return token, true
}

// 只有未配置密码时才允许直接访问，访问不会延长已签发会话的期限。
func (s *settingsSessions) allowed(r *http.Request) bool {
	if !s.required {
		return true
	}
	key := sessionKey(r, r.Header.Get("X-Security-Session"))
	expires, ok := s.tokens.Get(key)
	if ok && !time.Now().Before(expires) {
		s.tokens.Remove(key)
		return false
	}
	return ok
}
