package middleware

import (
	"log"
	"net/http"
	"time"
)

// RequestLogger 在请求完成后通知可选的非阻塞审计队列，不改变响应处理。
func RequestLogger(next http.Handler, after ...func(*http.Request, int)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		recorder := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(recorder, r)
		for _, observe := range after {
			observe(r, recorder.status)
		}
		loggedPath := ""
		if r != nil && r.URL != nil {
			loggedPath = sanitizeLoggedPath(r.URL.Path)
		}
		log.Printf(
			"http %s %s status=%d duration=%s remote=%s",
			r.Method,
			loggedPath,
			recorder.status,
			time.Since(started),
			r.RemoteAddr,
		)
	})
}

func sanitizeLoggedPath(p string) string {
	for i := range len(p) {
		if p[i] < 0x20 || p[i] >= 0x7f {
			buf := make([]byte, len(p))
			for j := range len(p) {
				if p[j] < 0x20 || p[j] >= 0x7f {
					buf[j] = '?'
				} else {
					buf[j] = p[j]
				}
			}
			return string(buf)
		}
	}
	return p
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(status int) {
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}

func (r *statusRecorder) Unwrap() http.ResponseWriter {
	return r.ResponseWriter
}
