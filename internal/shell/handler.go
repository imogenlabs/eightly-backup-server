package shell

import (
	"encoding/json"
	"log"
	"net/http"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/creack/pty"
	"github.com/gorilla/websocket"
	"github.com/imogenlabs/eightly-backup-server/pkg/api/auth"
)

type Handler struct {
	authService *auth.Service
	upgrader    websocket.Upgrader
}

type resizeMsg struct {
	Type string `json:"type"`
	Cols uint16 `json:"cols"`
	Rows uint16 `json:"rows"`
}

func NewHandler(authService *auth.Service) *Handler {
	h := &Handler{authService: authService}
	h.upgrader = websocket.Upgrader{
		ReadBufferSize:  4096,
		WriteBufferSize: 4096,
		CheckOrigin:     h.checkOrigin,
	}
	return h
}

func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/shell/ws", h.handleShell)
}

// checkOrigin restricts the shell WebSocket upgrade to the dashboard's own
// origin (SA-025 / EBS-96). The shell is a root PTY, so the origin gate is a
// hard requirement, not best-effort: a missing/empty Origin is denied (it can no
// longer be assumed to be a same-origin browser fetch), and a present Origin must
// match the request Host exactly.
func (h *Handler) checkOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return false
	}
	originHost := origin
	if idx := strings.Index(origin, "://"); idx >= 0 {
		originHost = origin[idx+3:]
	}
	return originHost == r.Host
}

func (h *Handler) handleShell(w http.ResponseWriter, r *http.Request) {
	u := auth.CurrentUser(r)
	if u == nil || u.Role != "admin" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "admin access required",
		})
		return
	}

	log.Printf("[shell] session opened by user=%s (%s) from=%s", u.Username, u.ID, r.RemoteAddr)

	ws, err := h.upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Printf("[shell] websocket upgrade failed: %v", err)
		return
	}
	defer ws.Close()

	ws.SetReadLimit(16 * 1024)
	ws.SetReadDeadline(time.Now().Add(60 * time.Second))
	ws.SetPongHandler(func(string) error {
		ws.SetReadDeadline(time.Now().Add(60 * time.Second))
		return nil
	})

	cmd := exec.Command("/bin/bash", "--login")
	cmd.Env = []string{
		"TERM=xterm-256color",
		"HOME=/root",
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"SHELL=/bin/bash",
		"LANG=en_US.UTF-8",
		"USER=root",
	}

	ptmx, err := pty.Start(cmd)
	if err != nil {
		log.Printf("[shell] pty start failed: %v", err)
		ws.WriteMessage(websocket.TextMessage, []byte("\r\nFailed to start shell: "+err.Error()+"\r\n"))
		return
	}
	defer ptmx.Close()

	_, msg, err := ws.ReadMessage()
	if err == nil {
		var initSize resizeMsg
		if json.Unmarshal(msg, &initSize) == nil && initSize.Type == "resize" && initSize.Cols > 0 && initSize.Rows > 0 {
			pty.Setsize(ptmx, &pty.Winsize{Rows: initSize.Rows, Cols: initSize.Cols})
		} else {
			ptmx.Write(msg)
		}
	}

	var once sync.Once
	done := make(chan struct{})
	closeDone := func() { once.Do(func() { close(done) }) }

	// PTY stdout → WebSocket
	go func() {
		defer closeDone()
		buf := make([]byte, 4096)
		for {
			n, err := ptmx.Read(buf)
			if n > 0 {
				ws.SetWriteDeadline(time.Now().Add(10 * time.Second))
				if werr := ws.WriteMessage(websocket.TextMessage, buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()

	// WebSocket → PTY stdin
	go func() {
		defer closeDone()
		for {
			_, msg, err := ws.ReadMessage()
			if err != nil {
				return
			}
			var rm resizeMsg
			if json.Unmarshal(msg, &rm) == nil && rm.Type == "resize" {
				if rm.Cols > 0 && rm.Rows > 0 {
					pty.Setsize(ptmx, &pty.Winsize{Rows: rm.Rows, Cols: rm.Cols})
				}
				continue
			}
			if _, err := ptmx.Write(msg); err != nil {
				return
			}
		}
	}()

	// Ping keepalive
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				ws.SetWriteDeadline(time.Now().Add(10 * time.Second))
				if err := ws.WriteMessage(websocket.PingMessage, nil); err != nil {
					closeDone()
					return
				}
			case <-done:
				return
			}
		}
	}()

	<-done

	if cmd.Process != nil {
		cmd.Process.Signal(syscall.SIGTERM)
		exited := make(chan struct{})
		go func() {
			cmd.Wait()
			close(exited)
		}()
		select {
		case <-exited:
		case <-time.After(5 * time.Second):
			cmd.Process.Kill()
			cmd.Wait()
		}
	}

	log.Printf("[shell] session closed for user=%s (%s)", u.Username, u.ID)
}
