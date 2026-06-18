package main

import (
	"encoding/json"
	"log"
	"net/http"

	"github.com/imogenlabs/eightly-backup-server/internal/config"
)

func registerAPIRoutes() {
	http.HandleFunc("/api/tasks", handleTasks)

	http.HandleFunc("/api/config/certificates", handleCertificates)
}

func handleTasks(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"data":    []interface{}{},
	})
}

func handleCertificates(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch r.Method {
	case http.MethodGet:
		info, err := config.GetCertificateInfo()
		if err != nil {
			// Log internals server-side; return a generic message (SA-027 / EBS-98).
			log.Printf("[certificates] GetCertificateInfo: %v", err)
			w.WriteHeader(http.StatusInternalServerError)
			json.NewEncoder(w).Encode(map[string]interface{}{
				"success": false,
				"error":   "internal server error",
			})
			return
		}
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": true,
			"data":    info,
		})
	case http.MethodPost:
		var req struct {
			Cert string `json:"cert"`
			Key  string `json:"key"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]interface{}{
				"success": false,
				"error":   "invalid JSON",
			})
			return
		}
		if err := config.SaveCertificate(req.Cert, req.Key); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]interface{}{
				"success": false,
				"error":   err.Error(),
			})
			return
		}
		info, err := config.GetCertificateInfo()
		if err != nil {
			log.Printf("[certificates] GetCertificateInfo after save: %v", err)
			w.WriteHeader(http.StatusInternalServerError)
			json.NewEncoder(w).Encode(map[string]interface{}{
				"success": false,
				"error":   "internal server error",
			})
			return
		}
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": true,
			"data":    info,
		})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}
