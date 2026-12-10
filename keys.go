package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

const maxKeyBodySize = 8 * 1024

// The SSH strings for the type and the 1344-byte key have a fixed 27-byte header (36 base64 characters).
// The key (1312-byte ML-DSA-44 || 32-byte Ed25519) fills whole base64 groups, so exactly 1792
// unpadded characters enforce both string lengths and canonical encoding with no trailing data.
var keyRe = regexp.MustCompile(`^ssh-mldsa44-ed25519 AAAAE3NzaC1tbGRzYTQ0LWVkMjU1MTkAAAVA[A-Za-z0-9+/]{896}[A-Za-z0-9+/]{896}$`)

func parseSearcherKey(s string) (string, error) {
	s = strings.TrimSpace(s)
	if !strings.ContainsAny(s, "\r\n") {
		fields := strings.Fields(s)
		if len(fields) >= 2 {
			key := fields[0] + " " + fields[1]
			if keyRe.MatchString(key) {
				return key, nil
			}
		}
	}
	return "", errors.New("expected ssh-mldsa44-ed25519 <base64> [comment]")
}

func waitForKey() {
	// Check if LUKS container exists
	cmd := exec.Command("cryptsetup", "isLuks", devicePath)
	if cmd.Run() == nil {
		// LUKS exists, extract key from header
		log.Println("Found existing LUKS container, extracting key...")
		cmd := exec.Command("cryptsetup", "token", "export", "--token-id", "1", devicePath)
		output, err := cmd.Output()
		if err != nil {
			log.Fatalf("Error exporting LUKS token: %v", err)
		}

		var token Token
		if err := json.Unmarshal(output, &token); err != nil {
			log.Fatalf("Error parsing token JSON: %v", err)
		}

		keyData, ok := token.UserData["metadata"]
		if !ok {
			log.Fatalln("Error: No metadata found in token")
		}
		key, err := parseSearcherKey(keyData)
		if err != nil {
			log.Fatalf("Failed to parse the key in the LUKS header: %v. Most likely the disk was set up with an unsupported key type and must be replaced with a new disk", err)
		}

		writeKey(key)
		log.Printf("Key extracted from LUKS header and written to %s", keyFile)
		return
	}

	// No LUKS container, start HTTP server to wait for key
	log.Printf("No LUKS container found, starting HTTP server on port %s...", httpPort)
	log.Println("Waiting for key to be provided via HTTP...")

	done := make(chan struct{})

	srv := &http.Server{Addr: ":" + httpPort, Handler: keyHandler(writeKey, done)}
	go srv.ListenAndServe()

	<-done

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	srv.Shutdown(ctx)

	log.Printf("Key received via HTTP and written to disk!")
}

func keyHandler(write func(string), done chan<- struct{}) http.HandlerFunc {
	var mu sync.Mutex
	var accepted bool
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			fmt.Fprint(w, "Only POST method is allowed")
			return
		}

		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxKeyBodySize))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprintf(w, "Error reading request: %v", err)
			return
		}

		key, err := parseSearcherKey(string(body))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, err)
			return
		}

		mu.Lock()
		defer mu.Unlock()
		if accepted {
			http.Error(w, "Key already received", http.StatusConflict)
			return
		}
		accepted = true
		write(key)
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "Key received and stored successfully")

		close(done)
	}
}

func writeKey(key string) {
	os.MkdirAll(sshDir, 0700)

	// Set ownership of .ssh directory
	if err := os.Chown(sshDir, 1000, 1000); err != nil {
		log.Printf("Warning: Could not set ownership on .ssh dir: %v", err)
	}

	// Write authorized_keys with correct permissions
	authKeysFile := filepath.Join(sshDir, "authorized_keys")
	f, err := os.OpenFile(authKeysFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		log.Fatalf("Error opening authorized_keys: %v", err)
	}
	defer f.Close()

	// SSH key options file
	options := "restrict"
	if data, err := os.ReadFile("/etc/tdx-init/key-options"); err == nil {
		if s := strings.TrimSpace(string(data)); s != "" {
			options = s
		}
	}
	if _, err := f.WriteString(options + " " + key + "\n"); err != nil {
		log.Fatalf("Error writing to authorized_keys: %v", err)
	}

	// Set ownership of authorized_keys file
	if err := os.Chown(authKeysFile, 1000, 1000); err != nil {
		log.Printf("Warning: Could not set ownership on authorized_keys: %v", err)
	}

	// Write to separate key file (still needed for the system)
	if err := os.WriteFile(keyFile, []byte(key), 0600); err != nil {
		log.Fatalf("Error writing key file: %v", err)
	}
}
