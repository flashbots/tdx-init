package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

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
			// Disks set up before the switch to post-quantum keys hold a bare
			// Ed25519 key. They are not supported: attach a new disk.
			log.Fatalf("Error: Invalid key in LUKS token (%v). Only %s keys are supported; this disk must be replaced with a new one.", err, searcherKeyType)
		}

		writeKey(key)
		log.Printf("Key extracted from LUKS header and written to %s", keyFile)
		return
	}

	// No LUKS container, start HTTP server to wait for key
	log.Printf("No LUKS container found, starting HTTP server on port %s...", httpPort)
	log.Println("Waiting for key to be provided via HTTP...")

	done := make(chan struct{})
	// Only the first valid key is accepted. Without this, two requests that
	// arrive before the server shuts down could both write a key, and the
	// last one would win.
	var acceptMu sync.Mutex
	accepted := false

	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			fmt.Fprint(w, "Only POST method is allowed")
			return
		}

		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxKeyRequestSize))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprintf(w, "Error reading request: %v", err)
			return
		}

		key, err := parseSearcherKey(string(body))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprintf(w, "Invalid key: %v. Expected an OpenSSH public key line: %s <base64>", err, searcherKeyType)
			return
		}

		acceptMu.Lock()
		defer acceptMu.Unlock()
		if accepted {
			w.WriteHeader(http.StatusConflict)
			fmt.Fprint(w, "A key has already been provided")
			return
		}
		accepted = true

		writeKey(key)
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "Key received and stored successfully")

		close(done)
	})

	srv := &http.Server{Addr: ":" + httpPort}
	go srv.ListenAndServe()

	<-done

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	srv.Shutdown(ctx)

	log.Printf("Key received via HTTP and written to disk!")
}

var keyMu sync.Mutex

func writeKey(key string) {
	keyMu.Lock()
	defer keyMu.Unlock()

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
	// key is the canonical "<type> <base64>" line from parseSearcherKey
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
