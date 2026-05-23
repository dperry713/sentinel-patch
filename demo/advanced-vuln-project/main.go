package main

import (
	"database/sql"
	"fmt"
	"net/http"
	"os"
	"os/exec"
)

// Leaked Private Key
var PrivateKeyPem = `-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC3yQd...
-----END PRIVATE KEY-----`

var db *sql.DB

func goProfileHandler(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name") // SOURCE

	// Vulnerability: Go SQL Injection (SINK)
	query := fmt.Sprintf("SELECT * FROM users WHERE name = '%s'", name)
	rows, _ := db.Query(query)
	defer rows.Close()

	fmt.Fprintf(w, "Profile queried successfully")
}

func goExecHandler(w http.ResponseWriter, r *http.Request) {
	cmdInput := r.URL.Query().Get("cmd") // SOURCE

	// Vulnerability: Go Command execution injection (SINK)
	cmd := exec.Command("sh", "-c", cmdInput)
	output, _ := cmd.CombinedOutput()

	w.Write(output)
}

func goDownloadHandler(w http.ResponseWriter, r *http.Request) {
	fileName := r.URL.Query().Get("file") // SOURCE

	// Vulnerability: Go path traversal (SINK)
	file, _ := os.Open(fileName)
	defer file.Close()

	fmt.Fprintf(w, "File loaded successfully")
}

func main() {
	http.HandleFunc("/api/go/profile", goProfileHandler)
	http.HandleFunc("/api/go/exec", goExecHandler)
	http.HandleFunc("/api/go/download", goDownloadHandler)
	http.ListenAndServe(":3003", nil)
}
