package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestPayloadSummary(t *testing.T) {
	if got := payloadSummary(map[int]string{}, 3); got != "" {
		t.Errorf("empty active should render empty, got %q", got)
	}
	got := payloadSummary(map[int]string{0: "beta-assets", 1: "alpha-backup", 2: "gamma-logs"}, 3)
	want := "alpha-backup, beta-assets, gamma-logs"
	if got != want {
		t.Errorf("payloadSummary = %q, want %q", got, want)
	}
	got = payloadSummary(map[int]string{0: "b", 1: "a", 2: "c", 3: "d", 4: "e"}, 3)
	want = "a, b, c (+2 more)"
	if got != want {
		t.Errorf("payloadSummary overflow = %q, want %q", got, want)
	}
	long := strings.Repeat("x", 50)
	got = payloadSummary(map[int]string{0: long}, 3)
	if !strings.HasPrefix(got, long[:37]) || !strings.HasSuffix(got, "...") {
		t.Errorf("long payload not truncated: %q", got)
	}
}

func TestCompareVersions(t *testing.T) {
	tests := []struct {
		a, b string
		want int
	}{
		{"v2.1.0", "v2.0.0", 1},
		{"v2.0.0", "v2.1.0", -1},
		{"v2.0.0", "v2.0.0", 0},
		{"2.0", "v2.0.0", 0},
		{"v2.1.0-beta", "v2.1.0", 0},
		{"v2.0.9", "v2.1.0", -1},
		{"v10.0.0", "v9.9.9", 1},
	}
	for _, tc := range tests {
		if got := compareVersions(tc.a, tc.b); got != tc.want {
			t.Errorf("compareVersions(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestPickUpdateAsset(t *testing.T) {
	rel := &updateRelease{
		TagName: "v2.1.0",
		Assets: []updateAsset{
			{Name: "s3-checker-v2.1.0-darwin-amd64.tar.gz"},
			{Name: "s3-checker-v2.1.0-darwin-arm64.tar.gz"},
			{Name: "s3-checker-v2.1.0-linux-amd64.tar.gz"},
			{Name: "s3-checker-v2.1.0-linux-arm64.tar.gz"},
			{Name: "s3-checker-v2.1.0-windows-amd64.zip"},
			{Name: "checksums.txt"},
		},
	}
	if got, err := pickUpdateAsset(rel, "linux", "amd64"); err != nil || got.Name != "s3-checker-v2.1.0-linux-amd64.tar.gz" {
		t.Errorf("linux/amd64 pick = %+v, err = %v", got, err)
	}
	if got, err := pickUpdateAsset(rel, "windows", "amd64"); err != nil || got.Name != "s3-checker-v2.1.0-windows-amd64.zip" {
		t.Errorf("windows/amd64 pick = %+v, err = %v", got, err)
	}
	if _, err := pickUpdateAsset(rel, "plan9", "arm"); err == nil {
		t.Error("expected error for unsupported platform")
	}
}

func TestParseChecksums(t *testing.T) {
	sums := parseChecksums([]byte("abc123  file-one.tar.gz\ndef456  file-two.zip\n\nnotaparse\n"))
	if len(sums) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(sums))
	}
	if sums["file-one.tar.gz"] != "abc123" || sums["file-two.zip"] != "def456" {
		t.Fatalf("unexpected sums: %+v", sums)
	}
}

func sha256HexOf(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func buildTestTarGz(t *testing.T, entryName string, content []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{
		Name:     entryName,
		Mode:     0o755,
		Size:     int64(len(content)),
		Typeflag: tar.TypeReg,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func buildTestZip(t *testing.T, entryName string, content []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create(entryName)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestPerformUpdate(t *testing.T) {
	exeDir := t.TempDir()
	exePath := filepath.Join(exeDir, "s3-checker")
	if err := os.WriteFile(exePath, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}

	assetName := "s3-checker-v9.9.9-" + runtime.GOOS + "-" + runtime.GOARCH
	if runtime.GOOS == "windows" {
		assetName += ".zip"
	} else {
		assetName += ".tar.gz"
	}
	entryName := "s3-checker-v9.9.9-" + runtime.GOOS + "-" + runtime.GOARCH + "/s3-checker"
	if runtime.GOOS == "windows" {
		entryName += ".exe"
	}
	newBinary := []byte("new-binary")

	var payload []byte
	if runtime.GOOS == "windows" {
		payload = buildTestZip(t, entryName, newBinary)
	} else {
		payload = buildTestTarGz(t, entryName, newBinary)
	}
	checksums := sha256HexOf(payload) + "  " + assetName + "\n"

	var serverURL string
	mux := http.NewServeMux()
	mux.HandleFunc("/api/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(updateRelease{
			TagName: "v9.9.9",
			HTMLURL: serverURL + "/rel",
			Assets: []updateAsset{
				{Name: assetName, URL: serverURL + "/asset"},
				{Name: "checksums.txt", URL: serverURL + "/checksums"},
			},
		})
	})
	mux.HandleFunc("/checksums", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(checksums))
	})
	mux.HandleFunc("/asset", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	serverURL = srv.URL

	updated, err := performUpdate(context.Background(), "test", srv.URL+"/api/releases/latest", exePath)
	if err != nil {
		t.Fatalf("performUpdate: %v", err)
	}
	if !updated {
		t.Fatal("expected an update to be applied")
	}

	got, err := os.ReadFile(exePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "new-binary" {
		t.Fatalf("binary not replaced: %q", got)
	}
	old, err := os.ReadFile(exePath + ".old")
	if err != nil {
		t.Fatalf("expected .old backup: %v", err)
	}
	if string(old) != "old-binary" {
		t.Fatalf("unexpected backup content: %q", old)
	}
	if info, err := os.Stat(exePath); err != nil || info.Mode().Perm()&0o100 == 0 {
		t.Fatalf("updated binary not executable: %v", err)
	}
}

func TestPerformUpdateAlreadyLatest(t *testing.T) {
	exeDir := t.TempDir()
	exePath := filepath.Join(exeDir, "s3-checker")
	if err := os.WriteFile(exePath, []byte("current"), 0o755); err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(updateRelease{TagName: "v1.0.0"})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	updated, err := performUpdate(context.Background(), "test", srv.URL+"/api", exePath)
	if err != nil {
		t.Fatalf("performUpdate: %v", err)
	}
	if updated {
		t.Error("expected no update for older release")
	}
	got, err := os.ReadFile(exePath)
	if err != nil || string(got) != "current" {
		t.Fatalf("binary should be untouched, got %q (%v)", got, err)
	}
}

func TestPerformUpdateChecksumMismatch(t *testing.T) {
	exeDir := t.TempDir()
	exePath := filepath.Join(exeDir, "s3-checker")
	if err := os.WriteFile(exePath, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}

	var serverURL string
	assetName := "s3-checker-v9.9.9-" + runtime.GOOS + "-" + runtime.GOARCH + ".tar.gz"
	mux := http.NewServeMux()
	mux.HandleFunc("/api/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(updateRelease{
			TagName: "v9.9.9",
			Assets: []updateAsset{
				{Name: assetName, URL: serverURL + "/asset"},
				{Name: "checksums.txt", URL: serverURL + "/checksums"},
			},
		})
	})
	mux.HandleFunc("/checksums", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("0000000000000000000000000000000000000000000000000000000000000000  " + assetName + "\n"))
	})
	mux.HandleFunc("/asset", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(buildTestTarGz(t, "s3-checker/s3-checker", []byte("tampered")))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	serverURL = srv.URL

	if _, err := performUpdate(context.Background(), "test", srv.URL+"/api/releases/latest", exePath); err == nil {
		t.Fatal("expected checksum mismatch error")
	}
	got, err := os.ReadFile(exePath)
	if err != nil || string(got) != "old" {
		t.Fatalf("binary should be untouched after failed update, got %q (%v)", got, err)
	}
}
