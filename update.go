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
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	updateRepo       = "zapstiko/S3-Checker"
	defaultUpdateAPI = "https://api.github.com/repos/" + updateRepo + "/releases/latest"
	updateMaxAsset   = 256 << 20
)

type updateAsset struct {
	Name string `json:"name"`
	URL  string `json:"browser_download_url"`
	Size int64  `json:"size"`
}

type updateRelease struct {
	TagName string        `json:"tag_name"`
	HTMLURL string        `json:"html_url"`
	Assets  []updateAsset `json:"assets"`
}

type updater struct {
	client *http.Client
	apiURL string
	ua     string
}

func newUpdater(ua, apiURL string) *updater {
	if apiURL == "" {
		apiURL = defaultUpdateAPI
	}
	return &updater{
		client: &http.Client{Timeout: 2 * time.Minute},
		apiURL: apiURL,
		ua:     ua,
	}
}

// runSelfUpdate replaces the running executable with the latest GitHub release.
func runSelfUpdate(ctx context.Context, ua string) error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locating executable: %w", err)
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return fmt.Errorf("resolving executable path: %w", err)
	}
	_, err = performUpdate(ctx, ua, "", exe)
	return err
}

// performUpdate checks the latest release and, if it is newer than the
// running version, downloads the matching asset, verifies its checksum,
// and atomically replaces exePath (keeping the old binary as exePath.old).
func performUpdate(ctx context.Context, ua, apiURL, exePath string) (bool, error) {
	u := newUpdater(ua, apiURL)

	fmt.Fprintf(os.Stderr, "[update] current version %s\n", version)
	rel, err := u.fetchLatest(ctx)
	if err != nil {
		return false, err
	}

	if compareVersions(rel.TagName, version) <= 0 {
		fmt.Fprintf(os.Stderr, "[update] already up to date (%s is the latest release)\n", rel.TagName)
		return false, nil
	}

	asset, err := pickUpdateAsset(rel, runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return false, err
	}

	var sums map[string]string
	if checksumAsset := findAsset(rel, "checksums.txt"); checksumAsset != nil {
		checksumData, err := u.download(ctx, checksumAsset.URL)
		if err != nil {
			return false, fmt.Errorf("downloading checksums: %w", err)
		}
		sums = parseChecksums(checksumData)
	}

	fmt.Fprintf(os.Stderr, "[update] downloading %s\n", asset.Name)
	data, err := u.download(ctx, asset.URL)
	if err != nil {
		return false, err
	}
	if sums != nil {
		if err := verifyChecksum(data, sums, asset.Name); err != nil {
			return false, err
		}
		fmt.Fprintf(os.Stderr, "[update] checksum verified\n")
	} else {
		fmt.Fprintf(os.Stderr, "[update] no checksums.txt asset; skipping verification\n")
	}

	dir := filepath.Dir(exePath)
	tmp, err := os.CreateTemp(dir, ".s3-checker-update-")
	if err != nil {
		return false, fmt.Errorf("creating temp file in %s (need write permission): %w", dir, err)
	}
	tmpName := tmp.Name()
	if err := tmp.Chmod(0o755); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return false, err
	}
	if err := extractUpdateArchive(data, runtime.GOOS, tmpName); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return false, err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return false, err
	}

	if err := installUpdatedBinary(tmpName, exePath); err != nil {
		os.Remove(tmpName)
		return false, err
	}

	fmt.Fprintf(os.Stderr, "[update] updated %s -> %s\n", version, rel.TagName)
	fmt.Fprintf(os.Stderr, "[update] previous binary saved as %s\n", exePath+".old")
	fmt.Fprintf(os.Stderr, "[update] release notes: %s\n", rel.HTMLURL)
	fmt.Fprintf(os.Stderr, "[update] verify with: %s -v\n", exePath)
	return true, nil
}

func (u *updater) fetchLatest(ctx context.Context) (*updateRelease, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.apiURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", u.ua)
	if token := firstNonEmptyEnv("GITHUB_TOKEN", "GH_TOKEN"); token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := u.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("contacting GitHub: %w", err)
	}
	defer resp.Body.Close()

	switch {
	case resp.StatusCode == http.StatusForbidden:
		return nil, fmt.Errorf("GitHub API denied the request (rate limit?); set GITHUB_TOKEN to raise limits")
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("GitHub API returned HTTP %d", resp.StatusCode)
	}

	var rel updateRelease
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&rel); err != nil {
		return nil, fmt.Errorf("decoding release metadata: %w", err)
	}
	if rel.TagName == "" {
		return nil, fmt.Errorf("release metadata contained no tag name")
	}
	return &rel, nil
}

func (u *updater) download(ctx context.Context, rawURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", u.ua)

	resp, err := u.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download returned HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, updateMaxAsset))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) >= updateMaxAsset {
		return nil, fmt.Errorf("asset exceeds the %d MB download limit", updateMaxAsset>>20)
	}
	return data, nil
}

func findAsset(rel *updateRelease, name string) *updateAsset {
	for i := range rel.Assets {
		if rel.Assets[i].Name == name {
			return &rel.Assets[i]
		}
	}
	return nil
}

// pickUpdateAsset selects the release asset for the current platform.
func pickUpdateAsset(rel *updateRelease, goos, goarch string) (updateAsset, error) {
	wantExt := ".tar.gz"
	if goos == "windows" {
		wantExt = ".zip"
	}
	prefix := fmt.Sprintf("s3-checker-%s-%s-%s", rel.TagName, goos, goarch)
	for _, asset := range rel.Assets {
		if strings.HasPrefix(asset.Name, prefix) && strings.HasSuffix(asset.Name, wantExt) {
			return asset, nil
		}
	}
	return updateAsset{}, fmt.Errorf("release %s has no asset for %s/%s", rel.TagName, goos, goarch)
}

func parseChecksums(data []byte) map[string]string {
	out := make(map[string]string)
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		out[strings.TrimSpace(fields[1])] = strings.ToLower(fields[0])
	}
	return out
}

func verifyChecksum(data []byte, sums map[string]string, name string) error {
	expected, ok := sums[name]
	if !ok {
		return fmt.Errorf("checksums.txt has no entry for %s", name)
	}
	sum := sha256.Sum256(data)
	if actual := hex.EncodeToString(sum[:]); actual != expected {
		return fmt.Errorf("checksum mismatch for %s: expected %s, got %s", name, expected, actual)
	}
	return nil
}

// extractUpdateArchive writes the platform binary from the release archive
// to dest. Archive entries are matched by base name, so path traversal in
// entry names cannot redirect the write.
func extractUpdateArchive(data []byte, goos, dest string) error {
	want := "s3-checker"
	if goos == "windows" {
		want += ".exe"
	}
	if goos == "windows" {
		return extractBinaryFromZip(data, want, dest)
	}
	return extractBinaryFromTarGz(data, want, dest)
}

func extractBinaryFromTarGz(data []byte, want, dest string) error {
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("reading gzip stream: %w", err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("reading tar entries: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg || filepath.Base(hdr.Name) != want {
			continue
		}
		return writeBinaryFile(tr, dest)
	}
	return fmt.Errorf("binary %q not found in archive", want)
}

func extractBinaryFromZip(data []byte, want, dest string) error {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return fmt.Errorf("reading zip archive: %w", err)
	}
	for _, f := range zr.File {
		if f.FileInfo().IsDir() || filepath.Base(f.Name) != want {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		err = writeBinaryFile(rc, dest)
		rc.Close()
		return err
	}
	return fmt.Errorf("binary %q not found in archive", want)
}

func writeBinaryFile(r io.Reader, dest string) error {
	f, err := os.OpenFile(dest, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, io.LimitReader(r, updateMaxAsset)); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// installUpdatedBinary swaps the new binary into place, keeping the old one
// as a .old backup so a broken update can be rolled back by hand.
func installUpdatedBinary(newBin, exePath string) error {
	oldPath := exePath + ".old"
	if err := os.Remove(oldPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("removing previous backup: %w", err)
	}
	if err := os.Rename(exePath, oldPath); err != nil {
		return fmt.Errorf("backing up current binary: %w", err)
	}
	if err := os.Rename(newBin, exePath); err != nil {
		if restoreErr := os.Rename(oldPath, exePath); restoreErr != nil {
			return fmt.Errorf("installing update (rollback also failed: %v): %w", restoreErr, err)
		}
		return fmt.Errorf("installing update: %w", err)
	}
	if err := os.Chmod(exePath, 0o755); err != nil {
		return fmt.Errorf("setting permissions: %w", err)
	}
	return nil
}

// compareVersions compares two version strings (with or without a leading
// "v"). Pre-release and build metadata suffixes are ignored. Returns -1, 0,
// or 1.
func compareVersions(a, b string) int {
	pa := semverParts(a)
	pb := semverParts(b)
	for i := 0; i < 3; i++ {
		if pa[i] != pb[i] {
			if pa[i] < pb[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

func semverParts(v string) [3]int {
	v = strings.ToLower(strings.TrimSpace(v))
	v = strings.TrimPrefix(v, "v")
	if i := strings.IndexAny(v, "-+"); i >= 0 {
		v = v[:i]
	}
	parts := strings.Split(v, ".")
	var out [3]int
	for i := 0; i < 3 && i < len(parts); i++ {
		n, _ := strconv.Atoi(strings.TrimSpace(parts[i]))
		out[i] = n
	}
	return out
}

func firstNonEmptyEnv(keys ...string) string {
	for _, key := range keys {
		if v := strings.TrimSpace(os.Getenv(key)); v != "" {
			return v
		}
	}
	return ""
}
