// Package fsx holds the file helpers the engine's command and packages share: atomic output, file hashes,
// the `-o fmt=file` spec, JSON input files and PROGRESS lines. It uses the standard library only.
package fsx

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// WriteAtomic writes a file through fn into a temporary file in the same folder and renames it into place, so a
// reader never sees half a file. An empty path writes to standard output.
func WriteAtomic(path string, fn func(io.Writer) error) error {
	if path == "" {
		return fn(os.Stdout)
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()
	if err := fn(tmp); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	ok = true
	return nil
}

// WriteFileAtomic writes data to path atomically (see WriteAtomic).
func WriteFileAtomic(path string, data []byte) error {
	return WriteAtomic(path, func(w io.Writer) error {
		_, err := w.Write(data)
		return err
	})
}

// SHA256File returns the lowercase hex SHA-256 of a file.
func SHA256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// SHA256Hex returns the lowercase hex SHA-256 of data.
func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// ParseOutSpec splits `-o fmt[=file]`: "json=out.json" → ("json", "out.json"), "table" → ("table", "").
// The format is lowercased and both parts are trimmed.
func ParseOutSpec(spec string) (format, file string) {
	if eq := strings.IndexByte(spec, '='); eq >= 0 {
		return strings.ToLower(strings.TrimSpace(spec[:eq])), strings.TrimSpace(spec[eq+1:])
	}
	return strings.ToLower(strings.TrimSpace(spec)), ""
}

// ReadJSON reads a JSON file into dst.
func ReadJSON(path string, dst any) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, dst)
}

// ProgressWriter is where Progress writes; tests may replace it.
var ProgressWriter io.Writer = os.Stderr

// Progress writes one `PROGRESS <0-100> <message>` line to standard error.
func Progress(pct int, format string, args ...any) {
	ProgressTo(ProgressWriter, pct, format, args...)
}

// ProgressTo writes one `PROGRESS <0-100> <message>` line to w; values outside 0-100 are clamped.
func ProgressTo(w io.Writer, pct int, format string, args ...any) {
	if pct < 0 {
		pct = 0
	} else if pct > 100 {
		pct = 100
	}
	fmt.Fprintf(w, "PROGRESS %d %s\n", pct, fmt.Sprintf(format, args...))
}
