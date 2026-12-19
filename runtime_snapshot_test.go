package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

func TestRedditRuntimeSnapshotMatchesReviewedSource(t *testing.T) {
	const root = "third_party/reddit-go"
	raw, err := os.ReadFile(filepath.Join(root, "UPSTREAM.json"))
	if err != nil {
		t.Fatal(err)
	}
	var metadata struct {
		Module         string            `json:"module"`
		SourceRevision string            `json:"source_revision"`
		SHA256         map[string]string `json:"sha256"`
	}
	if err := json.Unmarshal(raw, &metadata); err != nil {
		t.Fatal(err)
	}
	if metadata.Module != "github.com/teslashibe/reddit-go" || !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(metadata.SourceRevision) || len(metadata.SHA256) == 0 {
		t.Fatal("Reddit runtime snapshot requires an exact reviewed upstream commit and source inventory")
	}
	actual := map[string]string{}
	if err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		name, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if name != "UPSTREAM.json" {
			actual[filepath.ToSlash(name)] = path
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(actual) != len(metadata.SHA256) {
		t.Fatalf("Reddit runtime source inventory does not match provenance: %d files, %d hashes", len(actual), len(metadata.SHA256))
	}
	for name, path := range actual {
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(content)
		if metadata.SHA256[name] != hex.EncodeToString(sum[:]) {
			t.Fatalf("Reddit runtime source does not match reviewed provenance: %s", name)
		}
	}
}

func TestImpersonateRuntimeSnapshotMatchesReviewedSource(t *testing.T) {
	const root = "third_party/impersonate-go"
	raw, err := os.ReadFile(filepath.Join(root, "UPSTREAM.json"))
	if err != nil {
		t.Fatal(err)
	}
	var metadata struct {
		Module         string            `json:"module"`
		SourceRevision string            `json:"source_revision"`
		SHA256         map[string]string `json:"sha256"`
	}
	if err := json.Unmarshal(raw, &metadata); err != nil {
		t.Fatal(err)
	}
	if metadata.Module != "github.com/teslashibe/impersonate-go" || !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(metadata.SourceRevision) || len(metadata.SHA256) == 0 {
		t.Fatal("impersonate runtime snapshot requires an exact reviewed upstream commit and source inventory")
	}
	actual := map[string]string{}
	if err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		name, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if name != "UPSTREAM.json" {
			actual[filepath.ToSlash(name)] = path
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(actual) != len(metadata.SHA256) {
		t.Fatalf("impersonate runtime source inventory does not match provenance: %d files, %d hashes", len(actual), len(metadata.SHA256))
	}
	for name, path := range actual {
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(content)
		if metadata.SHA256[name] != hex.EncodeToString(sum[:]) {
			t.Fatalf("impersonate runtime source does not match reviewed provenance: %s", name)
		}
	}
}

func TestXRuntimeSnapshotMatchesReviewedSource(t *testing.T) {
	const root = "third_party/x-go"
	raw, err := os.ReadFile(filepath.Join(root, "UPSTREAM.json"))
	if err != nil {
		t.Fatal(err)
	}
	var metadata struct {
		Module         string            `json:"module"`
		SourceRevision string            `json:"source_revision"`
		SHA256         map[string]string `json:"sha256"`
	}
	if err := json.Unmarshal(raw, &metadata); err != nil {
		t.Fatal(err)
	}
	if metadata.Module != "github.com/teslashibe/x-go" || !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(metadata.SourceRevision) {
		t.Fatal("runtime snapshot requires an exact reviewed upstream commit")
	}
	// Original upstream hashes remain intact; local changes must be explicitly
	// inventoried against the same pinned revision rather than posing as upstream.
	expected := make(map[string]string, len(metadata.SHA256))
	for name, sum := range metadata.SHA256 {
		expected[name] = sum
	}
	patchedRaw, err := os.ReadFile(filepath.Join(root, "PATCHED.json"))
	if err == nil {
		var patched struct {
			UpstreamRevision string            `json:"upstream_revision"`
			Scope            string            `json:"scope"`
			SHA256           map[string]string `json:"sha256"`
		}
		if json.Unmarshal(patchedRaw, &patched) != nil || patched.UpstreamRevision != metadata.SourceRevision || patched.Scope == "" || len(patched.SHA256) == 0 {
			t.Fatal("runtime patches require reviewed provenance against the pinned source")
		}
		for name, sum := range patched.SHA256 {
			if filepath.Base(name) != name || filepath.Ext(name) != ".go" || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(sum) {
				t.Fatal("invalid patched runtime source inventory")
			}
			expected[name] = sum
		}
	} else if !os.IsNotExist(err) {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join(root, "*.go"))
	if err != nil || len(files) == 0 || len(files) != len(expected) {
		t.Fatal("runtime source inventory does not match provenance")
	}
	for _, file := range files {
		content, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(content)
		if expected[filepath.Base(file)] != hex.EncodeToString(sum[:]) {
			t.Fatalf("runtime source does not match reviewed provenance: %s", filepath.Base(file))
		}
	}
}
