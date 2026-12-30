package main

import (
	"go/scanner"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRepositoryHasNoInternalAgentFilesOrCodeComments(t *testing.T) {
	forbidden := []string{
		"AGENTS.md",
		"CLAUDE.md",
		".agents",
		".claude",
	}
	for _, rel := range forbidden {
		if _, err := os.Stat(rel); err == nil {
			t.Errorf("forbidden internal agent path present: %s", rel)
		}
	}

	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "third_party", "target", "node_modules", "dist":
				return filepath.SkipDir
			}
			if d.Name() == ".agents" || d.Name() == ".claude" {
				t.Errorf("forbidden internal agent directory present: %s", path)
				return filepath.SkipDir
			}
			return nil
		}
		if d.Name() == "AGENTS.md" || d.Name() == "CLAUDE.md" {
			t.Errorf("forbidden internal agent file present: %s", path)
			return nil
		}
		switch filepath.Ext(path) {
		case ".go":
			checkGoHasNoProseComments(t, path)
		case ".rs":
			checkRustHasNoProseComments(t, path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func checkGoHasNoProseComments(t *testing.T, path string) {
	t.Helper()
	src, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	fset := token.NewFileSet()
	file := fset.AddFile(path, fset.Base(), len(src))
	var s scanner.Scanner
	s.Init(file, src, nil, scanner.ScanComments)
	for {
		pos, tok, lit := s.Scan()
		if tok == token.EOF {
			break
		}
		if tok != token.COMMENT {
			continue
		}
		if strings.HasPrefix(lit, "//go:") || strings.HasPrefix(lit, "// +build") {
			continue
		}
		t.Errorf("%s:%d contains prose comment", path, fset.Position(pos).Line)
		return
	}
}

func checkRustHasNoProseComments(t *testing.T, path string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	src := string(raw)
	n := len(src)
	line := 1
	for i := 0; i < n; {
		c := src[i]
		if c == '\n' {
			line++
			i++
			continue
		}
		if c == 'r' || c == 'b' || c == 'c' {
			j := i
			if (c == 'b' || c == 'c') && j+1 < n && src[j+1] == 'r' {
				j++
			}
			if src[j] == 'r' && (i == 0 || (!isIdentByte(src[i-1]))) {
				k := j + 1
				hashes := 0
				for k < n && src[k] == '#' {
					hashes++
					k++
				}
				if k < n && src[k] == '"' {
					delim := `"` + strings.Repeat("#", hashes)
					end := strings.Index(src[k+1:], delim)
					if end == -1 {
						return
					}
					seg := src[i : k+1+end+len(delim)]
					line += strings.Count(seg, "\n")
					i = k + 1 + end + len(delim)
					continue
				}
			}
		}
		if c == '"' {
			j := i + 1
			for j < n {
				if src[j] == '\\' {
					j += 2
					continue
				}
				if src[j] == '\n' {
					line++
				}
				if src[j] == '"' {
					j++
					break
				}
				j++
			}
			i = j
			continue
		}
		if c == '\'' {
			if i+1 < n && src[i+1] == '\\' {
				j := i + 2
				for j < n && src[j] != '\'' {
					j++
				}
				if j < n {
					j++
				}
				i = j
				continue
			}
			if i+2 < n && src[i+2] == '\'' {
				i += 3
				continue
			}
			i++
			continue
		}
		if c == '/' && i+1 < n && (src[i+1] == '/' || src[i+1] == '*') {
			t.Errorf("%s:%d contains prose comment", path, line)
			return
		}
		i++
	}
}

func isIdentByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}
