package worker

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"strings"

	"github.com/teslashibe/scarlett-node/internal/diagnostics"
	"github.com/teslashibe/scarlett-node/internal/process"
)

func SHA(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func isHex(s string) bool {
	_, err := hex.DecodeString(s)
	return err == nil
}

type limitedBuffer struct {
	bytes.Buffer
	max     int
	dropped bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	kept := p
	if room := max(b.max-b.Len(), 0); len(p) > room {
		b.dropped = true
		kept = p[:room]
	}
	b.Buffer.Write(kept)
	return len(p), nil
}

func (b *limitedBuffer) ReadFrom(r io.Reader) (int64, error) {
	var total int64
	chunk := make([]byte, 32<<10)
	for {
		n, err := r.Read(chunk)
		b.Write(chunk[:n])
		total += int64(n)
		if err == io.EOF {
			return total, nil
		}
		if err != nil {
			return total, err
		}
	}
}

type XTransport struct {
	Prover           string
	Verifier         string
	VerifierCA       string
	PlaintextFixture bool
	Token            string
	Base             http.RoundTripper
	Proxy            *xProxyInput
}

var errUnprovenXCall = errors.New("only X GraphQL reads can be proven")

func (t XTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Host != "x.com" || !strings.HasPrefix(req.URL.Path, "/i/api/") {
		base := t.Base
		if base == nil {
			base = http.DefaultTransport
		}
		return base.RoundTrip(req)
	}
	if req.URL.Scheme != "https" || req.Method != http.MethodGet || !strings.HasPrefix(req.URL.Path, "/i/api/graphql/") {
		return nil, fmt.Errorf("%w: %s %s", errUnprovenXCall, req.Method, req.URL.Path)
	}
	r := req.Clone(req.Context())
	r.Close = true
	r.Header.Set("Accept-Encoding", "gzip")
	exchange := xExchange(req.Context())
	if exchange == 0 {
		exchange = 1
	}
	endEncode := diagnostics.Start(req.Context(), "request_encode", exchange)
	var raw bytes.Buffer
	if err := r.Write(&raw); err != nil {
		endEncode("error")
		return nil, err
	}
	input, err := json.Marshal(struct {
		Verifier         string       `json:"verifier"`
		VerifierCA       string       `json:"verifier_ca_file,omitempty"`
		PlaintextFixture bool         `json:"plaintext_fixture,omitempty"`
		Token            string       `json:"token"`
		Request          string       `json:"request"`
		Proxy            *xProxyInput `json:"proxy,omitempty"`
	}{t.Verifier, t.VerifierCA, t.PlaintextFixture, t.Token, base64.StdEncoding.EncodeToString(raw.Bytes()), t.Proxy})
	endEncode(diagnosticOutcome(req.Context(), err))
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(req.Context(), t.Prover, "relay-x")
	cmd.Stdin = bytes.NewReader(input)
	var stdout, stderr limitedBuffer
	stdout.max, stderr.max = 4<<20, 16<<10
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	observe, err := beginProofObservation(req.Context())
	if err != nil {
		return nil, errors.New("proof traffic journal unavailable")
	}
	helperOK := false
	defer func() { observe(stdout.Bytes(), helperOK) }()
	endHelper := diagnostics.Start(req.Context(), "helper_wall", exchange)
	err = process.Run(cmd)
	endHelper(diagnosticOutcome(req.Context(), err))
	detail := helperStderr(req.Context(), exchange, stderr.String())
	if err != nil {
		return nil, fmt.Errorf("prover: %v: %s", err, detail)
	}
	helperOK = true
	helperDiagnostics(req.Context(), exchange, stdout.Bytes())
	endDecode := diagnostics.Start(req.Context(), "helper_stdout_decode", exchange)
	resp, err := readXHelperResponse(req, stdout.Bytes())
	endDecode(diagnosticOutcome(req.Context(), err))
	return resp, err
}

func readXHelperResponse(req *http.Request, raw []byte) (*http.Response, error) {
	var summary struct {
		Status   string `json:"status"`
		Response string `json:"response"`
	}
	if json.Unmarshal(raw, &summary) != nil || summary.Status != "proof_sent" {
		return nil, errors.New("prover: unexpected output")
	}
	body, err := base64.StdEncoding.DecodeString(summary.Response)
	if err != nil {
		return nil, fmt.Errorf("prover: response is not base64: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(body)), req)
	if err != nil {
		return nil, fmt.Errorf("prover: %v", err)
	}
	if strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip") {
		zr, err := gzip.NewReader(resp.Body)
		if err != nil {
			return nil, fmt.Errorf("prover: %v", err)
		}
		resp.Body = struct {
			io.Reader
			io.Closer
		}{zr, resp.Body}
		resp.Header.Del("Content-Encoding")
		resp.Header.Del("Content-Length")
		resp.ContentLength = -1
		resp.Uncompressed = true
	}
	return resp, nil
}
