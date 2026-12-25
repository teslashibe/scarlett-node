package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/teslashibe/scarlett-node/internal/config"
	"github.com/teslashibe/scarlett-node/internal/localfs"
	"github.com/teslashibe/scarlett-node/internal/xloginruntime"
)

const (
	redditBatchStatePending   = "pending"
	redditBatchStateChallenge = "challenge"
	redditBatchStateSuccess   = "success"
	redditBatchStateFailed    = "failed"
	maxRedditBatchAccounts    = maxRedditProviderAccounts // 100
	maxRedditBatchBytes       = 65536
)

type redditBatchAccount struct {
	ID          string    `json:"id"`
	State       string    `json:"state"`
	Username    string    `json:"username,omitempty"`
	ErrorCode   string    `json:"error_code,omitempty"`
	ChallengeID string    `json:"challenge_id,omitempty"`
	Method      string    `json:"method,omitempty"`
	ExpiresAt   time.Time `json:"expires_at,omitempty"`
}

// redditLoginBatchState persists only non-secret selection and per-account
// progress in private node-owned storage. Passwords, cookies, tokens and proxy
// URLs are never written to disk or returned to callers.
type redditLoginBatchState struct {
	Version   int                  `json:"version"`
	IDs       []string             `json:"ids"`
	Accounts  []redditBatchAccount `json:"accounts"`
	CurrentID string               `json:"current_id,omitempty"`
	UpdatedAt time.Time            `json:"updated_at"`
}

type redditBatchMessage struct {
	Action      string   `json:"action"` // start, resume, step, continue, harvest, status, cancel, clear
	IDs         []string `json:"ids,omitempty"`
	ID          string   `json:"id,omitempty"`
	Username    string   `json:"username,omitempty"`
	Password    string   `json:"password,omitempty"`
	Code        string   `json:"code,omitempty"`
	ChallengeID string   `json:"challenge_id,omitempty"`
}

func (redditBatchMessage) String() string     { return "reddit login batch request [redacted]" }
func (m redditBatchMessage) GoString() string { return m.String() }

type redditBatchResponse struct {
	Status    string               `json:"status"` // idle, active, challenge, completed, cancelled, error
	Code      string               `json:"code,omitempty"`
	CurrentID string               `json:"current_id,omitempty"`
	Accounts  []redditBatchAccount `json:"accounts"`
}

func redditBatchPath(dir string) string {
	return filepath.Join(dir, "reddit-login-batch.json")
}

func validateRedditBatchIDs(ids []string) error {
	if len(ids) < 1 || len(ids) > maxRedditBatchAccounts {
		return errors.New("invalid_batch_selection")
	}
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		if !validAccountID(id) || seen[id] {
			return errors.New("invalid_batch_selection")
		}
		seen[id] = true
	}
	return nil
}

func validRedditBatchStateValue(state string) bool {
	switch state {
	case redditBatchStatePending, redditBatchStateChallenge, redditBatchStateSuccess, redditBatchStateFailed:
		return true
	default:
		return false
	}
}

func validRedditBatchState(s redditLoginBatchState) bool {
	if s.Version != 1 || validateRedditBatchIDs(s.IDs) != nil || len(s.Accounts) != len(s.IDs) {
		return false
	}
	for i, a := range s.Accounts {
		if a.ID != s.IDs[i] || !validRedditBatchStateValue(a.State) || (a.Username != "" && !validRedditUsername(a.Username)) {
			return false
		}
	}
	return true
}

func loadRedditBatchState(dir string) (redditLoginBatchState, bool, error) {
	raw, err := readLocalFile(redditBatchPath(dir), maxRedditBatchBytes)
	if os.IsNotExist(err) {
		return redditLoginBatchState{}, false, nil
	}
	if err != nil {
		return redditLoginBatchState{}, false, err
	}
	var s redditLoginBatchState
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&s) != nil || d.Decode(new(any)) != io.EOF || !validRedditBatchState(s) {
		return redditLoginBatchState{}, false, errors.New("invalid reddit batch state")
	}
	return s, true, nil
}

func saveRedditBatchState(dir string, s redditLoginBatchState) error {
	if !validRedditBatchState(s) {
		return errors.New("invalid reddit batch state")
	}
	raw, err := json.Marshal(s)
	if err != nil || len(raw) > maxRedditBatchBytes {
		return errors.New("reddit batch state exceeds limit")
	}
	return localfs.WriteAtomic(redditBatchPath(dir), raw, true)
}

func firstIncompleteBatchIndex(accounts []redditBatchAccount) int {
	for i, a := range accounts {
		if a.State != redditBatchStateSuccess {
			return i
		}
	}
	return -1
}

// redditLoginBatchController runs selected Reddit account logins strictly one
// at a time on top of redditLoginOperation, with no parallel worker path.
type redditLoginBatchController struct {
	dir     string
	backend redditLoginBackend
	verify  redditSessionVerifier
	now     func() time.Time
	active  *redditLoginOperation
}

func newRedditLoginBatchController(dir string, backend redditLoginBackend, verify redditSessionVerifier) *redditLoginBatchController {
	if verify == nil {
		verify = verifyRedditAccountSession
	}
	return &redditLoginBatchController{
		dir:     dir,
		backend: backend,
		verify:  verify,
		now:     time.Now,
	}
}

func (c *redditLoginBatchController) close() {
	if c.active != nil {
		c.active.close()
		c.active = nil
	}
}

func (c *redditLoginBatchController) syncExistingSessions(s *redditLoginBatchState) {
	reg, err := loadAccounts(accountFilePath(c.dir))
	if err != nil {
		return
	}
	existing := map[string]string{}
	for _, a := range reg.Accounts {
		if a.Service != "reddit_read" {
			continue
		}
		username := ""
		if id, err := verifiedRedditIdentity(c.dir, a.Path); err == nil {
			username = id.Username
		}
		existing[a.ID] = username
	}
	for i := range s.Accounts {
		if username, ok := existing[s.Accounts[i].ID]; ok {
			// Existing sessions are always preserved and never bulk-overwritten.
			s.Accounts[i].State = redditBatchStateSuccess
			if username != "" {
				s.Accounts[i].Username = username
			}
			s.Accounts[i].ErrorCode = ""
			s.Accounts[i].ChallengeID = ""
			s.Accounts[i].Method = ""
			s.Accounts[i].ExpiresAt = time.Time{}
		}
	}
	if idx := firstIncompleteBatchIndex(s.Accounts); idx >= 0 {
		s.CurrentID = s.Accounts[idx].ID
	} else {
		s.CurrentID = ""
	}
}

func (c *redditLoginBatchController) responseFromState(s redditLoginBatchState, status string) redditBatchResponse {
	accounts := append([]redditBatchAccount(nil), s.Accounts...)
	for i := range accounts {
		if accounts[i].Username != "" && !validRedditUsername(accounts[i].Username) {
			accounts[i].Username = ""
		}
	}
	idx := firstIncompleteBatchIndex(accounts)
	currentID := ""
	if idx >= 0 {
		currentID = accounts[idx].ID
	}
	if status == "" {
		switch {
		case idx < 0:
			status = "completed"
		case accounts[idx].State == redditBatchStateChallenge:
			status = "challenge"
		default:
			status = "active"
		}
	}
	return redditBatchResponse{
		Status:    status,
		CurrentID: currentID,
		Accounts:  accounts,
	}
}

func (c *redditLoginBatchController) handle(ctx context.Context, m redditBatchMessage) redditBatchResponse {
	fail := func(code string) redditBatchResponse {
		return redditBatchResponse{Status: "error", Code: code, Accounts: []redditBatchAccount{}}
	}
	if err := prepareStateDir(c.dir); err != nil {
		return fail("private_storage_unavailable")
	}
	lock, err := localfs.LockPrivateWait(filepath.Join(c.dir, "reddit-login-batch.lock"))
	if err != nil {
		return fail("private_storage_unavailable")
	}
	defer lock.Close()

	switch m.Action {
	case "status":
		s, ok, err := loadRedditBatchState(c.dir)
		if err != nil {
			return fail("private_storage_unavailable")
		}
		if !ok {
			return redditBatchResponse{Status: "idle", Accounts: []redditBatchAccount{}}
		}
		c.syncExistingSessions(&s)
		return c.responseFromState(s, "")

	case "clear":
		c.close()
		if err := os.Remove(redditBatchPath(c.dir)); err != nil && !os.IsNotExist(err) {
			return fail("private_storage_unavailable")
		}
		return redditBatchResponse{Status: "idle", Accounts: []redditBatchAccount{}}

	case "cancel":
		c.close()
		s, ok, err := loadRedditBatchState(c.dir)
		if err != nil || !ok {
			return redditBatchResponse{Status: "cancelled", Accounts: []redditBatchAccount{}}
		}
		c.syncExistingSessions(&s)
		// Clear live challenge token since the browser hold was closed,
		// keeping the account incomplete so resume picks it up again.
		for i := range s.Accounts {
			if s.Accounts[i].State == redditBatchStateChallenge {
				s.Accounts[i].State = redditBatchStatePending
				s.Accounts[i].Username = ""
				s.Accounts[i].ChallengeID = ""
				s.Accounts[i].Method = ""
				s.Accounts[i].ExpiresAt = time.Time{}
			}
		}
		s.UpdatedAt = c.now().UTC()
		_ = saveRedditBatchState(c.dir, s)
		return c.responseFromState(s, "cancelled")

	case "start":
		if validateRedditBatchIDs(m.IDs) != nil {
			return fail("invalid_input")
		}
		existing, ok, err := loadRedditBatchState(c.dir)
		if err != nil {
			return fail("private_storage_unavailable")
		}
		// Idempotent start: if the same selection already exists, resume it
		// without duplicating work or resetting completed IDs.
		if ok && slices.Equal(existing.IDs, m.IDs) {
			c.syncExistingSessions(&existing)
			existing.UpdatedAt = c.now().UTC()
			if err := saveRedditBatchState(c.dir, existing); err != nil {
				return fail("private_storage_unavailable")
			}
			return c.responseFromState(existing, "")
		}
		if c.active != nil {
			return fail("login_busy")
		}
		accounts := make([]redditBatchAccount, len(m.IDs))
		for i, id := range m.IDs {
			accounts[i] = redditBatchAccount{ID: id, State: redditBatchStatePending}
		}
		s := redditLoginBatchState{
			Version:   1,
			IDs:       append([]string(nil), m.IDs...),
			Accounts:  accounts,
			CurrentID: m.IDs[0],
			UpdatedAt: c.now().UTC(),
		}
		c.syncExistingSessions(&s)
		if err := saveRedditBatchState(c.dir, s); err != nil {
			return fail("private_storage_unavailable")
		}
		return c.responseFromState(s, "")

	case "resume":
		s, ok, err := loadRedditBatchState(c.dir)
		if err != nil {
			return fail("private_storage_unavailable")
		}
		if !ok {
			return redditBatchResponse{Status: "idle", Accounts: []redditBatchAccount{}}
		}
		c.syncExistingSessions(&s)
		idx := firstIncompleteBatchIndex(s.Accounts)
		if idx < 0 {
			s.UpdatedAt = c.now().UTC()
			_ = saveRedditBatchState(c.dir, s)
			return c.responseFromState(s, "completed")
		}
		// If a restart left a stale challenge with no active browser in this
		// process, harvest using the explicit or stored expected username. If
		// no expected username was stored, return the state with the stale
		// challenge cleared so the UI shows the step form instead of a dead end.
		if s.Accounts[idx].State == redditBatchStateChallenge && c.active == nil {
			expected := normalizeExpectedRedditUsername(m.Username)
			if expected == "" {
				expected = normalizeExpectedRedditUsername(s.Accounts[idx].Username)
			}
			if expected == "" {
				s.Accounts[idx].State = redditBatchStatePending
				s.Accounts[idx].ChallengeID = ""
				s.Accounts[idx].Method = ""
				s.Accounts[idx].ExpiresAt = time.Time{}
				s.UpdatedAt = c.now().UTC()
				_ = saveRedditBatchState(c.dir, s)
				return c.responseFromState(s, "")
			}
			return c.runAccountLogin(ctx, &s, idx, redditLoginMessage{
				Action:   "harvest",
				ID:       s.Accounts[idx].ID,
				Username: expected,
			})
		}
		s.UpdatedAt = c.now().UTC()
		_ = saveRedditBatchState(c.dir, s)
		return c.responseFromState(s, "")

	case "step", "harvest":
		s, ok, err := loadRedditBatchState(c.dir)
		if err != nil || !ok {
			return fail("restart_login")
		}
		c.syncExistingSessions(&s)
		idx := firstIncompleteBatchIndex(s.Accounts)
		if idx < 0 {
			s.UpdatedAt = c.now().UTC()
			_ = saveRedditBatchState(c.dir, s)
			return c.responseFromState(s, "completed")
		}
		target := s.Accounts[idx].ID
		// Enforce strict sequential ordering: refuse any out-of-order ID.
		if m.ID != "" && m.ID != target {
			return fail("invalid_input")
		}
		if !validRedditUsername(normalizeExpectedRedditUsername(m.Username)) {
			return fail("invalid_input")
		}
		// Do not start a second browser while the current account is paused on
		// a live challenge; caller must continue or cancel it first.
		if c.active != nil && c.active.pending != nil {
			return c.responseFromState(s, "challenge")
		}
		action := "start"
		if m.Action == "harvest" {
			action = "harvest"
		}
		return c.runAccountLogin(ctx, &s, idx, redditLoginMessage{
			Action:   action,
			ID:       target,
			Username: m.Username,
			Password: m.Password,
		})

	case "continue":
		s, ok, err := loadRedditBatchState(c.dir)
		if err != nil || !ok {
			return fail("restart_login")
		}
		c.syncExistingSessions(&s)
		idx := firstIncompleteBatchIndex(s.Accounts)
		if idx < 0 {
			s.UpdatedAt = c.now().UTC()
			_ = saveRedditBatchState(c.dir, s)
			return c.responseFromState(s, "completed")
		}
		target := s.Accounts[idx].ID
		if m.ID != "" && m.ID != target {
			return fail("invalid_input")
		}
		if c.active == nil || c.active.pending == nil {
			// Process restarted while paused on challenge: harvest the persistent
			// profile using the explicit or stored expected username. If none is
			// stored, reset to pending and return restart_login with the accounts
			// list so the UI shows the step form.
			expected := normalizeExpectedRedditUsername(m.Username)
			if expected == "" {
				expected = normalizeExpectedRedditUsername(s.Accounts[idx].Username)
			}
			if expected == "" {
				s.Accounts[idx].State = redditBatchStatePending
				s.Accounts[idx].ChallengeID = ""
				s.Accounts[idx].Method = ""
				s.Accounts[idx].ExpiresAt = time.Time{}
				s.UpdatedAt = c.now().UTC()
				_ = saveRedditBatchState(c.dir, s)
				resp := c.responseFromState(s, "")
				resp.Code = "restart_login"
				return resp
			}
			return c.runAccountLogin(ctx, &s, idx, redditLoginMessage{
				Action:   "harvest",
				ID:       target,
				Username: expected,
			})
		}
		challengeID := m.ChallengeID
		if challengeID == "" {
			challengeID = c.active.pending.ID
		}
		return c.runAccountLogin(ctx, &s, idx, redditLoginMessage{
			Action:      "continue",
			ID:          target,
			ChallengeID: challengeID,
			Code:        m.Code,
		})

	default:
		return fail("invalid_input")
	}
}

func (c *redditLoginBatchController) runAccountLogin(ctx context.Context, s *redditLoginBatchState, idx int, msg redditLoginMessage) redditBatchResponse {
	if msg.Action != "continue" {
		c.close()
		op := newRedditLoginOperation(c.dir, c.backend)
		op.verify = c.verify
		op.now = c.now
		c.active = op
	}
	status := c.active.handle(ctx, msg)
	switch status.Status {
	case "updated":
		c.active = nil
		s.Accounts[idx].State = redditBatchStateSuccess
		if validRedditUsername(status.Username) {
			s.Accounts[idx].Username = status.Username
		} else {
			s.Accounts[idx].Username = ""
		}
		s.Accounts[idx].ErrorCode = ""
		s.Accounts[idx].ChallengeID = ""
		s.Accounts[idx].Method = ""
		s.Accounts[idx].ExpiresAt = time.Time{}
	case "pending":
		s.Accounts[idx].State = redditBatchStateChallenge
		if expected := normalizeExpectedRedditUsername(msg.Username); validRedditUsername(expected) {
			s.Accounts[idx].Username = expected
		} else {
			s.Accounts[idx].Username = ""
		}
		s.Accounts[idx].ErrorCode = ""
		s.Accounts[idx].ChallengeID = status.ChallengeID
		s.Accounts[idx].Method = status.Method
		s.Accounts[idx].ExpiresAt = status.ExpiresAt
	case "cancelled":
		c.active = nil
		s.Accounts[idx].State = redditBatchStatePending
		s.Accounts[idx].Username = ""
		s.Accounts[idx].ChallengeID = ""
		s.Accounts[idx].Method = ""
		s.Accounts[idx].ExpiresAt = time.Time{}
	default:
		c.active = nil
		s.Accounts[idx].State = redditBatchStateFailed
		s.Accounts[idx].Username = ""
		s.Accounts[idx].ErrorCode = status.Code
		s.Accounts[idx].ChallengeID = ""
		s.Accounts[idx].Method = ""
		s.Accounts[idx].ExpiresAt = time.Time{}
	}
	if nextIdx := firstIncompleteBatchIndex(s.Accounts); nextIdx >= 0 {
		s.CurrentID = s.Accounts[nextIdx].ID
	} else {
		s.CurrentID = ""
	}
	s.UpdatedAt = c.now().UTC()
	if err := saveRedditBatchState(c.dir, *s); err != nil {
		return redditBatchResponse{Status: "error", Code: "private_storage_unavailable", Accounts: []redditBatchAccount{}}
	}
	if status.Status == "cancelled" {
		return c.responseFromState(*s, "cancelled")
	}
	resp := c.responseFromState(*s, "")
	if status.Status == "error" {
		resp.Code = status.Code
	}
	return resp
}

func redditLoginBatchCommand(args []string, input io.Reader, output io.Writer) error {
	return redditLoginBatchCommandWithBackend(args, input, output, nil, nil)
}

func redditLoginBatchCommandWithBackend(args []string, input io.Reader, output io.Writer, backend redditLoginBackend, verify redditSessionVerifier) error {
	dir := os.Getenv("SCARLETT_STATE_DIR")
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return errors.New("private storage unavailable")
		}
		dir = config.DefaultStateDir(home)
	}
	if !filepath.IsAbs(dir) {
		return errors.New("state directory must be absolute")
	}
	if len(args) == 1 && args[0] == "status" {
		ctrl := newRedditLoginBatchController(dir, backend, verify)
		return json.NewEncoder(output).Encode(ctrl.handle(context.Background(), redditBatchMessage{Action: "status"}))
	}
	if len(args) == 1 && args[0] == "cancel" {
		ctrl := newRedditLoginBatchController(dir, backend, verify)
		return json.NewEncoder(output).Encode(ctrl.handle(context.Background(), redditBatchMessage{Action: "cancel"}))
	}
	if len(args) == 1 && args[0] == "clear" {
		ctrl := newRedditLoginBatchController(dir, backend, verify)
		return json.NewEncoder(output).Encode(ctrl.handle(context.Background(), redditBatchMessage{Action: "clear"}))
	}
	if len(args) != 0 {
		return errors.New("usage: accounts login-reddit-batch [status|cancel|clear] (or protected JSON-lines stdin with no arguments)")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if backend == nil {
		resourceDir := os.Getenv("SCARLETT_X_LOGIN_RESOURCE_DIR")
		if resourceDir == "" && os.Getenv("SCARLETT_X_LOGIN_URL") == "" {
			exe, err := os.Executable()
			if err != nil {
				return errors.New("browser runtime unavailable")
			}
			resourceDir, err = installedXLoginResourceDir(exe)
			if err != nil {
				return errors.New("browser runtime unavailable")
			}
		}
		runtime := xloginruntime.New(xloginruntime.Config{ResourceDir: resourceDir, StateDir: dir, BrowserPath: os.Getenv("SCARLETT_X_LOGIN_BROWSER")})
		defer func() {
			shutdown, done := context.WithTimeout(context.Background(), 10*time.Second)
			defer done()
			_ = runtime.Close(shutdown)
		}()
		backend = &lazyRedditLoginBackend{runtime: runtime}
	}
	ctrl := newRedditLoginBatchController(dir, backend, verify)
	defer ctrl.close()

	messages := make(chan redditBatchMessage, 1)
	var stepMu sync.Mutex
	var stepCancel context.CancelFunc
	cancelRunningStep := func() {
		stepMu.Lock()
		fn := stepCancel
		stepMu.Unlock()
		if fn != nil {
			fn()
		}
	}

	go func() {
		defer close(messages)
		defer cancel()
		scanner := bufio.NewScanner(input)
		scanner.Buffer(make([]byte, 4096), 65536)
		for scanner.Scan() {
			var m redditBatchMessage
			d := json.NewDecoder(bytes.NewReader(scanner.Bytes()))
			d.DisallowUnknownFields()
			if d.Decode(&m) != nil || d.Decode(new(any)) != io.EOF {
				m = redditBatchMessage{Action: "invalid"}
			}
			if m.Action == "cancel" {
				cancelRunningStep()
			}
			select {
			case messages <- m:
			case <-ctx.Done():
				return
			}
		}
	}()

	for {
		select {
		case <-ctx.Done():
			cancelRunningStep()
			return nil
		case m, ok := <-messages:
			if !ok {
				return nil
			}
			stepCtx, stopStep := context.WithCancel(ctx)
			stepMu.Lock()
			stepCancel = stopStep
			stepMu.Unlock()
			resp := ctrl.handle(stepCtx, m)
			stepMu.Lock()
			stepCancel = nil
			stepMu.Unlock()
			stopStep()
			m.Password = ""
			m.Code = ""
			if ctx.Err() != nil {
				return nil
			}
			if err := json.NewEncoder(output).Encode(resp); err != nil {
				return errors.New("login owner unavailable")
			}
		}
	}
}
