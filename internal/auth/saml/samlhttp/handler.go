// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package samlhttp is the browser side of a SAML login.
//
// A client calls Begin, opens the URL it gets in a browser and then calls Poll.
// The browser goes to the identity provider and comes back to a confirmation
// page that names the client. A token is only created once the user confirms and
// types the code their client shows. The code is not on the page: anybody can
// start a login and send its link to somebody else, and anybody who learns
// another client's link can try to sign that client in as themselves.
package samlhttp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	wrapping "github.com/hashicorp/go-kms-wrapping/v2"
	"github.com/paktek123/hadd/internal/auth/saml/samllogin"
	"github.com/paktek123/hadd/internal/auth/saml/samlstore"
	"github.com/paktek123/hadd/internal/authtoken"
	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/event"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
	"google.golang.org/protobuf/proto"
)

const (
	// lifetime is how long a user has from Begin to confirming.
	lifetime     = 10 * time.Minute
	cookieName   = "hadd-saml-login"
	maxFormBytes = 1 << 20

	purposeBegin   = "begin"
	purposePoll    = "poll"
	purposeConfirm = "confirm"
)

var route = regexp.MustCompile(`^/v1/auth-methods/(amsaml_[A-Za-z0-9]+):authenticate:(begin|callback|confirm)$`)

// IsRoute reports whether path is one a browser uses during a SAML login.
func IsRoute(path string) bool { return route.MatchString(path) }

// LimitPath returns the API path whose rate limit a route falls under.
func LimitPath(path string) string {
	return path[:strings.LastIndex(path, ":")]
}

// payload is what the sealed values carry. Which fields are set depends on the
// purpose.
type payload struct {
	TokenRequestId string `json:"t"`
	Expires        int64  `json:"e"`
	ClientIp       string `json:"ip,omitempty"`
	Code           string `json:"c,omitempty"`
	AccountId      string `json:"a,omitempty"`
	SecretHash     []byte `json:"s,omitempty"`
}

// Started is what a client needs after Begin.
type Started struct {
	// URL is opened in a browser.
	URL string
	// PollToken is kept by the client and given to Poll.
	PollToken string
	// Code is shown by the client only. The user types it on the confirmation
	// page, which shows that they see this client.
	Code string
}

// Handler serves the browser side of SAML logins.
type Handler struct {
	login   *samllogin.Service
	methods *samlstore.Repository
	tokens  *authtoken.Repository
	users   *iam.Repository
	kms     *kms.Kms
	clock   func() time.Time
}

// New returns a Handler. All arguments are required.
func New(ctx context.Context, login *samllogin.Service, methods *samlstore.Repository, tokens *authtoken.Repository, users *iam.Repository, k *kms.Kms) (*Handler, error) {
	if login == nil || methods == nil || tokens == nil || users == nil || k == nil {
		return nil, errors.New(ctx, errors.InvalidParameter, "samlhttp.New", "missing argument")
	}
	return &Handler{login: login, methods: methods, tokens: tokens, users: users, kms: k, clock: time.Now}, nil
}

// ScopeOf returns the scope of the auth method, or samlstore.ErrNotFound.
func (h *Handler) ScopeOf(ctx context.Context, authMethodId string) (string, error) {
	m, err := h.methods.LookupAuthMethod(ctx, authMethodId)
	if err != nil {
		return "", err
	}
	return m.ScopeId, nil
}

// Begin starts a login for the client at clientIp. It writes nothing.
func (h *Handler) Begin(ctx context.Context, authMethodId, clientIp string) (*Started, error) {
	const op = "samlhttp.(Handler).Begin"
	if clientIp == "" {
		return nil, errors.New(ctx, errors.InvalidParameter, op, "missing client address")
	}
	m, err := h.methods.LookupAuthMethod(ctx, authMethodId)
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	if !m.Active {
		return nil, samllogin.Refused("inactive auth method")
	}
	id, err := authtoken.NewAuthTokenId(ctx)
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	code, err := newCode()
	if err != nil {
		return nil, errors.New(ctx, errors.GenKey, op, "could not read random data")
	}
	expires := h.clock().Add(lifetime).Unix()
	begin, err := h.seal(ctx, m, purposeBegin, payload{TokenRequestId: id, Expires: expires, ClientIp: clientIp, Code: code})
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	poll, err := h.seal(ctx, m, purposePoll, payload{TokenRequestId: id, Expires: expires})
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	return &Started{
		URL:       methodURL(m, "begin") + "?" + url.Values{"request": {begin}}.Encode(),
		PollToken: poll,
		Code:      code,
	}, nil
}

// Poll returns the token of a confirmed login, once. Until the user confirms it
// returns nil and no error.
func (h *Handler) Poll(ctx context.Context, authMethodId, pollToken string) (*authtoken.AuthToken, error) {
	const op = "samlhttp.(Handler).Poll"
	m, err := h.methods.LookupAuthMethod(ctx, authMethodId)
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	// A method deactivated after the user confirmed gives no token.
	if !m.Active {
		return nil, samllogin.ErrRefused
	}
	p, err := h.open(ctx, m, purposePoll, pollToken)
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	at, err := h.tokens.IssueAuthToken(ctx, p.TokenRequestId)
	switch {
	case errors.IsNotFoundError(err):
		return nil, nil
	case err != nil:
		return nil, errors.Wrap(ctx, err, op)
	}
	return at, nil
}

// ServeHTTP implements http.Handler.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	const op = "samlhttp.(Handler).ServeHTTP"
	ctx := r.Context()
	header := w.Header()
	header.Set("Cache-Control", "no-store")
	header.Set("Referrer-Policy", "no-referrer")
	header.Set("X-Content-Type-Options", "nosniff")
	// The page asks for a click that signs a client in: it must not be framed.
	header.Set("X-Frame-Options", "DENY")
	header.Set("Content-Security-Policy", contentSecurityPolicy)

	match := route.FindStringSubmatch(r.URL.Path)
	if match == nil {
		http.NotFound(w, r)
		return
	}
	step := match[2]
	want := http.MethodPost
	if step == "begin" {
		want = http.MethodGet
	}
	if r.Method != want {
		header.Set("Allow", want)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	m, err := h.methods.LookupAuthMethod(ctx, match[1])
	if err != nil {
		if stderrors.Is(err, samlstore.ErrNotFound) {
			http.NotFound(w, r)
			return
		}
		h.fail(ctx, w, match[1], step, errors.Wrap(ctx, err, op))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	switch step {
	case "begin":
		err = h.begin(w, r, m)
	case "callback":
		err = h.callback(w, r, m)
	case "confirm":
		err = h.confirm(w, r, m)
	}
	if err != nil {
		h.fail(ctx, w, m.PublicId, step, err)
	}
}

// begin gives the browser its secret and sends it to the identity provider.
func (h *Handler) begin(w http.ResponseWriter, r *http.Request, m samlstore.AuthMethod) error {
	ctx := r.Context()
	sealed := r.URL.Query().Get("request")
	if _, err := h.open(ctx, m, purposeBegin, sealed); err != nil {
		return samllogin.Refused("invalid or expired link")
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return errors.New(ctx, errors.GenKey, "samlhttp.(Handler).begin", "could not read random data")
	}
	secret := base64.RawURLEncoding.EncodeToString(raw)
	redirect, err := h.login.Start(ctx, m.PublicId, secret, "")
	if err != nil {
		return errors.Wrap(ctx, err, "samlhttp.(Handler).begin")
	}
	setCookie(w, m, secret+"."+sealed, int(lifetime.Seconds()))
	http.Redirect(w, r, redirect, http.StatusFound)
	return nil
}

// callback accepts the identity provider's answer and asks the user to confirm.
// It creates no token.
func (h *Handler) callback(w http.ResponseWriter, r *http.Request, m samlstore.AuthMethod) error {
	const op = "samlhttp.(Handler).callback"
	ctx := r.Context()
	secret, begin, err := h.fromCookie(r, m)
	if err != nil {
		return err
	}
	doc, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(r.PostFormValue("SAMLResponse")), ""))
	if err != nil || len(doc) == 0 {
		return samllogin.Refused("no response")
	}
	accountId, created, err := h.login.Finish(ctx, m.PublicId, secret, doc)
	if err != nil {
		return err
	}
	// The answer is only used up and the user only asked to confirm if it is on
	// record who the identity provider proved.
	if err := writeAudit(ctx, fmt.Sprintf("saml-response-accepted auth_method=%s account=%s account_created=%t", m.PublicId, accountId, created)); err != nil {
		return errors.Wrap(ctx, err, op)
	}
	hash := sha256.Sum256([]byte(secret))
	confirm, err := h.seal(ctx, m, purposeConfirm, payload{
		TokenRequestId: begin.TokenRequestId, Expires: begin.Expires, AccountId: accountId, SecretHash: hash[:],
	})
	if err != nil {
		return errors.Wrap(ctx, err, op)
	}
	// Under no-referrer a browser posts this page's form with "Origin: null",
	// which confirm refuses. same-origin still tells other sites nothing.
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	return confirmPage.Execute(w, map[string]string{
		"Method":  m.Name,
		"Client":  begin.ClientIp,
		"Action":  methodURL(m, "confirm"),
		"Confirm": confirm,
	})
}

// confirm creates the pending token the client is polling for.
func (h *Handler) confirm(w http.ResponseWriter, r *http.Request, m samlstore.AuthMethod) error {
	const op = "samlhttp.(Handler).confirm"
	ctx := r.Context()
	if !m.Active {
		return samllogin.Refused("inactive auth method")
	}
	if origin := r.Header.Get("Origin"); origin != "" && origin != originOf(m.APIURL) {
		return samllogin.Refused("cross-origin confirmation")
	}
	secret, begin, err := h.fromCookie(r, m)
	if err != nil {
		return err
	}
	p, err := h.open(ctx, m, purposeConfirm, r.PostFormValue("confirm"))
	if err != nil {
		return samllogin.Refused("invalid or expired confirmation")
	}
	hash := sha256.Sum256([]byte(secret))
	// The confirmation and the cookie must be of the same browser and login.
	if subtle.ConstantTimeCompare(hash[:], p.SecretHash) != 1 || begin.TokenRequestId != p.TokenRequestId {
		return samllogin.Refused("confirmation of another browser")
	}
	// The cookie comes from the link the browser followed, so this is the code
	// of the client that receives the token.
	if begin.Code == "" || subtle.ConstantTimeCompare([]byte(normalizeCode(r.PostFormValue("code"))), []byte(normalizeCode(begin.Code))) != 1 {
		return samllogin.Refused("wrong code")
	}
	user, err := h.users.LookupUserWithLogin(ctx, p.AccountId)
	switch {
	// Only a scope's primary auth method creates a user on first login.
	case errors.IsNotFoundError(err):
		return samllogin.Refused("account has no user")
	case err != nil:
		return errors.Wrap(ctx, err, op)
	}
	// Recorded first, so that no token exists without the record.
	if err := writeAudit(ctx, fmt.Sprintf("saml-login-confirmed auth_method=%s account=%s user=%s auth_token=%s", m.PublicId, p.AccountId, user.PublicId, p.TokenRequestId)); err != nil {
		return errors.Wrap(ctx, err, op)
	}
	// The token id comes from Begin, so a login can only be confirmed once.
	if _, err := h.tokens.CreateAuthToken(ctx, user, p.AccountId,
		authtoken.WithPublicId(p.TokenRequestId), authtoken.WithStatus(authtoken.PendingStatus)); err != nil {
		return errors.Wrap(ctx, err, op)
	}
	setCookie(w, m, "", -1)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	return donePage.Execute(w, nil)
}

func (h *Handler) fromCookie(r *http.Request, m samlstore.AuthMethod) (string, payload, error) {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return "", payload{}, samllogin.Refused("no cookie")
	}
	secret, sealed, ok := strings.Cut(c.Value, ".")
	if !ok || len(secret) < 32 {
		return "", payload{}, samllogin.Refused("malformed cookie")
	}
	p, err := h.open(r.Context(), m, purposeBegin, sealed)
	if err != nil {
		return "", payload{}, samllogin.Refused("invalid or expired cookie")
	}
	return secret, p, nil
}

// fail answers every refusal the same way, so the page says nothing about why.
// The audit log does: the causes are fixed texts, never a value of the request.
func (h *Handler) fail(ctx context.Context, w http.ResponseWriter, authMethodId, step string, err error) {
	const op = "samlhttp.(Handler).fail"
	status := http.StatusInternalServerError
	if stderrors.Is(err, samllogin.ErrRefused) {
		status = http.StatusUnauthorized
		// The login is refused already, so a failed write is only logged.
		if auditErr := writeAudit(ctx, fmt.Sprintf("saml-login-refused auth_method=%s step=%s cause=%q", authMethodId, step, refusalCause(err))); auditErr != nil {
			event.WriteError(ctx, op, auditErr)
		}
	}
	event.WriteError(ctx, op, err)
	http.Error(w, "Unable to sign in. Start the login again from your client.", status)
}

// setCookie stores the browser's secret. The identity provider returns the
// browser with a cross site POST, which needs SameSite=None.
func setCookie(w http.ResponseWriter, m samlstore.AuthMethod, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: value, Path: "/v1/auth-methods/", MaxAge: maxAge,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteNoneMode,
	})
}

func (h *Handler) seal(ctx context.Context, m samlstore.AuthMethod, purpose string, p payload) (string, error) {
	const op = "samlhttp.(Handler).seal"
	wrapper, err := h.kms.GetWrapper(ctx, m.ScopeId, kms.KeyPurposeDatabase)
	if err != nil {
		return "", errors.Wrap(ctx, err, op)
	}
	plain, err := json.Marshal(p)
	if err != nil {
		return "", errors.New(ctx, errors.Encode, op, "could not encode")
	}
	blob, err := wrapper.Encrypt(ctx, plain, wrapping.WithAad(aad(m, purpose)))
	if err != nil {
		return "", errors.New(ctx, errors.Encrypt, op, "could not encrypt")
	}
	b, err := proto.Marshal(blob)
	if err != nil {
		return "", errors.New(ctx, errors.Encode, op, "could not encode")
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// open returns the content of a value sealed for this auth method and purpose
// that has not expired.
func (h *Handler) open(ctx context.Context, m samlstore.AuthMethod, purpose, sealed string) (payload, error) {
	const op = "samlhttp.(Handler).open"
	invalid := errors.New(ctx, errors.InvalidParameter, op, "invalid or expired value", errors.WithoutEvent())
	b, err := base64.RawURLEncoding.DecodeString(sealed)
	if err != nil || len(b) == 0 {
		return payload{}, invalid
	}
	blob := &wrapping.BlobInfo{}
	if err := proto.Unmarshal(b, blob); err != nil {
		return payload{}, invalid
	}
	wrapper, err := h.kms.GetWrapper(ctx, m.ScopeId, kms.KeyPurposeDatabase)
	if err != nil {
		return payload{}, errors.Wrap(ctx, err, op)
	}
	plain, err := wrapper.Decrypt(ctx, blob, wrapping.WithAad(aad(m, purpose)))
	if err != nil {
		return payload{}, invalid
	}
	var p payload
	if err := json.Unmarshal(plain, &p); err != nil || h.clock().Unix() >= p.Expires {
		return payload{}, invalid
	}
	return p, nil
}

func aad(m samlstore.AuthMethod, purpose string) []byte {
	return []byte("saml-login:" + purpose + ":" + m.PublicId)
}

func methodURL(m samlstore.AuthMethod, step string) string {
	return m.APIURL + "/v1/auth-methods/" + m.PublicId + ":authenticate:" + step
}

// originOf returns the origin of apiURL as a browser writes it: in lower case
// and without the default port.
func originOf(apiURL string) string {
	u, err := url.Parse(apiURL)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Scheme) + "://" + strings.TrimSuffix(strings.ToLower(u.Host), ":443")
}

// normalizeCode lets a user type the code in any case, with or without the
// separator.
func normalizeCode(s string) string {
	return strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(s))
}

// newCode returns a short code a person can compare by eye.
func newCode() (string, error) {
	const alphabet = "BCDFGHJKLMNPQRSTVWXZ"
	raw := make([]byte, 8)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	out := make([]byte, 0, 9)
	for i, b := range raw {
		if i == 4 {
			out = append(out, '-')
		}
		out = append(out, alphabet[int(b)%len(alphabet)])
	}
	return string(out), nil
}

var confirmPage = template.Must(template.New("confirm").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Confirm sign in</title></head><body>
<h1>Sign in this client?</h1>
<p>A client wants to sign in to hadd as you, using {{.Method}}.</p>
<dl><dt>Client address</dt><dd>{{.Client}}</dd></dl>
<p><strong>Only continue if you started this yourself.</strong> If somebody sent you a link or a code, close this page: continuing would give them access as you.</p>
<form method="post" action="{{.Action}}"><input type="hidden" name="confirm" value="{{.Confirm}}"><p><label>Code shown by your client <input type="text" name="code" required autocomplete="off" autocapitalize="characters" spellcheck="false" maxlength="16"></label></p><button type="submit">Sign in this client</button></form>
</body></html>
`))

var donePage = template.Must(template.New("done").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Signed in</title></head><body>
<p>You are signed in. You can close this page and go back to your client.</p>
</body></html>
`))
