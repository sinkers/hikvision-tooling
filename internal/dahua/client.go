// Package dahua initialises (sets the first admin password on) factory-fresh
// Dahua IP cameras and moves them to DHCP.
//
// The protocol is the one the camera's own web UI uses, read from its
// JavaScript (tested: a Dahua camera on 192.168.1.108 whose UI advertises
// SecurityBaselineVersion V2.0 and cipher ["AES","RPAC"]):
//
//  1. JSON-RPC {method, params, id} is POSTed to /OutsideCmd (no login).
//  2. DevInit.getStatus reports Init: 1 (uninitialised) or 2 (done).
//  3. Security.getEncryptInfo returns the device's RSA key as "N:<hex>,E:<hex>"
//     and the ciphers it accepts.
//  4. DevInit.account takes {cipher, salt, content}: content is the account
//     JSON {"name","pwd","CellPhone","Mail"} AES-encrypted with a random
//     all-digit key, salt is that key RSA-PKCS#1-v1.5 encrypted to the device
//     key, as hex. With RPAC the key is 32 digits (AES-256), CBC, IV
//     "0000000000000000"; otherwise 16 digits (AES-128), ECB. Zero padding.
//
// A wrong encryption makes the device fail to parse the JSON and reject the
// call, so a mismatch cannot set an unknown password.
package dahua

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/cameronnewman/hikvision-tooling/internal/network"
)

// Password limits Dahua enforces: 8-32 characters, at least two of upper,
// lower, digit and symbol.
const (
	MinPasswordLen = 8
	MaxPasswordLen = 32
)

// Init states reported by DevInit.getStatus.
const (
	StatusUninitialised = 1
	StatusInitialised   = 2
)

// ErrAlreadyInitialised is returned by Initialise on a device that already has a password.
var ErrAlreadyInitialised = errors.New("dahua: device is already initialised")

// randReader is swappable for tests.
var randReader = rand.Reader

// Client talks to one Dahua device.
type Client struct {
	BaseURL  string
	HTTP     *http.Client // unauthenticated, for the init RPCs
	Username string
	Password string
	Timeout  time.Duration
	id       atomic.Int64
}

// New returns a client for baseURL (scheme://host[:port]).
func New(baseURL, username, password string, timeout time.Duration) *Client {
	return &Client{
		BaseURL:  strings.TrimRight(baseURL, "/"),
		HTTP:     &http.Client{Timeout: timeout},
		Username: username,
		Password: password,
		Timeout:  timeout,
	}
}

type rpcResponse struct {
	Result bool            `json:"result"`
	Params json.RawMessage `json:"params"`
	Error  *struct {
		Code    int64  `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// RPCError is a device-side JSON-RPC failure.
type RPCError struct {
	Method  string
	Code    int64
	Message string
}

func (e *RPCError) Error() string {
	return fmt.Sprintf("dahua: %s failed: code %d %s", e.Method, e.Code, e.Message)
}

func (c *Client) rpc(ctx context.Context, method string, params any, out any) error {
	body, err := json.Marshal(map[string]any{"method": method, "params": params, "id": c.id.Add(1)})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/OutsideCmd", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("dahua: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("dahua: %s: HTTP %d", method, resp.StatusCode)
	}
	var r rpcResponse
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		return fmt.Errorf("dahua: %s: decode: %w", method, err)
	}
	if !r.Result {
		e := &RPCError{Method: method}
		if r.Error != nil {
			e.Code, e.Message = r.Error.Code, r.Error.Message
		}
		return e
	}
	if out != nil && len(r.Params) > 0 {
		if err := json.Unmarshal(r.Params, out); err != nil {
			return fmt.Errorf("dahua: %s: params: %w", method, err)
		}
	}
	return nil
}

// InitStatus returns StatusUninitialised or StatusInitialised.
func (c *Client) InitStatus(ctx context.Context) (int, error) {
	var p struct {
		Init int `json:"Init"`
	}
	if err := c.rpc(ctx, "DevInit.getStatus", nil, &p); err != nil {
		return 0, err
	}
	return p.Init, nil
}

// EncryptInfo is the device's answer to Security.getEncryptInfo.
type EncryptInfo struct {
	Pub    string   `json:"pub"`
	Cipher []string `json:"cipher"`
}

// Initialise sets the admin password on an uninitialised device.
func (c *Client) Initialise(ctx context.Context, password string) error {
	if err := CheckPassword(password); err != nil {
		return err
	}
	st, err := c.InitStatus(ctx)
	if err != nil {
		return err
	}
	if st == StatusInitialised {
		return ErrAlreadyInitialised
	}
	var info EncryptInfo
	if err := c.rpc(ctx, "Security.getEncryptInfo", nil, &info); err != nil {
		return err
	}
	acct := map[string]string{"name": c.Username, "pwd": password, "CellPhone": "", "Mail": ""}
	payload, err := Encrypt(info, acct)
	if err != nil {
		return err
	}
	return c.rpc(ctx, "DevInit.account", payload, nil)
}

// Payload is the {cipher, salt, content} triple DevInit.account takes.
type Payload struct {
	Cipher  string `json:"cipher"`
	Salt    string `json:"salt"`
	Content string `json:"content"`
}

// Encrypt builds a DevInit.account payload for params under info.
func Encrypt(info EncryptInfo, params any) (*Payload, error) {
	pub, err := parsePub(info.Pub)
	if err != nil {
		return nil, err
	}
	rpac := contains(info.Cipher, "RPAC")
	keyLen, label := 16, "AES-128"
	if rpac {
		keyLen, label = 32, "RPAC-256"
	}
	key, err := randomDigits(keyLen)
	if err != nil {
		return nil, err
	}
	plain, err := json.Marshal(params)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher([]byte(key))
	if err != nil {
		return nil, err
	}
	plain = zeroPad(plain, aes.BlockSize)
	ct := make([]byte, len(plain))
	if rpac {
		cipher.NewCBCEncrypter(block, []byte("0000000000000000")).CryptBlocks(ct, plain)
	} else {
		for i := 0; i < len(plain); i += aes.BlockSize { // ECB, as the device's web UI does
			block.Encrypt(ct[i:i+aes.BlockSize], plain[i:i+aes.BlockSize])
		}
	}
	wrapped, err := rsa.EncryptPKCS1v15(randReader, pub, []byte(key)) //nolint:staticcheck // device protocol mandates PKCS#1 v1.5
	if err != nil {
		return nil, fmt.Errorf("dahua: wrap key: %w", err)
	}
	return &Payload{Cipher: label, Salt: hex.EncodeToString(wrapped), Content: base64.StdEncoding.EncodeToString(ct)}, nil
}

// parsePub reads "N:<hex>,E:<hex>".
func parsePub(s string) (*rsa.PublicKey, error) {
	var n, e string
	for _, part := range strings.Split(s, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), ":")
		if !ok {
			continue
		}
		switch k {
		case "N":
			n = v
		case "E":
			e = v
		}
	}
	N, ok1 := new(big.Int).SetString(n, 16)
	E, ok2 := new(big.Int).SetString(e, 16)
	if !ok1 || !ok2 || !E.IsInt64() || N.BitLen() < 512 {
		return nil, fmt.Errorf("dahua: unusable public key %q", truncate(s, 40))
	}
	return &rsa.PublicKey{N: N, E: int(E.Int64())}, nil
}

func randomDigits(n int) (string, error) {
	b := make([]byte, n)
	for i := range b {
		d, err := rand.Int(randReader, big.NewInt(10))
		if err != nil {
			return "", fmt.Errorf("dahua: random key: %w", err)
		}
		b[i] = byte('0' + d.Int64())
	}
	return string(b), nil
}

func zeroPad(b []byte, size int) []byte {
	if r := len(b) % size; r != 0 {
		b = append(b, make([]byte, size-r)...)
	}
	return b
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if strings.EqualFold(v, s) {
			return true
		}
	}
	return false
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// CheckPassword applies Dahua's rules locally so a bad password fails fast.
func CheckPassword(p string) error {
	if n := len(p); n < MinPasswordLen || n > MaxPasswordLen {
		return fmt.Errorf("dahua: password must be %d-%d characters, got %d", MinPasswordLen, MaxPasswordLen, n)
	}
	var up, lo, dig, sym bool
	for _, r := range p {
		switch {
		case unicode.IsUpper(r):
			up = true
		case unicode.IsLower(r):
			lo = true
		case unicode.IsDigit(r):
			dig = true
		default:
			sym = true
		}
	}
	kinds := 0
	for _, b := range []bool{up, lo, dig, sym} {
		if b {
			kinds++
		}
	}
	if kinds < 2 {
		return errors.New("dahua: password needs at least two of upper case, lower case, digits and symbols")
	}
	return nil
}

// cgi runs an authenticated CGI GET and returns the body.
func (c *Client) cgi(ctx context.Context, path string, q url.Values) (string, error) {
	hc := &http.Client{Timeout: c.Timeout, Transport: &network.Transport{Username: c.Username, Password: c.Password, Base: http.DefaultTransport}}
	u := c.BaseURL + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, http.NoBody)
	if err != nil {
		return "", err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return "", err
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return "", errors.New("dahua: login failed (401)")
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("dahua: %s: HTTP %d %s", path, resp.StatusCode, truncate(strings.TrimSpace(string(b)), 120))
	}
	return strings.TrimSpace(string(b)), nil
}

// SerialNumber logs in over CGI and returns the serial: proof the password works.
func (c *Client) SerialNumber(ctx context.Context) (string, error) {
	out, err := c.cgi(ctx, "/cgi-bin/magicBox.cgi", url.Values{"action": {"getSerialNo"}})
	if err != nil {
		return "", err
	}
	return strings.TrimPrefix(out, "sn="), nil
}

// rpc2Envelope is a session-scoped JSON-RPC call to /RPC2.
type rpc2Envelope struct {
	Method  string `json:"method"`
	Params  any    `json:"params"`
	ID      int64  `json:"id"`
	Session any    `json:"session,omitempty"`
}

type rpc2Response struct {
	Result  json.RawMessage `json:"result"`
	Params  json.RawMessage `json:"params"`
	Session any             `json:"session"`
	Error   *struct {
		Code    int64  `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func (c *Client) post(ctx context.Context, path string, env rpc2Envelope) (*rpc2Response, error) {
	body, err := json.Marshal(env)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("dahua: %s %s: HTTP %d", path, env.Method, resp.StatusCode)
	}
	var r rpc2Response
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		return nil, fmt.Errorf("dahua: %s %s: decode: %w", path, env.Method, err)
	}
	return &r, nil
}

func ok(r *rpc2Response) bool { return string(r.Result) == "true" }

// Login performs the two-step RPC2 login ("Default" authority: upper-case
// MD5(user:realm:pass), then MD5(user:random:that)) and returns the session.
func (c *Client) Login(ctx context.Context) (any, error) {
	first, err := c.post(ctx, "/RPC2_Login", rpc2Envelope{Method: "global.login", ID: c.id.Add(1),
		Params: map[string]any{"userName": c.Username, "password": "", "clientType": "Web3.0", "loginType": "Direct"}})
	if err != nil {
		return nil, err
	}
	var ch struct {
		Realm      string `json:"realm"`
		Random     string `json:"random"`
		Encryption string `json:"encryption"`
	}
	if err := json.Unmarshal(first.Params, &ch); err != nil || ch.Realm == "" || ch.Random == "" || first.Session == nil {
		return nil, errors.New("dahua: login challenge missing realm/random/session")
	}
	if ch.Encryption != "" && ch.Encryption != "Default" {
		return nil, fmt.Errorf("dahua: login authority %q not supported (only Default)", ch.Encryption)
	}
	h1 := upperMD5(c.Username + ":" + ch.Realm + ":" + c.Password)
	h2 := upperMD5(c.Username + ":" + ch.Random + ":" + h1)
	second, err := c.post(ctx, "/RPC2_Login", rpc2Envelope{Method: "global.login", ID: c.id.Add(1), Session: first.Session,
		Params: map[string]any{"userName": c.Username, "password": h2, "clientType": "Web3.0", "loginType": "Direct",
			"authorityType": "Default", "passwordType": "Default", "realm": ch.Realm, "random": ch.Random}})
	if err != nil {
		return nil, err
	}
	if !ok(second) {
		code := int64(0)
		if second.Error != nil {
			code = second.Error.Code
		}
		return nil, fmt.Errorf("dahua: login rejected (code %d)", code)
	}
	if second.Session != nil {
		return second.Session, nil // the device issues a fresh session on success
	}
	return first.Session, nil
}

func upperMD5(s string) string {
	sum := md5.Sum([]byte(s)) // #nosec G401 -- Dahua's login protocol mandates MD5
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

// call runs one session-scoped /RPC2 method.
func (c *Client) call(ctx context.Context, session any, method string, params any) (*rpc2Response, error) {
	r, err := c.post(ctx, "/RPC2", rpc2Envelope{Method: method, Params: params, ID: c.id.Add(1), Session: session})
	if err != nil {
		return nil, err
	}
	if !ok(r) {
		e := &RPCError{Method: method}
		if r.Error != nil {
			e.Code, e.Message = r.Error.Code, r.Error.Message
		}
		return nil, e
	}
	return r, nil
}

// SetDHCP logs in over RPC2, sets Network.eth0.DhcpEnable and logs out. The
// device may drop the connection as its address changes; a dropped
// connection after setConfig is sent counts as success.
func (c *Client) SetDHCP(ctx context.Context) error {
	session, err := c.Login(ctx)
	if err != nil {
		return err
	}
	r, err := c.call(ctx, session, "configManager.getConfig", map[string]any{"name": "Network"})
	if err != nil {
		return err
	}
	var p struct {
		Table map[string]json.RawMessage `json:"table"`
	}
	if err := json.Unmarshal(r.Params, &p); err != nil || p.Table == nil {
		return errors.New("dahua: Network config missing table")
	}
	raw, ok := p.Table["eth0"]
	if !ok {
		return errors.New("dahua: Network config has no eth0")
	}
	var eth0 map[string]any
	if err := json.Unmarshal(raw, &eth0); err != nil {
		return fmt.Errorf("dahua: eth0: %w", err)
	}
	if v, _ := eth0["DhcpEnable"].(bool); v {
		return nil
	}
	eth0["DhcpEnable"] = true
	b, _ := json.Marshal(eth0)
	p.Table["eth0"] = b
	if _, err := c.call(ctx, session, "configManager.setConfig", map[string]any{"name": "Network", "table": p.Table}); err != nil {
		var ne interface{ Timeout() bool }
		if errors.As(err, &ne) || errors.Is(err, io.EOF) || errors.Is(err, context.DeadlineExceeded) {
			return nil
		}
		return err
	}
	_, _ = c.call(ctx, session, "global.logout", nil)
	return nil
}
