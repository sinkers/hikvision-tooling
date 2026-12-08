package dahua

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

// fakeDahua plays the device side of DevInit: it decrypts the payload with its
// RSA key exactly as the firmware must, so the test proves the encoding.
type fakeDahua struct {
	key       *rsa.PrivateKey
	ciphers   []string
	init      int
	gotAcct   map[string]string
	gotCipher string
	dhcp      bool
	keptOther bool   // setConfig kept the fields it did not change
	password  string // what RPC2_Login accepts
}

func newFake(t *testing.T, ciphers []string) (*fakeDahua, *httptest.Server) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeDahua{key: k, ciphers: ciphers, init: StatusUninitialised}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *fakeDahua) reply(w http.ResponseWriter, ok bool, params any) {
	_ = json.NewEncoder(w).Encode(map[string]any{"result": ok, "params": params, "error": map[string]any{"code": 268632085, "message": "fake"}})
}

func (f *fakeDahua) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/OutsideCmd":
		var req struct {
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		switch req.Method {
		case "DevInit.getStatus":
			f.reply(w, true, map[string]any{"Init": f.init, "Step": []int{0, 2}})
		case "Security.getEncryptInfo":
			f.reply(w, true, map[string]any{"pub": fmt.Sprintf("N:%X,E:%06X", f.key.N, f.key.E), "cipher": f.ciphers})
		case "DevInit.account":
			var p Payload
			_ = json.Unmarshal(req.Params, &p)
			acct, err := f.decrypt(p)
			if err != nil {
				f.reply(w, false, nil)
				return
			}
			f.gotAcct, f.gotCipher, f.init = acct, p.Cipher, StatusInitialised
			f.reply(w, true, nil)
		default:
			f.reply(w, false, nil)
		}
	case "/cgi-bin/magicBox.cgi":
		_, _ = io.WriteString(w, "sn=FAKE123\r\n")
	case "/RPC2_Login":
		var req struct {
			Params  map[string]any `json:"params"`
			Session any            `json:"session"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Session == nil { // first step: challenge
			_ = json.NewEncoder(w).Encode(map[string]any{"result": false, "session": "challenge-sess",
				"params": map[string]any{"realm": "Login to fake", "random": "123456789", "encryption": "Default"},
				"error":  map[string]any{"code": 268632079, "message": "login challenge!"}})
			return
		}
		h1 := upperMD5("admin:Login to fake:" + f.password)
		want := upperMD5("admin:123456789:" + h1)
		if req.Params["password"] != want || req.Session != "challenge-sess" {
			_ = json.NewEncoder(w).Encode(map[string]any{"result": false, "error": map[string]any{"code": 268632085}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"result": true, "session": "real-sess"})
	case "/RPC2":
		var req struct {
			Method  string         `json:"method"`
			Params  map[string]any `json:"params"`
			Session any            `json:"session"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Session != "real-sess" {
			_ = json.NewEncoder(w).Encode(map[string]any{"result": false, "error": map[string]any{"code": 287637505, "message": "Invalid session"}})
			return
		}
		switch req.Method {
		case "configManager.getConfig":
			_ = json.NewEncoder(w).Encode(map[string]any{"result": true, "params": map[string]any{"table": map[string]any{
				"eth0": map[string]any{"DhcpEnable": f.dhcp, "IPAddress": "192.168.1.108"}, "Hostname": "fake"}}})
		case "configManager.setConfig":
			tbl, _ := req.Params["table"].(map[string]any)
			eth0, _ := tbl["eth0"].(map[string]any)
			f.dhcp, _ = eth0["DhcpEnable"].(bool)
			f.keptOther = tbl["Hostname"] == "fake" && eth0["IPAddress"] == "192.168.1.108"
			_ = json.NewEncoder(w).Encode(map[string]any{"result": true})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"result": true})
		}
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeDahua) decrypt(p Payload) (map[string]string, error) {
	wrapped, err := hex.DecodeString(p.Salt)
	if err != nil {
		return nil, err
	}
	key, err := rsa.DecryptPKCS1v15(nil, f.key, wrapped) //nolint:staticcheck // device protocol
	if err != nil {
		return nil, err
	}
	ct, err := base64.StdEncoding.DecodeString(p.Content)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	plain := make([]byte, len(ct))
	switch p.Cipher {
	case "RPAC-256":
		cipher.NewCBCDecrypter(block, []byte("0000000000000000")).CryptBlocks(plain, ct)
	case "AES-128":
		for i := 0; i < len(ct); i += aes.BlockSize {
			block.Decrypt(plain[i:i+aes.BlockSize], ct[i:i+aes.BlockSize])
		}
	default:
		return nil, errors.New("cipher")
	}
	var acct map[string]string
	return acct, json.Unmarshal(bytes.TrimRight(plain, "\x00"), &acct)
}

func TestInitialiseRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		ciphers []string
		label   string
		keyLen  int
	}{
		{[]string{"AES", "RPAC"}, "RPAC-256", 32},
		{[]string{"AES"}, "AES-128", 16},
	} {
		f, srv := newFake(t, tc.ciphers)
		c := New(srv.URL, "admin", "", 5*time.Second)
		if err := c.Initialise(context.Background(), "Abcd12345"); err != nil {
			t.Fatalf("%v: %v", tc.ciphers, err)
		}
		if f.gotCipher != tc.label || f.gotAcct["name"] != "admin" || f.gotAcct["pwd"] != "Abcd12345" {
			t.Fatalf("%v: device got cipher %q account %v", tc.ciphers, f.gotCipher, f.gotAcct)
		}
		if err := c.Initialise(context.Background(), "Abcd12345"); !errors.Is(err, ErrAlreadyInitialised) {
			t.Fatalf("second Initialise: %v", err)
		}
	}
}

func TestSerialAndDHCP(t *testing.T) {
	f, srv := newFake(t, []string{"AES", "RPAC"})
	f.password = "Abcd12345"
	c := New(srv.URL, "admin", "Abcd12345", 5*time.Second)
	if sn, err := c.SerialNumber(context.Background()); err != nil || sn != "FAKE123" {
		t.Fatalf("serial %q %v", sn, err)
	}
	if err := c.SetDHCP(context.Background()); err != nil || !f.dhcp || !f.keptOther {
		t.Fatalf("dhcp err=%v set=%v keptOther=%v", err, f.dhcp, f.keptOther)
	}
	// already on DHCP: no setConfig, no error
	f.keptOther = false
	if err := c.SetDHCP(context.Background()); err != nil || f.keptOther {
		t.Fatalf("second SetDHCP err=%v wrote=%v", err, f.keptOther)
	}
}

func TestLoginRejected(t *testing.T) {
	f, srv := newFake(t, []string{"AES"})
	f.password = "Right1234"
	if _, err := New(srv.URL, "admin", "Wrong1234", time.Second).Login(context.Background()); err == nil {
		t.Fatal("wrong password logged in")
	}
	if err := New(srv.URL, "admin", "Wrong1234", time.Second).SetDHCP(context.Background()); err == nil {
		t.Fatal("SetDHCP with wrong password succeeded")
	}
}

func TestCheckPassword(t *testing.T) {
	for pw, ok := range map[string]bool{
		"short1A":                false,
		"alllowercase":           false,
		"12345678":               false,
		"abcd1234":               true,
		"ABCD!efg":               true,
		strings.Repeat("aB", 17): false,
		strings.Repeat("a1", 16): true,
	} {
		if err := CheckPassword(pw); (err == nil) != ok {
			t.Errorf("CheckPassword(%q) = %v, want ok=%v", pw, err, ok)
		}
	}
}

func TestErrorsSurface(t *testing.T) {
	ctx := context.Background()
	// device rejects the account (bad payload): RPCError with method
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Method string }
		_ = json.NewDecoder(r.Body).Decode(&req)
		switch req.Method {
		case "DevInit.getStatus":
			_, _ = io.WriteString(w, `{"result":true,"params":{"Init":1}}`)
		case "Security.getEncryptInfo":
			_, _ = io.WriteString(w, `{"result":true,"params":{"pub":"N:zz,E:010001","cipher":["AES"]}}`)
		default:
			_, _ = io.WriteString(w, `{"result":false,"error":{"code":268632086,"message":"x"}}`)
		}
	}))
	defer srv.Close()
	if err := New(srv.URL, "admin", "", time.Second).Initialise(ctx, "Abcd12345"); err == nil || !strings.Contains(err.Error(), "public key") {
		t.Errorf("bad pub: %v", err)
	}
	if err := New(srv.URL, "admin", "", time.Second).rpc(ctx, "X.y", nil, nil); err == nil || !strings.Contains(err.Error(), "268632086") {
		t.Errorf("rpc error: %v", err)
	}
	if err := New(srv.URL, "admin", "", time.Second).Initialise(ctx, "weak"); err == nil {
		t.Error("weak password accepted")
	}
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "no", 500) }))
	defer bad.Close()
	if _, err := New(bad.URL, "admin", "x", time.Second).InitStatus(ctx); err == nil {
		t.Error("HTTP 500 accepted")
	}
	if _, err := New(bad.URL, "admin", "x", time.Second).SerialNumber(ctx); err == nil {
		t.Error("CGI 500 accepted")
	}
	junk := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "not json") }))
	defer junk.Close()
	if _, err := New(junk.URL, "admin", "x", time.Second).InitStatus(ctx); err == nil {
		t.Error("junk JSON accepted")
	}
	if err := New(junk.URL, "admin", "x", time.Second).SetDHCP(ctx); err == nil {
		t.Error("junk login response accepted")
	}
	if _, err := New("http://127.0.0.1:1", "admin", "x", time.Second).InitStatus(ctx); err == nil {
		t.Error("dial error swallowed")
	}
}

func TestEncryptRandomFailure(t *testing.T) {
	orig := randReader
	randReader = iotest.ErrReader(errors.New("no entropy"))
	t.Cleanup(func() { randReader = orig })
	k, _ := rsa.GenerateKey(rand.Reader, 1024)
	if _, err := Encrypt(EncryptInfo{Pub: fmt.Sprintf("N:%X,E:010001", k.N), Cipher: []string{"AES"}}, map[string]string{}); err == nil {
		t.Error("entropy failure swallowed")
	}
}
