package isapi

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// fakeCamera plays the device side of the ISAPI activation exchange.
type fakeCamera struct {
	mu          sync.Mutex
	activated   bool
	sessionKey  string // 32 hex chars handed out by the last challenge
	badSession  bool   // hand out a malformed session key
	gotPassword string
	addressing  string
	rebooted    bool
}

func (f *fakeCamera) handler(t *testing.T) http.Handler {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/SDK/activateStatus", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?><ActivateStatus><Activated>`+boolStr(f.activated)+`</Activated></ActivateStatus>`)
	})
	mux.HandleFunc("/ISAPI/Security/challenge", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		modBytes, err := decodeHexB64(xmlTag(body, "key"))
		if err != nil || len(modBytes) != rsaKeyBits/8 {
			http.Error(w, "bad key", http.StatusBadRequest)
			return
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(modBytes), E: 65537}
		raw := make([]byte, 16)
		_, _ = rand.Read(raw)
		f.mu.Lock()
		f.sessionKey = hex.EncodeToString(raw)
		plain := f.sessionKey
		if f.badSession {
			plain = "not-a-hex-session-key"
		}
		f.mu.Unlock()
		ct, err := rsa.EncryptPKCS1v15(rand.Reader, pub, []byte(plain)) //nolint:staticcheck // plays the device side, which mandates PKCS#1 v1.5
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?><Challenge><key>`+encodeHexB64(ct)+`</key></Challenge>`)
	})
	mux.HandleFunc("/ISAPI/System/activate", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		ct, err := decodeHexB64(xmlTag(body, "password"))
		f.mu.Lock()
		defer f.mu.Unlock()
		if err != nil || len(ct)%aes.BlockSize != 0 || len(ct) < 2*aes.BlockSize {
			http.Error(w, "bad payload", http.StatusBadRequest)
			return
		}
		k, _ := hex.DecodeString(f.sessionKey)
		block, _ := aes.NewCipher(k)
		plain := make([]byte, len(ct))
		for i := 0; i < len(ct); i += aes.BlockSize {
			block.Decrypt(plain[i:i+aes.BlockSize], ct[i:i+aes.BlockSize])
		}
		if string(plain[:16]) != f.sessionKey[:16] {
			http.Error(w, "session prefix mismatch", http.StatusBadRequest)
			return
		}
		f.gotPassword = string(bytes.TrimRight(plain[16:], "\x00"))
		f.activated = true
		_, _ = io.WriteString(w, `<ResponseStatus><statusCode>1</statusCode><statusString>OK</statusString><subStatusCode>ok</subStatusCode></ResponseStatus>`)
	})
	mux.HandleFunc("/ISAPI/System/Network/interfaces/1/ipAddress", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			_, _ = io.WriteString(w, `<IPAddress version="2.0" xmlns="http://www.hikvision.com/ver20/XMLSchema"><ipVersion>dual</ipVersion><addressingType>`+f.addressing+`</addressingType><ipAddress>192.168.1.64</ipAddress></IPAddress>`)
		case http.MethodPut:
			body, _ := io.ReadAll(r.Body)
			f.addressing = xmlTag(body, "addressingType")
			_, _ = io.WriteString(w, `<ResponseStatus><statusCode>7</statusCode><statusString>Reboot Required</statusString><subStatusCode>rebootRequired</subStatusCode></ResponseStatus>`)
		}
	})
	mux.HandleFunc("/ISAPI/System/reboot", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			http.Error(w, "method", http.StatusMethodNotAllowed)
			return
		}
		f.mu.Lock()
		f.rebooted = true
		f.mu.Unlock()
		_, _ = io.WriteString(w, `<ResponseStatus><statusString>OK</statusString></ResponseStatus>`)
	})
	return mux
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

func TestActivateRoundTrip(t *testing.T) {
	for _, pw := range []string{"Abcd1234", "Abcdefgh12345678"} {
		cam := &fakeCamera{}
		srv := httptest.NewServer(cam.handler(t))
		c := New(srv.URL, Options{})
		ctx := context.Background()

		if ok, err := c.Activated(ctx); err != nil || ok {
			t.Fatalf("Activated before = %v, %v; want false, nil", ok, err)
		}
		if err := c.Activate(ctx, pw); err != nil {
			t.Fatalf("Activate(%q): %v", pw, err)
		}
		if cam.gotPassword != pw {
			t.Fatalf("device decrypted %q, want %q", cam.gotPassword, pw)
		}
		if ok, err := c.Activated(ctx); err != nil || !ok {
			t.Fatalf("Activated after = %v, %v; want true, nil", ok, err)
		}
		srv.Close()
	}
}

func TestActivateRejectsBadPasswordLength(t *testing.T) {
	c := New("http://127.0.0.1:1", Options{})
	for _, pw := range []string{"short", strings.Repeat("x", 17)} {
		if err := c.Activate(context.Background(), pw); err == nil {
			t.Errorf("Activate(len %d) succeeded; want length error", len(pw))
		}
	}
}

func TestActivateWithholdsPasswordOnBadSessionKey(t *testing.T) {
	cam := &fakeCamera{badSession: true}
	srv := httptest.NewServer(cam.handler(t))
	defer srv.Close()
	err := New(srv.URL, Options{}).Activate(context.Background(), "Abcd1234")
	if !errors.Is(err, ErrBadSessionKey) {
		t.Fatalf("err = %v; want ErrBadSessionKey", err)
	}
	if cam.activated || cam.gotPassword != "" {
		t.Fatal("password reached the device despite a bad session key")
	}
}

func TestSetDHCPAndReboot(t *testing.T) {
	cam := &fakeCamera{activated: true, addressing: "static"}
	srv := httptest.NewServer(cam.handler(t))
	defer srv.Close()
	c := New(srv.URL, Options{})
	ctx := context.Background()

	reboot, err := c.SetDHCP(ctx)
	if err != nil || !reboot {
		t.Fatalf("SetDHCP = %v, %v; want true, nil", reboot, err)
	}
	if cam.addressing != "dynamic" {
		t.Fatalf("addressing = %q; want dynamic", cam.addressing)
	}
	if reboot, err = c.SetDHCP(ctx); err != nil || reboot {
		t.Fatalf("second SetDHCP = %v, %v; want false, nil (already dynamic)", reboot, err)
	}
	if at, err := c.AddressingType(ctx); err != nil || at != "dynamic" {
		t.Fatalf("AddressingType = %q, %v", at, err)
	}
	if err := c.Reboot(ctx); err != nil || !cam.rebooted {
		t.Fatalf("Reboot err=%v rebooted=%v", err, cam.rebooted)
	}
}

func TestEncryptPasswordKnownAnswer(t *testing.T) {
	// Fixed session key: the payload must decrypt to prefix || zero-padded password.
	const sk = "00112233445566778899aabbccddeeff"
	got, err := encryptPassword(sk, "Abcd1234")
	if err != nil {
		t.Fatal(err)
	}
	ct, err := decodeHexB64(got)
	if err != nil || len(ct) != 32 {
		t.Fatalf("payload decode: len %d err %v", len(ct), err)
	}
	k, _ := hex.DecodeString(sk)
	block, _ := aes.NewCipher(k)
	plain := make([]byte, 32)
	block.Decrypt(plain[:16], ct[:16])
	block.Decrypt(plain[16:], ct[16:])
	if string(plain[:16]) != sk[:16] || string(bytes.TrimRight(plain[16:], "\x00")) != "Abcd1234" {
		t.Fatalf("plaintext = %q", plain)
	}
}
