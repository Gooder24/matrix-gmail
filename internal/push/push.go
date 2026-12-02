// Package push is Web Push for one-time codes: a phone or browser where Weft is closed still hears that a code
// came.
//
// Each push is empty (no payload): the push service (Google's, Mozilla's, Apple's) learns only that something
// happened, never the code or the sender; Weft's service worker shows "a code arrived" and opening Weft shows it.
// An empty push needs no payload encryption, only the VAPID signature (ES256).
//
// State in the state folder (mode 600): vapid.pem, the signing key made on first use (the same SEC 1 "EC PRIVATE
// KEY" file openssl made for the Python bridge); push.json, the devices' endpoints. A device whose endpoint the
// push service calls gone (404/410) is dropped.
package push

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// TTL: a code is good for about ten minutes; a phone offline longer need not hear of it.
const TTL = 600

// subject: VAPID asks for a contact; this one names nobody.
const subject = "mailto:weft@localhost.invalid"

// hosts are the browsers' push services; the bridge posts to nothing else (PUSH_HOSTS adds hosts, for tests only).
func hosts() []string {
	h := []string{"fcm.googleapis.com", ".push.services.mozilla.com", ".push.apple.com", ".notify.windows.com"}
	for _, x := range strings.Split(os.Getenv("PUSH_HOSTS"), ",") {
		if x != "" {
			h = append(h, x)
		}
	}
	return h
}

func testHost(host string) bool {
	for _, x := range strings.Split(os.Getenv("PUSH_HOSTS"), ",") {
		if x != "" && x == host {
			return true
		}
	}
	return false
}

// Service says whether endpoint is at a browser's push service.
func Service(endpoint string) bool {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || len(endpoint) > 2000 || u.User != nil {
		return false
	}
	host, port := u.Hostname(), u.Port()
	known := false
	for _, h := range hosts() {
		if host == h || (strings.HasPrefix(h, ".") && strings.HasSuffix(host, h)) {
			known = true
		}
	}
	return known && (port == "" || port == "443" || testHost(host))
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// Push holds the key and the devices.
type Push struct {
	key    *ecdsa.PrivateKey
	Public string
	file   string
	client *http.Client
	log    func(...any)
	mu     sync.Mutex
	subs   map[string]map[string]any
}

// New loads or makes the key and reads the devices.
func New(stateDir string, tlsConf *tls.Config, log func(...any)) (*Push, error) {
	keyFile := filepath.Join(stateDir, "vapid.pem")
	key, err := loadKey(keyFile)
	if errors.Is(err, os.ErrNotExist) {
		key, err = makeKey(keyFile)
	}
	if err != nil {
		return nil, err
	}
	pub, err := key.PublicKey.ECDH()
	if err != nil {
		return nil, err
	}
	p := &Push{
		key: key, Public: b64(pub.Bytes()), file: filepath.Join(stateDir, "push.json"), log: log, subs: map[string]map[string]any{},
		client: &http.Client{
			Timeout:   20 * time.Second,
			Transport: &http.Transport{TLSClientConfig: tlsConf, Proxy: nil},
			// a push service never redirects; following one would post outside the allowed hosts
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
	if raw, err := os.ReadFile(p.file); err == nil {
		_ = json.Unmarshal(raw, &p.subs)
		if p.subs == nil {
			p.subs = map[string]map[string]any{}
		}
	}
	return p, nil
}

func loadKey(file string) (*ecdsa.PrivateKey, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	for {
		var block *pem.Block
		block, raw = pem.Decode(raw)
		if block == nil {
			return nil, fmt.Errorf("vapid.pem: no EC key")
		}
		switch block.Type {
		case "EC PRIVATE KEY":
			return x509.ParseECPrivateKey(block.Bytes)
		case "PRIVATE KEY":
			k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
			if err != nil {
				return nil, err
			}
			if ec, ok := k.(*ecdsa.PrivateKey); ok {
				return ec, nil
			}
			return nil, fmt.Errorf("vapid.pem: not an EC key")
		}
	}
}

func makeKey(file string) (*ecdsa.PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	out, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	defer out.Close()
	return key, pem.Encode(out, &pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
}

func (p *Push) save() {
	raw, _ := json.Marshal(p.subs)
	tmp := strings.TrimSuffix(p.file, ".json") + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err == nil {
		_ = os.Chmod(tmp, 0o600)
		_ = os.Rename(tmp, p.file)
	}
}

// Subscribe: a device asks for pushes, only at a browser's push service and only for this bridge's current key.
func (p *Push) Subscribe(endpoint, key string) bool {
	if !Service(endpoint) || key != p.Public {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.subs[endpoint] = map[string]any{"added": time.Now().Unix()}
	p.save()
	return true
}

// Unsubscribe forgets a device.
func (p *Push) Unsubscribe(endpoint string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.subs[endpoint]; ok {
		delete(p.subs, endpoint)
		p.save()
	}
}

func (p *Push) jwt(audience string) (string, error) {
	head := b64([]byte(`{"typ": "JWT", "alg": "ES256"}`))
	claims, _ := json.Marshal(map[string]any{"aud": audience, "exp": time.Now().Unix() + 12*3600, "sub": subject})
	signed := head + "." + b64(claims)
	sum := sha256.Sum256([]byte(signed))
	r, s, err := ecdsa.Sign(rand.Reader, p.key, sum[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return signed + "." + b64(sig), nil
}

// SendAll tells every device that a code came, in the background, so the watcher never waits on a push service.
func (p *Push) SendAll() {
	p.mu.Lock()
	var endpoints []string
	for e := range p.subs {
		endpoints = append(endpoints, e)
	}
	p.mu.Unlock()
	for _, e := range endpoints {
		go p.send(e)
	}
}

func (p *Push) send(endpoint string) {
	if !Service(endpoint) { // stored before the list of push services was this short
		p.Unsubscribe(endpoint)
		return
	}
	u, _ := url.Parse(endpoint)
	token, err := p.jwt(u.Scheme + "://" + u.Host)
	if err != nil {
		p.log("push: failed:", "sign")
		return
	}
	req, _ := http.NewRequest(http.MethodPost, endpoint, nil)
	req.Header.Set("TTL", fmt.Sprint(TTL))
	req.Header.Set("Urgency", "high")
	req.Header.Set("Content-Length", "0")
	req.Header.Set("Authorization", "vapid t="+token+", k="+p.Public)
	resp, err := p.client.Do(req)
	if err != nil {
		p.log("push: failed:", "OSError")
		return
	}
	resp.Body.Close()
	switch {
	case resp.StatusCode == 404 || resp.StatusCode == 410: // the device unsubscribed or the browser forgot it
		p.Unsubscribe(endpoint)
		p.log("push: a device is gone")
	case resp.StatusCode >= 300:
		p.log("push: refused", resp.StatusCode)
	}
}
