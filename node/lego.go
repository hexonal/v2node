package node

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/challenge/http01"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/providers/dns"
	"github.com/go-acme/lego/v4/registration"
	log "github.com/sirupsen/logrus"
	panel "github.com/wyx2685/v2node/api/v2board"
	"github.com/wyx2685/v2node/common/file"
)

// dnsEnvMu serializes process-global os.Setenv calls when multiple nodes use
// CertMode="dns" concurrently, restoring previous env vars after provider init.
var dnsEnvMu sync.Mutex

type Lego struct {
	client *lego.Client
	config *panel.CertInfo
}

func NewLego(config *panel.CertInfo) (*Lego, error) {
	user, err := NewLegoUser(path.Join(path.Dir(config.CertFile),
		"user",
		fmt.Sprintf("user-%s.json", config.Email)),
		config.Email)
	if err != nil {
		return nil, fmt.Errorf("create user error: %s", err)
	}
	c := lego.NewConfig(user)
	c.Certificate.KeyType = certcrypto.EC256
	client, err := lego.NewClient(c)
	if err != nil {
		return nil, err
	}
	l := Lego{
		client: client,
		config: config,
	}
	err = l.SetProvider()
	if err != nil {
		return nil, fmt.Errorf("set provider error: %s", err)
	}
	return &l, nil
}

func (l *Lego) SetProvider() error {
	switch l.config.CertMode {
	case "http":
		err := l.client.Challenge.SetHTTP01Provider(http01.NewProviderServer("", "80"))
		if err != nil {
			return err
		}
	case "dns":
		dnsEnvMu.Lock()
		prevEnv := make(map[string]*string, len(l.config.DNSEnv))
		for k, v := range l.config.DNSEnv {
			if old, exists := os.LookupEnv(k); exists {
				oldCopy := old
				prevEnv[k] = &oldCopy
			} else {
				prevEnv[k] = nil
			}
			_ = os.Setenv(k, v)
		}
		p, err := dns.NewDNSChallengeProviderByName(l.config.Provider)
		for k, old := range prevEnv {
			if old == nil {
				_ = os.Unsetenv(k)
			} else {
				_ = os.Setenv(k, *old)
			}
		}
		dnsEnvMu.Unlock()
		if err != nil {
			return fmt.Errorf("create dns challenge provider error: %s", err)
		}
		err = l.client.Challenge.SetDNS01Provider(p)
		if err != nil {
			return fmt.Errorf("set dns provider error: %s", err)
		}
	}
	return nil
}

func (l *Lego) CreateCert() (err error) {
	request := certificate.ObtainRequest{
		Domains: []string{l.config.CertDomain},
		Bundle:  true,
	}
	certificates, err := l.client.Certificate.Obtain(request)
	if err != nil {
		return fmt.Errorf("obtain certificate error: %s", err)
	}
	err = l.writeCert(certificates)
	if err != nil {
		return fmt.Errorf("write certificate error: %s", err)
	}
	return nil
}

func (l *Lego) RenewCert() error {
	certFile, err := os.ReadFile(l.parseParams(l.config.CertFile))
	if err != nil {
		return fmt.Errorf("read cert file error: %s", err)
	}
	needsRenewal, daysLeft, err := l.CheckCert(certFile)
	if err != nil {
		return fmt.Errorf("check cert error: %s", err)
	}
	if !needsRenewal {
		log.Infof("cert %s valid for %d more days, no renewal needed", l.config.CertDomain, daysLeft)
		return nil
	}
	if daysLeft <= 7 {
		log.Warnf("cert %s expires in %d days, attempting renewal now", l.config.CertDomain, daysLeft)
	} else {
		log.Infof("cert %s expires in %d days, attempting renewal", l.config.CertDomain, daysLeft)
	}
	res, err := l.client.Certificate.RenewWithOptions(certificate.Resource{
		Domain:      l.config.CertDomain,
		Certificate: certFile,
	}, &certificate.RenewOptions{
		Bundle: true,
	})
	if err != nil {
		return err
	}
	err = l.writeCert(res)
	if err != nil {
		return fmt.Errorf("write certificate error: %s", err)
	}
	log.Infof("cert %s renewed successfully", l.config.CertDomain)
	return nil
}

func (l *Lego) CheckCert(file []byte) (needsRenewal bool, daysLeft int, err error) {
	cert, err := certcrypto.ParsePEMCertificate(file)
	if err != nil {
		return false, 0, err
	}
	daysLeft = int(time.Until(cert.NotAfter).Hours() / 24.0)
	return daysLeft <= 30, daysLeft, nil
}

func (l *Lego) parseParams(p string) string {
	r := strings.NewReplacer("{domain}", l.config.CertDomain,
		"{email}", l.config.Email)
	return r.Replace(p)
}

func (l *Lego) writeCert(certificates *certificate.Resource) error {
	if err := writeFileAtomic(l.parseParams(l.config.CertFile), certificates.Certificate, 0644); err != nil {
		return err
	}
	if err := writeFileAtomic(l.parseParams(l.config.KeyFile), certificates.PrivateKey, 0600); err != nil {
		return err
	}
	return nil
}

type User struct {
	Email        string                 `json:"Email"`
	Registration *registration.Resource `json:"Registration"`
	key          crypto.PrivateKey
	KeyEncoded   string `json:"Key"`
}

func (u *User) GetEmail() string {
	return u.Email
}
func (u *User) GetRegistration() *registration.Resource {
	return u.Registration
}
func (u *User) GetPrivateKey() crypto.PrivateKey {
	return u.key
}

func NewLegoUser(userPath string, email string) (*User, error) {
	var user User
	if file.IsExist(userPath) {
		err := user.Load(userPath)
		if err != nil {
			return nil, err
		}
		if user.Email != email {
			user.Registration = nil
			user.Email = email
			err := registerUser(&user, userPath)
			if err != nil {
				return nil, err
			}
		}
	} else {
		user.Email = email
		err := registerUser(&user, userPath)
		if err != nil {
			return nil, err
		}
	}
	return &user, nil
}

func registerUser(user *User, userPath string) error {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate key error: %s", err)
	}
	user.key = privateKey
	c := lego.NewConfig(user)
	client, err := lego.NewClient(c)
	if err != nil {
		return fmt.Errorf("create lego client error: %s", err)
	}
	reg, err := client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
	if err != nil {
		return err
	}
	user.Registration = reg
	err = user.Save(userPath)
	if err != nil {
		return fmt.Errorf("save user error: %s", err)
	}
	return nil
}

func EncodePrivate(privKey *ecdsa.PrivateKey) (string, error) {
	encoded, err := x509.MarshalECPrivateKey(privKey)
	if err != nil {
		return "", err
	}
	pemEncoded := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: encoded})
	return string(pemEncoded), nil
}

func (u *User) Save(userPath string) error {
	ecKey, ok := u.key.(*ecdsa.PrivateKey)
	if !ok {
		return fmt.Errorf("unexpected private key type %T", u.key)
	}
	encoded, err := EncodePrivate(ecKey)
	if err != nil {
		return fmt.Errorf("encode private key error: %w", err)
	}
	u.KeyEncoded = encoded
	defer func() {
		u.KeyEncoded = ""
	}()
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(u); err != nil {
		return fmt.Errorf("marshal json error: %w", err)
	}
	return writeFileAtomic(userPath, buf.Bytes(), 0600)
}

func (u *User) DecodePrivate(pemEncodedPriv string) (*ecdsa.PrivateKey, error) {
	blockPriv, _ := pem.Decode([]byte(pemEncodedPriv))
	if blockPriv == nil {
		return nil, fmt.Errorf("decode private key: no PEM data found")
	}
	return x509.ParseECPrivateKey(blockPriv.Bytes)
}

func (u *User) Load(userPath string) error {
	data, err := os.ReadFile(userPath)
	if err != nil {
		return fmt.Errorf("open file error: %s", err)
	}
	if err := json.Unmarshal(data, u); err != nil {
		return fmt.Errorf("unmarshal json error: %s", err)
	}
	u.key, err = u.DecodePrivate(u.KeyEncoded)
	if err != nil {
		return fmt.Errorf("decode private key error: %s", err)
	}
	return nil
}
