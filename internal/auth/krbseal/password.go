package krbseal

import (
	"crypto/tls"
	"fmt"
	"os"
	"strings"

	krbclient "github.com/go-krb5/krb5/client"
	"github.com/go-krb5/krb5/config"

	"github.com/sresarehumantoo/wsmancer/internal/proxydial"
)

// PasswordConfig configures the Kerberos password-based authentication path.
// Instead of loading a ticket from a ccache or kirbi, it performs an AS-REQ to
// obtain a TGT, then a TGS-REQ for the service ticket, all in memory.
type PasswordConfig struct {
	Username    string
	Password    string
	Realm       string
	KDC         string // explicit KDC host[:port]; empty uses DNS SRV
	SPN         string // e.g. HTTP/dc01.corp.local
	SkewSeconds int
	UserAgent   string
	SealEnabled bool

	TLSConfig          *tls.Config
	InsecureSkipVerify bool
	Dialer             *proxydial.Dialer
}

// NewFromPassword requests a TGT with the supplied credentials, then obtains a
// service ticket for the SPN, and returns a Provider ready for WinRM. No file
// is read or written; the ticket lives only in memory.
func NewFromPassword(cfg PasswordConfig) (*Provider, error) {
	if cfg.UserAgent == "" {
		cfg.UserAgent = defaultUserAgent
	}

	krb5Cfg, err := buildKrb5Config(cfg.Realm, cfg.KDC)
	if err != nil {
		return nil, err
	}

	cl := krbclient.NewWithPassword(cfg.Username, cfg.Realm, cfg.Password, krb5Cfg,
		krbclient.DisablePAFXFAST(true),
	)
	defer cl.Destroy()

	if err := cl.Login(); err != nil {
		return nil, fmt.Errorf("kerberos AS-REQ (TGT): %w", err)
	}

	tkt, sessKey, err := cl.GetServiceTicket(cfg.SPN)
	if err != nil {
		return nil, fmt.Errorf("kerberos TGS-REQ (%s): %w", cfg.SPN, err)
	}

	p := &Provider{
		cfg: Config{
			SPN:                cfg.SPN,
			SkewSeconds:        cfg.SkewSeconds,
			UserAgent:          cfg.UserAgent,
			SealEnabled:        cfg.SealEnabled,
			InsecureSkipVerify: cfg.InsecureSkipVerify,
			TLSConfig:          cfg.TLSConfig,
			Dialer:             cfg.Dialer,
		},
		realm:   cfg.Realm,
		cname:   cl.Credentials.CName(),
		tkt:     tkt,
		sessKey: sessKey,
	}

	if debugOn {
		fmt.Fprintf(os.Stderr, "[krbseal] password auth: got ST for %s (etype %d), skew=%ds seal=%v\n",
			cfg.SPN, sessKey.KeyType, cfg.SkewSeconds, cfg.SealEnabled)
	}

	return p, nil
}

// buildKrb5Config creates a minimal krb5 config for the given realm. When kdc
// is empty, DNS SRV lookup is enabled so the library discovers the KDC itself.
func buildKrb5Config(realm, kdc string) (*config.Config, error) {
	realm = strings.ToUpper(realm)

	if kdc != "" {
		cfgStr := fmt.Sprintf("[libdefaults]\n"+
			"  default_realm = %s\n"+
			"  dns_lookup_kdc = false\n"+
			"  udp_preference_limit = 1\n"+
			"\n"+
			"[realms]\n"+
			"  %s = {\n"+
			"    kdc = %s\n"+
			"  }\n",
			realm, realm, kdc)
		c, err := config.NewFromString(cfgStr)
		if err != nil {
			return nil, fmt.Errorf("kerberos: invalid krb5 config for KDC %q: %w", kdc, err)
		}
		return c, nil
	}

	c := config.New()
	c.LibDefaults.DefaultRealm = realm
	c.LibDefaults.DNSLookupKDC = true
	c.LibDefaults.UDPPreferenceLimit = 1
	return c, nil
}
