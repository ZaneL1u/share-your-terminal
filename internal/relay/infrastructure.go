package relay

import (
	"crypto/tls"
	"encoding/base64"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
)

// LoadInfrastructure consumes explicit config key values (canonical base64
// Ed25519 private keys, including the optional host CA) and protected TLS
// files. It never generates or persists.
func LoadInfrastructure(d config.Document) (Infrastructure, tls.Certificate, error) {
	var cert tls.Certificate
	i, e := infrastructureKeys(d)
	if e != nil {
		return Infrastructure{}, cert, ErrAuthorization
	}
	if d.TLS.Mode == "reverse_proxy" {
		return i, cert, nil
	}
	certPEM, e := controller.ReadPrivate(d.TLS.CertificateFile, controller.MaxPrivateBytes)
	if e != nil {
		return Infrastructure{}, cert, ErrAuthorization
	}
	keyPEM, e := controller.ReadPrivate(d.TLS.PrivateKeyFile, controller.MaxPrivateBytes)
	if e != nil {
		return Infrastructure{}, cert, ErrAuthorization
	}
	cert, e = tls.X509KeyPair(certPEM, keyPEM)
	if e != nil {
		return Infrastructure{}, tls.Certificate{}, ErrAuthorization
	}
	return i, cert, nil
}

// decodePrivate accepts only canonical strict base64.
func decodePrivate(s string) ([]byte, error) {
	b, e := base64.StdEncoding.Strict().DecodeString(s)
	if e != nil || base64.StdEncoding.EncodeToString(b) != s {
		return nil, ErrAuthorization
	}
	return b, nil
}
