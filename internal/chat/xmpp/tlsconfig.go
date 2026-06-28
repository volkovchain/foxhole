package xmpp

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
)

// TLSConfigFromCAFile читает PEM-файл с одним или несколькими CA-сертификатами и возвращает
// *tls.Config, доверяющий ТОЛЬКО им (cert pinning через RootCAs). Полезно для XMPP-сервера с
// самоподписанным или onion-сертификатом, которого нет в системных корнях. ServerName при
// подключении транспорт проставляет сам из доменной части JID (см. transport.tlsConfig).
//
// Возвращает ошибку, если файл не читается или не содержит ни одного валидного сертификата —
// «тихого» отката к системным корням не происходит (это ослабило бы пиннинг незаметно).
func TLSConfigFromCAFile(path string) (*tls.Config, error) {
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("xmpp: %q не содержит валидных PEM-сертификатов", path)
	}
	return &tls.Config{RootCAs: pool}, nil
}
