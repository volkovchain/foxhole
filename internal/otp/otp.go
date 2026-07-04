// Package otp реализует одноразовые коды TOTP (RFC 6238) поверх HOTP (RFC 4226) на stdlib.
//
// Узкая поверхность — в духе проекта: только генерация кода из сида (без сети, без внешних
// зависимостей, без хранения). Импорт секрета — из otpauth://-URI или голого base32-сида;
// параметры (алгоритм, число цифр, период) берутся из URI либо дефолтятся SHA1/6/30.
//
// Время передаётся вызывающим явно (тестируемость); всё считается в UTC, шаг = period секунд.
package otp

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Algorithm — hash-функция HMAC для HOTP/TOTP.
type Algorithm int

const (
	SHA1 Algorithm = iota
	SHA256
	SHA512
)

func (a Algorithm) String() string {
	switch a {
	case SHA256:
		return "SHA256"
	case SHA512:
		return "SHA512"
	default:
		return "SHA1"
	}
}

// hash возвращает конструктор hash.Hash для алгоритма. Неизвестное значение → SHA1 (дефолт RFC).
func (a Algorithm) hash() func() hash.Hash {
	switch a {
	case SHA256:
		return sha256.New
	case SHA512:
		return sha512.New
	default:
		return sha1.New
	}
}

// parseAlgorithm разбирает имя алгоритма из otpauth-URI (без учёта регистра).
func parseAlgorithm(s string) (Algorithm, error) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "SHA1":
		return SHA1, nil
	case "SHA256":
		return SHA256, nil
	case "SHA512":
		return SHA512, nil
	}
	return 0, fmt.Errorf("otp: неподдерживаемый алгоритм %q", s)
}

// HOTP вычисляет код по RFC 4226: HMAC(secret, counter) → dynamic truncation → mod 10^digits,
// дополненный ведущими нулями до digits знаков. counter — big-endian 8 байт.
func HOTP(secret []byte, counter uint64, digits int, algo Algorithm) string {
	mac := hmac.New(algo.hash(), secret)
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac.Write(buf[:])
	sum := mac.Sum(nil)

	// Dynamic truncation (RFC 4226 §5.3): смещение — младший ниббл последнего байта.
	offset := sum[len(sum)-1] & 0x0f
	bin := uint32(sum[offset]&0x7f)<<24 |
		uint32(sum[offset+1])<<16 |
		uint32(sum[offset+2])<<8 |
		uint32(sum[offset+3])

	mod := uint32(1)
	for range digits {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, bin%mod)
}

// TOTP вычисляет код на момент t по RFC 6238: счётчик = floor(unix(t)/period), T0=0.
func TOTP(secret []byte, t time.Time, period, digits int, algo Algorithm) string {
	counter := uint64(t.UTC().Unix()) / uint64(period)
	return HOTP(secret, counter, digits, algo)
}

// Key — нормализованный TOTP-ключ: декодированный сид + параметры. Issuer/Account — необязательные
// метаданные из otpauth-URI (для предзаполнения полей записи); в генерации кода не участвуют.
type Key struct {
	Secret  []byte
	Algo    Algorithm
	Digits  int
	Period  int
	Issuer  string
	Account string
}

// Code возвращает текущий одноразовый код на момент t.
func (k Key) Code(t time.Time) string {
	return TOTP(k.Secret, t, k.Period, k.Digits, k.Algo)
}

// ValidUntil возвращает момент смены кода (ближайшую верхнюю границу шага), в UTC.
func (k Key) ValidUntil(t time.Time) time.Time {
	secs := t.UTC().Unix()
	next := (secs/int64(k.Period) + 1) * int64(k.Period)
	return time.Unix(next, 0).UTC()
}

// Remaining возвращает время до смены кода на момент t.
func (k Key) Remaining(t time.Time) time.Duration {
	return k.ValidUntil(t).Sub(t)
}

// EncodeSecret кодирует сид в канонический base32 (верхний регистр, без паддинга) — для
// хранения в записи и обратного разбора через Parse/NewKey.
func EncodeSecret(secret []byte) string {
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secret)
}

// NewKey собирает Key из сохранённых нормализованных полей записи: base32-сид + параметры.
// Пустая строка алгоритма / нулевые digits/period дефолтятся SHA1/6/30 (совместимость со
// старыми или частично заполненными записями). Битый сид/алгоритм → ошибка.
func NewKey(secretBase32, algo string, digits, period int) (Key, error) {
	secret, err := decodeBase32(secretBase32)
	if err != nil {
		return Key{}, err
	}
	k := Key{Secret: secret, Algo: SHA1, Digits: 6, Period: 30}
	if algo != "" {
		if k.Algo, err = parseAlgorithm(algo); err != nil {
			return Key{}, err
		}
	}
	if digits != 0 {
		k.Digits = digits
	}
	if period != 0 {
		k.Period = period
	}
	return k, nil
}

// URI собирает канонический otpauth://totp-URI с явными параметрами. label — необязательная
// метка (issuer:account); в генерации кода не участвует. Используется для round-trip: показать
// TOTP-запись в форме редактирования так, чтобы повторный Parse восстановил все параметры.
func (k Key) URI(label string) string {
	v := url.Values{}
	v.Set("secret", EncodeSecret(k.Secret))
	v.Set("algorithm", k.Algo.String())
	v.Set("digits", strconv.Itoa(k.Digits))
	v.Set("period", strconv.Itoa(k.Period))
	u := url.URL{Scheme: "otpauth", Host: "totp", Path: "/" + label, RawQuery: v.Encode()}
	return u.String()
}

// Parse принимает otpauth://totp/...?secret=... ЛИБО голый base32-сид и возвращает
// нормализованный Key. Дефолты (для сырого сида и отсутствующих параметров URI): SHA1/6/30.
// Невалидный ввод → внятная ошибка (без паники) — пригодно для показа пользователю.
func Parse(input string) (Key, error) {
	input = strings.TrimSpace(input)
	if input == "" {
		return Key{}, errors.New("otp: пустой ввод")
	}
	if strings.HasPrefix(strings.ToLower(input), "otpauth://") {
		return parseURI(input)
	}
	secret, err := decodeBase32(input)
	if err != nil {
		return Key{}, err
	}
	return Key{Secret: secret, Algo: SHA1, Digits: 6, Period: 30}, nil
}

func parseURI(raw string) (Key, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return Key{}, fmt.Errorf("otp: неразборный otpauth-URI: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "otpauth") {
		return Key{}, errors.New("otp: не otpauth-URI")
	}
	if !strings.EqualFold(u.Host, "totp") {
		return Key{}, fmt.Errorf("otp: поддерживается только totp, не %q", u.Host)
	}

	q := u.Query()
	secRaw := q.Get("secret")
	if secRaw == "" {
		return Key{}, errors.New("otp: в otpauth-URI нет параметра secret")
	}
	secret, err := decodeBase32(secRaw)
	if err != nil {
		return Key{}, err
	}

	k := Key{Secret: secret, Algo: SHA1, Digits: 6, Period: 30}
	if a := q.Get("algorithm"); a != "" {
		if k.Algo, err = parseAlgorithm(a); err != nil {
			return Key{}, err
		}
	}
	if d := q.Get("digits"); d != "" {
		n, convErr := strconv.Atoi(d)
		if convErr != nil || n < 6 || n > 8 {
			return Key{}, fmt.Errorf("otp: недопустимое digits %q (ожидается 6–8)", d)
		}
		k.Digits = n
	}
	if p := q.Get("period"); p != "" {
		n, convErr := strconv.Atoi(p)
		if convErr != nil || n <= 0 {
			return Key{}, fmt.Errorf("otp: недопустимый period %q", p)
		}
		k.Period = n
	}

	// Label в пути: "Issuer:Account" или "Account". Issuer из query имеет приоритет.
	label := strings.TrimPrefix(u.Path, "/")
	k.Issuer = q.Get("issuer")
	if iss, acct, ok := strings.Cut(label, ":"); ok {
		if k.Issuer == "" {
			k.Issuer = strings.TrimSpace(iss)
		}
		k.Account = strings.TrimSpace(acct)
	} else {
		k.Account = strings.TrimSpace(label)
	}
	return k, nil
}

// decodeBase32 нормализует и декодирует base32-сид: убирает пробелы/дефисы, приводит к верхнему
// регистру, срезает паддинг. Мусор → ошибка (не паника).
func decodeBase32(s string) ([]byte, error) {
	s = strings.ToUpper(strings.TrimSpace(s))
	s = strings.ReplaceAll(s, " ", "")
	s = strings.ReplaceAll(s, "-", "")
	s = strings.TrimRight(s, "=")
	if s == "" {
		return nil, errors.New("otp: пустой base32-сид")
	}
	b, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("otp: неверный base32-сид: %w", err)
	}
	return b, nil
}
