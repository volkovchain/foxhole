package otp

import (
	"testing"
	"time"
)

// RFC 4226, Appendix D — эталонные HOTP-коды для сида "12345678901234567890" (SHA1, 6 цифр).
func TestHOTP_RFC4226(t *testing.T) {
	secret := []byte("12345678901234567890")
	want := []string{
		"755224", "287082", "359152", "969429", "338314",
		"254676", "287922", "162583", "399871", "520489",
	}
	for counter, exp := range want {
		if got := HOTP(secret, uint64(counter), 6, SHA1); got != exp {
			t.Errorf("HOTP counter=%d: got %s, want %s", counter, got, exp)
		}
	}
}

// RFC 6238, Appendix B — эталонные TOTP-коды (8 цифр, период 30). Сиды для SHA1/256/512 разные:
// секрет повторяет "1234567890" до нужной длины блока алгоритма.
func TestTOTP_RFC6238(t *testing.T) {
	var (
		sha1Seed   = []byte("12345678901234567890")                                             // 20 байт
		sha256Seed = []byte("12345678901234567890123456789012")                                 // 32 байта
		sha512Seed = []byte("1234567890123456789012345678901234567890123456789012345678901234") // 64 байта
	)
	cases := []struct {
		unix int64
		algo Algorithm
		seed []byte
		want string
	}{
		{59, SHA1, sha1Seed, "94287082"},
		{59, SHA256, sha256Seed, "46119246"},
		{59, SHA512, sha512Seed, "90693936"},
		{1111111109, SHA1, sha1Seed, "07081804"},
		{1111111109, SHA256, sha256Seed, "68084774"},
		{1111111109, SHA512, sha512Seed, "25091201"},
		{1111111111, SHA1, sha1Seed, "14050471"},
		{1111111111, SHA256, sha256Seed, "67062674"},
		{1111111111, SHA512, sha512Seed, "99943326"},
		{1234567890, SHA1, sha1Seed, "89005924"},
		{1234567890, SHA256, sha256Seed, "91819424"},
		{1234567890, SHA512, sha512Seed, "93441116"},
		{2000000000, SHA1, sha1Seed, "69279037"},
		{2000000000, SHA256, sha256Seed, "90698825"},
		{2000000000, SHA512, sha512Seed, "38618901"},
		{20000000000, SHA1, sha1Seed, "65353130"},
		{20000000000, SHA256, sha256Seed, "77737706"},
		{20000000000, SHA512, sha512Seed, "47863826"},
	}
	for _, c := range cases {
		tm := time.Unix(c.unix, 0).UTC()
		if got := TOTP(c.seed, tm, 30, 8, c.algo); got != c.want {
			t.Errorf("TOTP unix=%d algo=%s: got %s, want %s", c.unix, c.algo, got, c.want)
		}
	}
}

func TestParse_RawBase32(t *testing.T) {
	// "12345678901234567890" в base32 (без паддинга).
	const seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	k, err := Parse(seed)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if string(k.Secret) != "12345678901234567890" {
		t.Errorf("сид декодирован неверно: %q", k.Secret)
	}
	if k.Algo != SHA1 || k.Digits != 6 || k.Period != 30 {
		t.Errorf("дефолты не применены: algo=%s digits=%d period=%d", k.Algo, k.Digits, k.Period)
	}
	// Код должен совпасть с RFC 6238 (6-значный срез 8-значного для unix=59 → счётчик 1).
	if got := k.Code(time.Unix(59, 0).UTC()); got != "287082" {
		t.Errorf("Code: got %s, want 287082", got)
	}
}

func TestParse_RawBase32_Normalization(t *testing.T) {
	// Нижний регистр, пробелы, дефисы и паддинг должны нормализоваться к тому же сиду.
	k, err := Parse("  gezd-gnbv gy3t qojq gezd gnbv gy3t qojq==  ")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if string(k.Secret) != "12345678901234567890" {
		t.Errorf("нормализация сломана: %q", k.Secret)
	}
}

func TestParse_OtpauthURI(t *testing.T) {
	uri := "otpauth://totp/ACME%20Co:alice@acme.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" +
		"&issuer=ACME%20Co&algorithm=SHA256&digits=8&period=60"
	k, err := Parse(uri)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if string(k.Secret) != "12345678901234567890" {
		t.Errorf("сид: %q", k.Secret)
	}
	if k.Algo != SHA256 || k.Digits != 8 || k.Period != 60 {
		t.Errorf("параметры URI не разобраны: algo=%s digits=%d period=%d", k.Algo, k.Digits, k.Period)
	}
	if k.Issuer != "ACME Co" || k.Account != "alice@acme.com" {
		t.Errorf("label не разобран: issuer=%q account=%q", k.Issuer, k.Account)
	}
}

func TestParse_OtpauthURI_Defaults(t *testing.T) {
	k, err := Parse("otpauth://totp/Acct?secret=GEZDGNBVGY3TQOJQ")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if k.Algo != SHA1 || k.Digits != 6 || k.Period != 30 {
		t.Errorf("дефолты URI не применены: algo=%s digits=%d period=%d", k.Algo, k.Digits, k.Period)
	}
	if k.Account != "Acct" {
		t.Errorf("account: %q", k.Account)
	}
}

func TestParse_Errors(t *testing.T) {
	bad := []string{
		"",              // пусто
		"   ",           // только пробелы
		"1オ8!не base32", // мусор
		"otpauth://hotp/x?secret=GEZDGNBVGY3TQOJQ",               // не totp
		"otpauth://totp/x",                                       // нет secret
		"otpauth://totp/x?secret=НЕВАЛИД",                        // невалидный base32 в secret
		"otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ&digits=4",      // digits вне 6–8
		"otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ&period=0",      // нулевой период
		"otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ&algorithm=MD5", // неизвестный алгоритм
	}
	for _, in := range bad {
		if _, err := Parse(in); err == nil {
			t.Errorf("Parse(%q): ожидалась ошибка, получен nil", in)
		}
	}
}

func TestNewKey_Defaults(t *testing.T) {
	// Пустой алгоритм и нулевые digits/period → дефолты SHA1/6/30.
	k, err := NewKey("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "", 0, 0)
	if err != nil {
		t.Fatalf("NewKey: %v", err)
	}
	if k.Algo != SHA1 || k.Digits != 6 || k.Period != 30 {
		t.Errorf("дефолты не применены: algo=%s digits=%d period=%d", k.Algo, k.Digits, k.Period)
	}
	if _, err := NewKey("не base32", "", 0, 0); err == nil {
		t.Error("NewKey с битым сидом: ожидалась ошибка")
	}
	if _, err := NewKey("GEZDGNBVGY3TQOJQ", "MD5", 0, 0); err == nil {
		t.Error("NewKey с неизвестным алгоритмом: ожидалась ошибка")
	}
}

// TestRoundTrip проверяет цикл хранения/редактирования: Parse → сохранить (EncodeSecret+поля) →
// собрать URI → снова Parse. Все параметры и код должны сохраниться (в т.ч. не-дефолтные).
func TestRoundTrip(t *testing.T) {
	orig, err := Parse("otpauth://totp/Acme:bob?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" +
		"&algorithm=SHA512&digits=8&period=45")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	// Сохранённое представление записи.
	stored := EncodeSecret(orig.Secret)
	rebuilt, err := NewKey(stored, orig.Algo.String(), orig.Digits, orig.Period)
	if err != nil {
		t.Fatalf("NewKey: %v", err)
	}
	// URI для формы редактирования → повторный Parse.
	reparsed, err := Parse(rebuilt.URI("Acme:bob"))
	if err != nil {
		t.Fatalf("Parse(URI): %v", err)
	}
	at := time.Unix(1234567890, 0).UTC()
	if reparsed.Algo != SHA512 || reparsed.Digits != 8 || reparsed.Period != 45 {
		t.Errorf("параметры потеряны: algo=%s digits=%d period=%d", reparsed.Algo, reparsed.Digits, reparsed.Period)
	}
	if orig.Code(at) != reparsed.Code(at) {
		t.Errorf("код разошёлся: %s vs %s", orig.Code(at), reparsed.Code(at))
	}
}

func TestKey_RemainingAndValidUntil(t *testing.T) {
	k := Key{Secret: []byte("12345678901234567890"), Algo: SHA1, Digits: 6, Period: 30}
	// unix=45 → шаг [30,60): смена в 60, осталось 15с.
	now := time.Unix(45, 0).UTC()
	if vu := k.ValidUntil(now); vu.Unix() != 60 {
		t.Errorf("ValidUntil: got %d, want 60", vu.Unix())
	}
	if rem := k.Remaining(now); rem != 15*time.Second {
		t.Errorf("Remaining: got %s, want 15s", rem)
	}
	// На точной границе (unix=60) код уже сменился, действует до 90.
	if vu := k.ValidUntil(time.Unix(60, 0).UTC()); vu.Unix() != 90 {
		t.Errorf("ValidUntil на границе: got %d, want 90", vu.Unix())
	}
}
