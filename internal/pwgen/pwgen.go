// Package pwgen генерирует стойкие секреты офлайн через CSPRNG (crypto/rand):
// случайные строки с настраиваемым алфавитом и diceware-парольные фразы из
// встроенного словаря. Функции чистые и не логируют секреты — вызывающий код
// решает, куда попадёт результат (см. handlers.go / cmd/foxhole).
//
// ВАЖНО: выбор символов и слов идёт ТОЛЬКО через crypto/rand и без modulo-bias
// (crypto/rand.Int по равномерному диапазону). math/rand не используется никогда.
package pwgen

import (
	"crypto/rand"
	"errors"
	"math"
	"math/big"
	"strings"
)

// Наборы символов по классам. Набор символов совпадает с клиентским генератором
// (static/app.js): без пробела и без легко ломающих вставку кавычек/бэкслеша.
const (
	lowerChars  = "abcdefghijklmnopqrstuvwxyz"
	upperChars  = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	digitChars  = "0123456789"
	symbolChars = "!#$%&()*+,-./:;<=>?@[]^_{|}~"
)

// ambiguousChars — легко путаемые глазами символы, исключаемые при NoAmbiguous.
const ambiguousChars = "O0oIl1|"

// Дефолтная политика генерации — единая точка для CLI и веб-формы.
const (
	DefaultLength = 20  // длина случайной строки по умолчанию
	DefaultWords  = 6   // число слов diceware по умолчанию
	DefaultSep    = "-" // разделитель слов по умолчанию
)

var (
	// ErrNoAlphabet — не выбран ни один класс символов (или все вырезаны как неоднозначные).
	ErrNoAlphabet = errors.New("pwgen: пустой алфавит — включите хотя бы один класс символов")
	// ErrLength — длина случайной строки должна быть положительной.
	ErrLength = errors.New("pwgen: длина должна быть > 0")
	// ErrWords — число слов парольной фразы должно быть положительным.
	ErrWords = errors.New("pwgen: число слов должно быть > 0")
)

// Options задаёт параметры случайной строки (Random).
type Options struct {
	Length      int
	Lower       bool
	Upper       bool
	Digits      bool
	Symbols     bool
	NoAmbiguous bool // исключить легко путаемые символы (ambiguousChars)
}

// DefaultOptions — политика по умолчанию для случайной строки: длина DefaultLength,
// все классы включены, неоднозначные символы не исключаются.
func DefaultOptions() Options {
	return Options{Length: DefaultLength, Lower: true, Upper: true, Digits: true, Symbols: true}
}

// alphabet собирает набор символов из включённых классов с учётом NoAmbiguous.
func (o Options) alphabet() string {
	var b strings.Builder
	if o.Lower {
		b.WriteString(lowerChars)
	}
	if o.Upper {
		b.WriteString(upperChars)
	}
	if o.Digits {
		b.WriteString(digitChars)
	}
	if o.Symbols {
		b.WriteString(symbolChars)
	}
	set := b.String()
	if o.NoAmbiguous {
		set = removeChars(set, ambiguousChars)
	}
	return set
}

func removeChars(s, drop string) string {
	var b strings.Builder
	for _, r := range s {
		if !strings.ContainsRune(drop, r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Random возвращает случайную строку длины opts.Length из выбранного алфавита.
// Каждый символ выбирается равномерно через crypto/rand без modulo-bias.
func Random(opts Options) (string, error) {
	if opts.Length <= 0 {
		return "", ErrLength
	}
	runes := []rune(opts.alphabet())
	if len(runes) == 0 {
		return "", ErrNoAlphabet
	}
	out := make([]rune, opts.Length)
	for i := range out {
		idx, err := randIndex(len(runes))
		if err != nil {
			return "", err
		}
		out[i] = runes[idx]
	}
	return string(out), nil
}

// Passphrase возвращает diceware-фразу из n слов встроенного словаря, соединённых sep.
// Каждое слово выбирается равномерно через crypto/rand без modulo-bias.
func Passphrase(n int, sep string) (string, error) {
	if n <= 0 {
		return "", ErrWords
	}
	if len(wordlist) == 0 {
		return "", ErrNoAlphabet // словарь пуст — сборка без встроенного файла
	}
	parts := make([]string, n)
	for i := range parts {
		idx, err := randIndex(len(wordlist))
		if err != nil {
			return "", err
		}
		parts[i] = wordlist[idx]
	}
	return strings.Join(parts, sep), nil
}

// RandomEntropy оценивает энтропию случайной строки в битах: Length*log2(|alphabet|).
// Возвращает 0 для вырожденных параметров (пустой алфавит/неположительная длина).
func RandomEntropy(opts Options) float64 {
	n := len([]rune(opts.alphabet()))
	if n <= 1 || opts.Length <= 0 {
		return 0
	}
	return float64(opts.Length) * math.Log2(float64(n))
}

// PassphraseEntropy оценивает энтропию diceware-фразы в битах: n*log2(|dict|).
func PassphraseEntropy(n int) float64 {
	size := len(wordlist)
	if size <= 1 || n <= 0 {
		return 0
	}
	return float64(n) * math.Log2(float64(size))
}

// randIndex возвращает равномерно распределённый индекс в [0,n) через crypto/rand
// без modulo-bias (crypto/rand.Int сам отбрасывает смещающий «хвост» диапазона).
func randIndex(n int) (int, error) {
	bn, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0, err
	}
	return int(bn.Int64()), nil
}
