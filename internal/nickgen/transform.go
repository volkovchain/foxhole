package nickgen

import "strings"

// capMode — режим регистра при склейке токенов.
type capMode int

const (
	capLower  capMode = iota // всё строчными
	capTitle                 // Каждое Слово С Большой
	capCamel                 // перваяСловаМалая, остальныеСБольшой
	capPascal                // ВсеСловаСБольшой
)

// joinStyle — разделитель + режим регистра. Набор допустимых joinStyle у каждого
// стиля СВОЙ (это и даёт разные «сигнатуры» вывода).
type joinStyle struct {
	sep string
	cap capMode
}

// Именованные схемы склейки (переиспользуются стилями с разными распределениями).
var (
	jLower  = joinStyle{"", capLower}
	jSnake  = joinStyle{"_", capLower}
	jDot    = joinStyle{".", capLower}
	jDash   = joinStyle{"-", capLower}
	jCamel  = joinStyle{"", capCamel}
	jPascal = joinStyle{"", capPascal}
	jTitle  = joinStyle{"", capTitle}
)

// title делает первую руну заглавной, остальное не трогает.
func title(s string) string {
	if s == "" {
		return ""
	}
	r := []rune(s)
	up := strings.ToUpper(string(r[0]))
	return up + string(r[1:])
}

// applyJoin склеивает токены по схеме js и возвращает (строку, сигнатуру регистра).
func applyJoin(tokens []string, js joinStyle) (string, string) {
	parts := make([]string, 0, len(tokens))
	for i, t := range tokens {
		t = strings.ToLower(t)
		switch js.cap {
		case capTitle:
			t = title(t)
		case capCamel:
			if i > 0 {
				t = title(t)
			}
		case capPascal:
			t = title(t)
		}
		parts = append(parts, t)
	}
	sig := "lower"
	switch js.cap {
	case capTitle:
		sig = "title"
	case capCamel:
		sig = "camel"
	case capPascal:
		sig = "pascal"
	}
	return strings.Join(parts, js.sep), sig
}

// pickJoin выбирает схему склейки из набора стиля (равномерно; это стилистический
// шум, не учитывается в энтропии).
func pickJoin(c *genCtx, set []joinStyle) joinStyle {
	if len(set) == 0 {
		return jLower
	}
	if c.err != nil {
		return set[0]
	}
	idx, err := uniform(c.r, len(set))
	if err != nil {
		c.err = err
		return set[0]
	}
	return set[idx]
}

// numberSuffix возвращает правдоподобное число в конце ника и сигнатуру паттерна.
// kind: "year" (19xx/20xx), "2digit" (10–99), "num" (1–3 цифры, «номер»).
// Число учитывается в энтропии — это реальный выбор, повышающий редкость.
func numberSuffix(c *genCtx, kind string) (string, string) {
	switch kind {
	case "year":
		var y int
		if c.chance(1, 3) {
			y = c.between(1985, 1999)
		} else {
			y = c.between(2000, 2019)
		}
		return itoa(y), "year"
	case "2digit":
		return itoa(c.between(10, 99)), "2digit"
	default: // "num"
		return itoa(c.between(1, 999)), "num"
	}
}

// leet применяет лёгкий leet: заменяет часть букв на цифры/символы с низкой
// вероятностью. Возвращает изменённую строку (сигнатура регистра остаётся за
// вызывающим). Замены детерминированы по буквам, вероятность — через ридер.
func leet(c *genCtx, s string) string {
	repl := map[rune]rune{'o': '0', 'e': '3', 'a': '4', 'i': '1', 's': '5', 't': '7'}
	out := make([]rune, 0, len(s))
	for _, r := range s {
		low := r
		if r >= 'A' && r <= 'Z' {
			low = r + ('a' - 'A')
		}
		if rep, ok := repl[low]; ok && c.chance(1, 3) {
			out = append(out, rep)
			continue
		}
		out = append(out, r)
	}
	return string(out)
}

// itoa — маленький аллокатор-free перевод неотрицательного int в строку.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [12]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
