package nickgen

import "strings"

// minNickLen — короче обычно нечитаемо/занято; отсекаем на этапе качества.
const minNickLen = 3

// acceptable — фильтр качества и безопасности, применяемый ко ВСЕМ стилям:
// границы длины, допустимый набор символов, стоп-лист (бренды/известные хэндлы —
// защита от импперсонации) и профанити-фильтр. Возвращает false, если ник надо
// отбросить.
func acceptable(nick string, maxLen int) bool {
	n := len([]rune(nick))
	if n < minNickLen || n > MaxLen {
		return false
	}
	if maxLen > 0 && n > maxLen {
		return false
	}
	if !validCharset(nick) {
		return false
	}
	low := strings.ToLower(nick)
	if stoplistSet[low] {
		return false
	}
	// Стоп-слово как подстрока (например бренд внутри compound) — тоже режем.
	// Порог ≥5, чтобы короткие слова (root, nike) блокировались лишь точным
	// совпадением и не задевали безобидные основы (rooftop и т.п.).
	for s := range stoplistSet {
		if len(s) >= 5 && strings.Contains(low, s) {
			return false
		}
	}
	return !containsProfanity(low)
}

// validCharset допускает только безопасные для ников/JID-localpart символы:
// латиница обоих регистров, цифры и разделители . _ - (плюс leet уже в этом
// наборе). Никаких пробелов, кавычек, слэшей и не-ASCII.
func validCharset(s string) bool {
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9':
		case r == '.' || r == '_' || r == '-':
		default:
			return false
		}
	}
	return true
}

// containsProfanity сообщает, встречается ли в строке корень из профанити-списка
// (мультиязычный, по подстроке — грубо, но офлайн и self-contained).
func containsProfanity(low string) bool {
	for _, bad := range profanity {
		if strings.Contains(low, bad) {
			return true
		}
	}
	return false
}
