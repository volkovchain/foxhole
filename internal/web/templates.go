package web

import (
	"embed"
	"html/template"
	"io"
	"strings"
	"time"

	"foxhole/internal/chat"
	"foxhole/internal/links"
	"foxhole/internal/nickgen"
	"foxhole/internal/organize"
	"foxhole/internal/vault"
)

// tplFuncs — функции, доступные в шаблонах.
var tplFuncs = template.FuncMap{
	"fpr":      formatFingerprint,
	"joinTags": func(tags []string) string { return strings.Join(tags, ", ") },
}

// formatFingerprint форматирует hex-отпечаток OTR в верхнем регистре блоками по 8 символов
// для удобной сверки вслух/глазами.
func formatFingerprint(hexFP string) string {
	s := strings.ToUpper(hexFP)
	var b strings.Builder
	for i := 0; i < len(s); i += 8 {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(s[i:min(i+8, len(s))])
	}
	return b.String()
}

//go:embed templates/*.html
var tplFS embed.FS

//go:embed static/style.css
var styleCSS []byte

//go:embed static/app.js
var appJS []byte

// recordTypes — допустимые типы записей для выпадающего списка формы.
var recordTypes = []string{
	string(vault.TypePassword),
	string(vault.TypeSSHKey),
	string(vault.TypeAPIToken),
	string(vault.TypeNote),
	string(vault.TypeTOTP),
}

type templateSet struct {
	pages map[string]*template.Template
}

func parseTemplates() *templateSet {
	pages := map[string]*template.Template{}
	for _, name := range []string{"login", "setup", "list", "view", "form", "settings", "decoy", "links", "links_form", "nick", "wallet", "groups"} {
		pages[name] = template.Must(template.New(name).Funcs(tplFuncs).ParseFS(tplFS,
			"templates/layout.html", "templates/organization.html", "templates/"+name+".html"))
	}
	// Единый экран чата: список + выбранный тред/комната на одной странице.
	// thread.html и room.html — не самостоятельные страницы, а partial-панели
	// (threadPane/roomPane), подключаемые внутри каркаса chat.html.
	pages["chat"] = template.Must(template.New("chat").Funcs(tplFuncs).ParseFS(tplFS,
		"templates/layout.html", "templates/chat.html", "templates/thread.html", "templates/room.html"))
	return &templateSet{pages: pages}
}

func (t *templateSet) render(w io.Writer, page string, data any) error {
	return t.pages[page].ExecuteTemplate(w, "layout", data)
}

// fragment рендерит именованный partial (напр. "msgRow"/"roomMsgRow") в строку — для live-
// ответов чата. Рендер сообщений остаётся на сервере: единый источник истины по экранированию
// (html/template) и формату, клиенту не нужно дублировать логику. Определения partial'ов лежат
// в шаблонах треда/комнаты, подключённых в набор "chat".
func (t *templateSet) fragment(name string, data any) (string, error) {
	var b strings.Builder
	if err := t.pages["chat"].ExecuteTemplate(&b, name, data); err != nil {
		return "", err
	}
	return b.String(), nil
}

// viewData — единая модель данных для шаблонов.
type viewData struct {
	Groups        []organize.Group
	GroupNames    map[string]string
	SelectedGroup string
	FilterGroup   string
	FilterTags    []string
	TagChoices    []tagChoice
	FilterAction  string
	FilterReset   string
	Authed        bool
	CSRF          string
	Error         string
	Flash         string
	Now           time.Time
	Records       []recordRow
	Rec           *recordView
	Form          *formData

	// подставной контур (decoy): управление доступно только из обычной (не-duress) сессии
	IsDuress     bool // сессия открыта duress-паролём — скрыть любые следы decoy
	DecoyEnabled bool // для контура включён decoy (формат keystore v2)

	// фильтр сейфа/ссылок (переиспользуется: списки сейфа и ссылок не рендерятся вместе)
	Query   string   // свободный поисковый запрос
	Tag     string   // активный фильтр по тегу
	AllTags []string // все теги контура (для панели фильтра)

	// раздел «Ссылки»
	Links    []links.Link
	LinkForm *linkFormData

	// утилита генерации никнеймов
	Nick *nickView

	// раздел «Кошелёк» (BTC; XMR — Этап 3)
	Wallet *walletView

	// чат
	Accounts      []chat.Account
	ActiveAccount string
	ConnStatus    string
	Conversations []convRow
	Thread        []chat.Message
	Peer          string
	AccountID     string
	Security      chat.SecurityState
	Contacts      []contactRow
	Pending       []string

	// единый экран чата: что открыто в основной панели ("peer" | "room" | "search" | "")
	Selected       string
	ConvToken      string // непрозрачный токен открытого диалога/комнаты (для ссылок/форм — JID не в URL)
	HistoryLimited bool   // история треда/комнаты подрезана до лимита

	// поиск по истории чата (Selected == "search"; Query переиспользуется как строка запроса)
	Results        []searchResult
	ResultsLimited bool // результаты подрезаны до лимита

	// групповые чаты (MUC)
	Rooms      []roomRow
	RoomThread []chat.Message
	Room       string // bare JID комнаты
	RoomNick   string // наш ник в комнате
	Occupants  []chat.Occupant
	Subject    string
}

// searchResult — одна строка результата поиска по истории чата: откуда сообщение (собеседник
// или комната), автор, время, сниппет тела с подсвеченным совпадением и ссылка на тред/комнату.
type searchResult struct {
	Room    bool
	Peer    string // JID собеседника (1:1) или комнаты (MUC)
	Nick    string // ник автора (только для Room)
	Out     bool   // исходящее
	Time    time.Time
	URL     string        // ссылка на /chat?…peer= | …room=
	Snippet template.HTML // экранированный сниппет тела с <mark> вокруг совпадения
}

// convRow/contactRow/roomRow — строки списка чата с непрозрачным токеном диалога/комнаты. JID
// остаётся во встроенной доменной структуре (для отображения и связи с live-обновлениями через
// data-атрибуты), но в URL идёт только Token — /chat?c=<token>.
type convRow struct {
	chat.Conversation
	Token string
}

type contactRow struct {
	chat.Contact
	Token string
}

type roomRow struct {
	chat.RoomConversation
	Token string
}

// recordRow — строка списка.
type recordRow struct {
	GroupID  string
	ID       string
	Title    string
	Type     vault.RecordType
	Username string
	Tags     []string
	Overdue  bool
	NextDue  string
}

// recordView — карточка записи.
type recordView struct {
	vault.Record
	Overdue bool
	NextDue string

	// TOTP (заполняется только для TypeTOTP; код считается на сервере на момент рендера).
	IsTOTP         bool
	TOTPCode       string // текущий одноразовый код
	TOTPNext       string // код на следующем шаге (покрывает переход через границу периода)
	TOTPRemaining  int    // секунд до смены кода
	TOTPValidUntil string // локальное время смены, "15:04:05"
	TOTPError      string // если сид/параметры испорчены — показать вместо кода
}

// linkFormData — данные формы создания/редактирования ссылки.
type linkFormData struct {
	GroupID     string
	Action      string
	SubmitLabel string
	ID          string
	Title       string
	URL         string
	Tags        string
	Notes       string
}

// nickView — данные утилиты генерации никнеймов: результат батча и эхо элементов
// формы (генерация серверная, без JS: POST повторно рендерит эту же страницу).
type nickView struct {
	Candidates []nickgen.Candidate
	Count      int
	Length     int
	Style      string
	Level      int // nickgen.LevelRealistic..LevelUnique
	Theme      string
	Culture    string

	// справочники для выпадающих списков формы
	Styles   []string
	Themes   []string
	Cultures []string
}

// newNickView — вид с дефолтами формы (пустой батч).
func newNickView() *nickView {
	return &nickView{
		Count:    nickgen.DefaultCount,
		Level:    nickgen.LevelBalanced,
		Styles:   nickgen.StyleNames(),
		Themes:   nickgen.Themes(),
		Cultures: nickgen.Cultures(),
	}
}

// formData — данные формы создания/редактирования.
type formData struct {
	GroupID      string
	Action       string
	SubmitLabel  string
	Types        []string
	ID           string
	Title        string
	Type         string
	Username     string
	Host         string
	Tags         string
	Notes        string
	RotationDays string
	Secret       string
	GenEntropy   float64 // оценка энтропии сгенерированного секрета (бит); 0 — не показывать
}
