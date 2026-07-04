"use strict";
// Клиентский self-hosted vanilla-JS Foxhole — встроен через go:embed, отдаётся с /app.js,
// подключается на всех авторизованных страницах (см. layout.html). Прогрессивное улучшение:
// без JS всё работает по-прежнему (meta-refresh + POST-формы у чата, ручной ввод/выделение
// в сейфе); этот скрипт лишь добавляет удобства.
//
// Инварианты безопасности:
//  - Запросы идут только на свой origin (CSP connect-src 'self'); внешних обращений нет.
//  - Поллинг /chat/events пассивен: сервер НЕ продлевает по нему idle-lock. Когда сессия
//    заблокируется по простою, ответ 401 уводит на страницу входа (даже при открытой вкладке).
//  - Тела сообщений экранирует сервер (html/template); клиент лишь вставляет готовые фрагменты.
//  - Генерация пароля использует crypto.getRandomValues (браузерный CSPRNG); секрет остаётся
//    в поле формы и не покидает клиент до явного сохранения владельцем.
//  - Копирование секрета кладёт его в системный буфер обмена клиента (осознанное послабление
//    свойства «ничего не оставлять на устройстве»); буфер автоочищается через CLIP_CLEAR_MS.

// --- Генерация пароля (crypto.getRandomValues, без обращения к серверу) ---
// Кнопка [data-genpw] генерирует пароль в поле, id которого указан в data-genpw.
(function () {
  var GEN_LEN = 20;
  // Печатаемый набор без пробела и без легко путаемых кавычек-бэкслеша — удобно вставлять.
  var CHARS =
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#$%&()*+,-./:;<=>?@[]^_{|}~";

  function generate(len) {
    if (!window.crypto || !window.crypto.getRandomValues) return "";
    var out = "";
    var n = CHARS.length;
    // Порог для rejection sampling: отбрасываем байты из «хвоста», кратность которого 256%n
    // сместила бы распределение (без modulo-bias).
    var limit = 256 - (256 % n);
    var buf = new Uint8Array(len * 2);
    while (out.length < len) {
      window.crypto.getRandomValues(buf);
      for (var i = 0; i < buf.length && out.length < len; i++) {
        if (buf[i] < limit) out += CHARS.charAt(buf[i] % n);
      }
    }
    return out;
  }

  // entropyBits — та же формула, что на сервере (pwgen): len*log2(|alphabet|).
  function entropyBits(len) {
    return Math.round(len * (Math.log(CHARS.length) / Math.LN2));
  }

  var buttons = document.querySelectorAll("[data-genpw]");
  for (var b = 0; b < buttons.length; b++) {
    (function (btn) {
      btn.addEventListener("click", function (ev) {
        var target = document.getElementById(btn.getAttribute("data-genpw"));
        if (!target) return;
        var pw = generate(GEN_LEN);
        // Нет браузерного CSPRNG — не мешаем серверному пути: даём кнопке (type=submit)
        // отправить форму на /vault/gen, где секрет сгенерирует сервер.
        if (!pw) return;
        // CSPRNG есть — генерируем локально и гасим submit (без раунд-трипа на сервер).
        if (ev && ev.preventDefault) ev.preventDefault();
        target.value = pw;
        // Показать сгенерированное (поле может быть type=password): переключаем на text.
        if (target.type === "password") target.type = "text";
        target.focus();
        // Оценка энтропии в тот же элемент, что заполняет серверный путь.
        var noteId = btn.getAttribute("data-entropy");
        var note = noteId && document.getElementById(noteId);
        if (note) {
          note.textContent =
            "оценка стойкости сгенерированного секрета: ≈ " + entropyBits(GEN_LEN) + " бит";
          note.removeAttribute("hidden");
        }
      });
    })(buttons[b]);
  }
})();

// --- Копирование в буфер обмена с автоочисткой ---
// Кнопка [data-copy] копирует значение поля (id в data-copy) либо текст из data-copy-text.
(function () {
  var CLIP_CLEAR_MS = 25000; // через сколько затирать буфер (анти-форензик)
  var clearTimer = null;

  function scheduleClear(secret) {
    if (clearTimer) clearTimeout(clearTimer);
    if (!navigator.clipboard || !navigator.clipboard.writeText) return;
    clearTimer = setTimeout(function () {
      // Затираем безусловно (чтение буфера требует отдельного разрешения и может спросить
      // пользователя). Если владелец скопировал что-то другое за это время — оно тоже сотрётся;
      // это осознанный компромисс в пользу неоставления секрета в буфере.
      navigator.clipboard.writeText("").catch(function () {});
      clearTimer = null;
    }, CLIP_CLEAR_MS);
  }

  function flash(btn, text) {
    var prev = btn.getAttribute("data-label") || btn.textContent;
    if (!btn.getAttribute("data-label")) btn.setAttribute("data-label", prev);
    btn.textContent = text;
    setTimeout(function () {
      btn.textContent = btn.getAttribute("data-label");
    }, 1500);
  }

  function fallbackCopy(text) {
    // execCommand — на случай, если clipboard API недоступен (не secure context и т.п.).
    var ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    var ok = false;
    try {
      ok = document.execCommand("copy");
    } catch (e) {
      ok = false;
    }
    document.body.removeChild(ta);
    return ok;
  }

  var buttons = document.querySelectorAll("[data-copy], [data-copy-text]");
  for (var b = 0; b < buttons.length; b++) {
    (function (btn) {
      btn.addEventListener("click", function () {
        var text = btn.hasAttribute("data-copy-text")
          ? btn.getAttribute("data-copy-text")
          : (document.getElementById(btn.getAttribute("data-copy")) || {}).value;
        if (text == null || text === "") return;
        var done = function () {
          flash(btn, "скопировано ✓");
          scheduleClear(text);
        };
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(text).then(done, function () {
            if (fallbackCopy(text)) flash(btn, "скопировано ✓");
          });
        } else if (fallbackCopy(text)) {
          flash(btn, "скопировано ✓");
        }
      });
    })(buttons[b]);
  }
})();

// --- Live-обновления чата ---
(function () {
  var chat = document.querySelector(".chat");
  if (!chat) return;
  var account = chat.getAttribute("data-account") || "";
  if (!account) return; // учётка не подключена — обновлять нечего

  var thread = document.getElementById("thread");
  var kind = thread ? thread.getAttribute("data-kind") : "";
  var peer = thread ? thread.getAttribute("data-peer") || "" : "";
  var room = thread ? thread.getAttribute("data-room") || "" : "";

  // known — ID уже показанных сообщений (дедуп при перекрытии); lastId — курсор для запросов.
  var known = new Set();
  var lastId = "";
  if (thread) {
    thread.querySelectorAll(".msg[data-id]").forEach(function (el) {
      var id = el.getAttribute("data-id");
      if (id) {
        known.add(id);
        lastId = id;
      }
    });
  }

  function nearBottom() {
    return window.innerHeight + window.scrollY >= document.body.offsetHeight - 80;
  }
  function scrollBottom() {
    window.scrollTo(0, document.body.scrollHeight);
  }

  // appendMessages добавляет новые сообщения (готовые HTML-фрагменты), пропуская уже известные
  // по data-id. Держит скролл у низа, если пользователь и так был внизу (не дёргает при чтении).
  function appendMessages(list) {
    if (!thread || !list || !list.length) return;
    var stick = nearBottom();
    var added = false;
    var tmp = document.createElement("div");
    for (var i = 0; i < list.length; i++) {
      tmp.innerHTML = String(list[i]).trim();
      var el = tmp.firstElementChild;
      if (!el) continue;
      var id = el.getAttribute("data-id");
      if (id && known.has(id)) continue;
      var empty = thread.querySelector(".thread-empty");
      if (empty) empty.remove();
      thread.appendChild(el);
      if (id) {
        known.add(id);
        lastId = id;
      }
      added = true;
    }
    if (added && stick) scrollBottom();
  }

  function attrSel(name, val) {
    return "li[" + name + '="' + String(val).replace(/["\\]/g, "\\$&") + '"]';
  }

  function updateBadge(li, unread) {
    if (!li) return;
    var badge = li.querySelector(".tag.warn");
    if (unread > 0) {
      if (!badge) {
        badge = document.createElement("span");
        badge.className = "tag warn";
        var a = li.querySelector("a");
        if (a && a.nextSibling) li.insertBefore(badge, a.nextSibling);
        else li.appendChild(badge);
      }
      badge.textContent = String(unread);
    } else if (badge) {
      badge.remove();
    }
  }

  // applyMeta обновляет сайдбар: счётчики непрочитанного по диалогам/комнатам и presence-точки.
  function applyMeta(data) {
    if (data.convs)
      data.convs.forEach(function (c) {
        updateBadge(document.querySelector(attrSel("data-conv", c.id)), c.unread);
      });
    if (data.rooms)
      data.rooms.forEach(function (r) {
        updateBadge(document.querySelector(attrSel("data-room", r.id)), r.unread);
      });
    if (data.presence)
      data.presence.forEach(function (p) {
        var li = document.querySelector(attrSel("data-contact", p.jid));
        if (!li) return;
        var dot = li.querySelector(".dot");
        if (dot) dot.classList.toggle("on", !!p.online);
      });
  }

  function eventsURL() {
    var p = new URLSearchParams();
    p.set("account", account);
    if (kind === "room") p.set("room", room);
    else if (peer) p.set("peer", peer);
    if (lastId) p.set("after", lastId);
    return "/chat/events?" + p.toString();
  }

  var polling = false;
  function poll() {
    if (polling || document.hidden) return; // фоновая вкладка не шлёт запросов (Tor-трафик, батарея)
    polling = true;
    fetch(eventsURL(), {
      headers: { "X-Requested-With": "fetch", Accept: "application/json" },
      credentials: "same-origin",
    })
      .then(function (resp) {
        if (resp.status === 401) {
          stop();
          location.href = "/"; // сессия заблокирована по простою — на вход
          return null;
        }
        return resp.ok ? resp.json() : null;
      })
      .then(function (data) {
        if (data) {
          appendMessages(data.messages);
          applyMeta(data);
        }
      })
      .catch(function () {
        /* сеть моргнула — повторим на следующем тике */
      })
      .finally(function () {
        polling = false;
      });
  }

  var timer = null;
  function stop() {
    if (timer) {
      clearInterval(timer);
      timer = null;
    }
  }

  // Отправка через fetch — без перезагрузки: поле сохраняет фокус, введённый текст не теряется,
  // скролл прижимается к низу. Ответ — те же фрагменты после курсора, что и у поллинга (включая
  // наше исходящее), дедуп по data-id исключает дубль. При сетевой ошибке — фолбэк на обычную
  // отправку формы (no-JS путь), текст не теряется.
  var form = document.querySelector("form.compose");
  if (form && thread) {
    form.addEventListener("submit", function (ev) {
      ev.preventDefault();
      var input = form.querySelector('input[name="body"]');
      if (input && !input.value.trim()) return;
      var body = new URLSearchParams();
      new FormData(form).forEach(function (v, k) {
        body.append(k, v);
      });
      body.set("after", lastId);
      var btn = form.querySelector("button");
      if (btn) btn.disabled = true;
      fetch(form.action, {
        method: "POST",
        headers: { "X-Requested-With": "fetch", Accept: "application/json" },
        body: body,
        credentials: "same-origin",
      })
        .then(function (resp) {
          if (resp.status === 401) {
            location.href = "/";
            return null;
          }
          if (!resp.ok) throw new Error("send failed");
          return resp.json();
        })
        .then(function (data) {
          if (data) {
            appendMessages(data.messages);
            applyMeta(data);
            if (input) {
              input.value = "";
              input.focus();
            }
            scrollBottom();
          }
          if (btn) btn.disabled = false;
        })
        .catch(function () {
          if (btn) btn.disabled = false;
          form.submit(); // фолбэк: обычная отправка (текст сохранён в поле)
        });
    });
  }

  if (thread) scrollBottom(); // при загрузке показываем последние сообщения
  timer = setInterval(poll, 4000); // интервал компромисс под Tor-латентность
})();
