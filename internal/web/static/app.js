"use strict";
// Live-обновления чата Foxhole — крошечный self-hosted vanilla-JS, встроен через go:embed,
// отдаётся с /app.js. Прогрессивное улучшение: без JS чат работает на meta-refresh + POST-формах
// (см. <noscript> в шаблонах); этот скрипт лишь убирает перезагрузки.
//
// Инварианты безопасности:
//  - Запросы идут только на свой origin (CSP connect-src 'self'); внешних обращений нет.
//  - Поллинг /chat/events пассивен: сервер НЕ продлевает по нему idle-lock. Когда сессия
//    заблокируется по простою, ответ 401 уводит на страницу входа (даже при открытой вкладке).
//  - Тела сообщений экранирует сервер (html/template); клиент лишь вставляет готовые фрагменты.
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
