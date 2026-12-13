// Мини-окно из трея. Логика подключения — та же, что в большом окне: команды connect/disconnect в Rust.
const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;
const $ = (id) => document.getElementById(id);
function miniTheme() {
  const name = localStorage.getItem("rxvpn.design");
  document.documentElement.dataset.theme = ["aurora","light","amoled"].includes(name)?name:"alpine";
}
miniTheme();
addEventListener("storage", miniTheme);
document.querySelector(".m-brand").onmousedown = e => { if (!e.button) invoke("drag_mini"); };
$("m-pin").onmouseenter = () => { $("m-pin").title = t("Закрепить мини-окно"); };
$("m-pin").onclick = async () => {
  const pinned = $("m-pin").getAttribute("aria-pressed") !== "true";
  await invoke("pin_mini", { pinned });
  $("m-pin").setAttribute("aria-pressed", String(pinned));
  $("m-pin").textContent = pinned ? "◆" : "◇";
};

let V = null;          // состояние из Rust (View)
let busy = false;      // ждём ответа на «Подключить / Отключить»
let connecting = false; // именно подключаемся (для GIF-лавины)
let connectionError = "";
let connectStage = "";
let connSince = null;
let generation = null;
let liveStats = null;

const isOn = () => !!V && (V.connected || V.zapret_active);

function fmtSpeed(n) {
  const u = [t("Б/с"), t("КБ/с"), t("МБ/с"), t("ГБ/с")];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return (i ? n.toFixed(1) : Math.round(n)) + " " + u[i];
}

function renderSpeed() {
  const stats = V?.connected ? liveStats : null;
  $("m-down").textContent = fmtSpeed(stats?.down_speed ?? 0);
  $("m-up").textContent = fmtSpeed(stats?.up_speed ?? 0);
}

function clock(ms) {
  const s = Math.max(0, Math.floor(ms / 1000)), p = (x) => String(x).padStart(2, "0");
  return `${p(Math.floor(s / 3600))}:${p(Math.floor(s / 60) % 60)}:${p(s % 60)}`;
}

// GIF с лавиной — только пока подключаемся; каждый раз с первого кадра.
let gifShown = false;
document.addEventListener("visibilitychange",renderAvalanche);
matchMedia("(prefers-reduced-motion: reduce)").addEventListener("change",renderAvalanche);
function renderAvalanche() {
  const want = !document.hidden && busy && connecting && !matchMedia("(prefers-reduced-motion: reduce)").matches;
  document.querySelector(".m-hero").classList.toggle("connecting", want);
  if (want === gifShown) return;
  gifShown = want;
  const img = document.querySelector(".m-hero .k2-anim");
  if (want) { img.removeAttribute("src"); img.src = "img/avalanche-k2.gif"; }
  else setTimeout(() => { if (!gifShown) img.removeAttribute("src"); }, 400);
}

function render() {
  if (!V) return;
  if (V.lang) i18n.set(V.lang);
  const on = isOn() && !busy;
  if (on && !connSince) connSince = Date.now();
  if (!isOn()) connSince = null;
  const b = $("btn-connect");
  b.classList.toggle("on", on);
  b.classList.toggle("busy", busy);
  b.setAttribute("aria-label", isOn() ? t("Отключить") : t("Подключить"));
  renderAvalanche();
  $("m-tor").classList.toggle("hidden",!V.settings.tor_mode || V.settings.tor_mode==="off");
  $("m-tor").textContent=t("Tor недоступен");

  const st = $("m-state");
  st.classList.toggle("on", on);
  st.classList.toggle("busy", busy);
  st.textContent = busy ? (connecting ? t("Подключаюсь…") : t("Подождите…"))
    : V.zapret_active ? t("Zapret работает")
    : V.connected ? t("Подключено")
    : V.kill_on || V.proxy_blocked ? t("VPN упал")
    : V.paused ? t("Пауза")
    : t("Не подключено");

  const sel = V.servers.find((s) => s.id === V.selected);
  const name = V.settings.zapret && !V.vpn_rules_in_zapret ? t("Zapret · без VPN") : V.auto ? t("⚡ Авто") : sel ? sel.name : t("Сервер не выбран");
  $("m-name").textContent = V.connected && V.active_name ? V.active_name : name;
  $("m-meta").textContent = V.settings.zapret ? "" : sel && !V.auto ? sel.summary : "";

  const ping = V.connected ? liveStats?.ping : null;
  let sub;
  if (busy) sub = (connecting && connectStage) || t("Подождите немного");
  else if (V.connected || V.zapret_active) sub = (ping ? t("{ms} мс", { ms: ping }) + " · " : "") + clock(Date.now() - connSince);
  else if (V.kill_on) sub = t("Kill switch: интернет закрыт, пока VPN не вернётся");
  else if (V.proxy_blocked) sub = t("Системный прокси ждёт VPN. Переподключись или сними блокировку.");
  else if (V.paused) {
    sub = V.pause_until ? t("VPN включится сам в {time}", { time: hhmm(V.pause_until) }) : t("VPN выключен, пока не нажмёшь кнопку");
    if (V.pause_zapret) sub += t(" · zapret работает");
  }
  else sub = V.servers.length || V.settings.zapret ? t("Нажми кнопку, чтобы подключиться") : t("Добавь сервер в большом окне");
  $("m-sub").textContent = !V.kill_on && !V.proxy_blocked && connectionError || sub;
  $("m-sub").title = connectionError;
  $("m-sub").classList.toggle("pending", busy && connecting);
  $("m-speed").classList.toggle("idle", !V.connected);
  renderSpeed();
  $("m-pause").classList.toggle("hidden", !(V.connected && !busy && !V.settings.zapret && !V.zapret_testing));

  const mode = V.settings.zapret ? "zapret" : V.settings.tun ? "tun" : "proxy";
  if (modeWant === mode) {
    modeWant = null;
    clearTimeout(modeTimer);
  }
  for (const b of document.querySelectorAll("#m-mode button")) {
    b.classList.toggle("active", b.dataset.mode === (modeWant || mode));
    b.disabled = busy || modeWant !== null;
  }

  const tg = V.tg || {};
  $("m-tg-chk").checked = !!V.settings.tg_proxy;
  $("m-tg").classList.toggle("on", !!tg.running);
  $("m-tg-open").classList.toggle("hidden", !tg.running);
  const tm = $("m-tg-meta");
  tm.textContent = tg.running ? (tg.total ? t("работает · соединений {active}", { active: tg.active }) : t("включено · нажми «Подключить»"))
    : V.settings.tg_proxy ? t("включено, но не запустилось — см. лог")
    : t("выключено");
  tm.classList.toggle("on", !!tg.running && tg.total > 0);
}

// Режим: тем же путём, что меню трея (Rust сам сохранит и переподключит; нужны права — спросит большое окно).
let modeWant = null; // нажатый режим — подсвечен сразу, пока Rust переключает
let modeTimer;
for (const b of document.querySelectorAll("#m-mode button")) {
  b.onclick = async () => {
    if (busy || modeWant || !V || b.classList.contains("active")) return;
    modeWant = b.dataset.mode;
    render();
    modeTimer = setTimeout(() => { modeWant = null; render(); refresh(); }, 8000);
    try { await invoke("mini_mode", { mode: b.dataset.mode }); }
    catch { clearTimeout(modeTimer); modeWant = null; render(); }
    await refresh();
  };
}

// Telegram без VPN: как на главной — в первый раз сам открываем Telegram с «Подключить прокси».
let linked = false;
try { linked = localStorage.getItem("rxvpn.tg-linked") === "1"; } catch {}
async function tgOpen() {
  try {
    await invoke("tg_open");
    linked = true;
    try { localStorage.setItem("rxvpn.tg-linked", "1"); } catch {}
  } catch { invoke("show_main_window"); } // ссылку и подсказку покажет большое окно
}
$("m-tg-chk").onchange = async (e) => {
  const on = e.target.checked;
  if (!V) return;
  try { await invoke("tg_set", { on, cf: !!V.settings.tg_cf }); }
  catch { await refresh(); return invoke("show_main_window"); }
  await refresh();
  if (on && V.tg?.running && !linked) await tgOpen();
};
$("m-tg-open").onclick = () => tgOpen();
function hhmm(unix) {
  const d = new Date(unix * 1000), p = (x) => String(x).padStart(2, "0");
  return `${p(d.getHours())}:${p(d.getMinutes())}`;
}
$("m-pause").onclick = async () => {
  if (busy) return;
  try { await invoke("pause_vpn", { minutes: 15 }); } catch {}
  await refresh();
};

let viewRequest = 0;
let ready = false;
async function refresh() {
  const request = ++viewRequest;
  const previousStats = liveStats;
  let snapshot;
  try { snapshot = await invoke("get_mini_view"); } catch { return; }
  if (request !== viewRequest) return;
  const newConnection = snapshot.generation !== generation;
  if (newConnection) connSince = null;
  generation = snapshot.generation;
  V = snapshot.view;
  // Событие скорости могло прийти уже после запроса снимка.
  if (newConnection || !V.connected || liveStats === previousStats) liveStats = snapshot.stats;
  render();
  if (!ready) {
    ready = true;
    invoke("smoke_ready", { keys: Object.keys(V).length, welcome: false }).catch(() => {});
  }
}

$("btn-connect").onclick = async () => {
  if (busy || !V) return;
  if (!isOn() && V.settings.zapret && !V.settings.zapret_strategy) return invoke("mini_mode", { mode: "zapret" });
  if (!isOn() && !V.servers.length && !V.settings.zapret) return invoke("show_main_window");
  connecting = !isOn();
  ++viewRequest;
  connectionError = "";
  connectStage = "";
  busy = true;
  render();
  try {
    await invoke(isOn() ? "disconnect" : "connect");
  }
  catch (error) {
    if (String(error) === "NEED_ADMIN") invoke("show_main_window");
    else connectionError = String(error);
  }
  finally { await refresh(); busy = false; connecting = false; render(); }
};
$("m-open").onclick = () => invoke("show_main_window");
$("m-server").onclick = () => invoke("show_main_window");

listen("state-changed", () => { connectionError = ""; refresh(); });
listen("mini-shown", refresh);
listen("connect-stage", ({ payload }) => { if (connecting) { connectStage = payload; render(); } });
listen("stats", ({ payload }) => {
  if (!V?.connected || payload.generation !== generation) return;
  liveStats = payload;
  renderSpeed();
});
// Обычное событие браузера служит запасным сигналом для WebView.
document.addEventListener("visibilitychange", () => { if (!document.hidden) refresh(); });
setInterval(() => { if (V && connSince && !document.hidden) render(); }, 1000);
refresh();
