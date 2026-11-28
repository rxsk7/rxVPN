// Мини-окно из трея. Логика подключения — та же, что в большом окне: команды connect/disconnect в Rust.
const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;
const $ = (id) => document.getElementById(id);

let V = null;          // состояние из Rust (View)
let busy = false;      // ждём ответа на «Подключить / Отключить»
let connecting = false; // именно подключаемся (для GIF-лавины)
let connectionError = "";
let connectStage = "";
let connSince = null;
let ping = null;

const isOn = () => !!V && (V.connected || V.zapret_active);

function fmtSpeed(n) {
  const u = [t("Б/с"), t("КБ/с"), t("МБ/с"), t("ГБ/с")];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return (i ? n.toFixed(1) : Math.round(n)) + " " + u[i];
}
function clock(ms) {
  const s = Math.max(0, Math.floor(ms / 1000)), p = (x) => String(x).padStart(2, "0");
  return `${p(Math.floor(s / 3600))}:${p(Math.floor(s / 60) % 60)}:${p(s % 60)}`;
}

// GIF с лавиной — только пока подключаемся; каждый раз с первого кадра.
let gifShown = false;
function renderAvalanche() {
  const want = busy && connecting && !matchMedia("(prefers-reduced-motion: reduce)").matches;
  $("btn-connect").classList.toggle("connecting", want);
  if (want === gifShown) return;
  gifShown = want;
  const img = document.querySelector("#btn-connect .k2-anim");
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

  let sub;
  if (busy) sub = (connecting && connectStage) || t("Подождите немного");
  else if (V.connected || V.zapret_active) sub = (ping ? t("{ms} мс", { ms: ping }) + " · " : "") + clock(Date.now() - connSince);
  else if (V.kill_on) sub = t("Kill switch: интернет закрыт, пока VPN не вернётся");
  else if (V.proxy_blocked) sub = t("Системный прокси ждёт VPN. Переподключись или сними блокировку.");
  else if (V.paused) {
    sub = V.pause_until ? t("VPN включится сам в {time}", { time: hhmm(V.pause_until) }) : t("VPN выключен, пока не нажмёшь на гору");
    if (V.pause_zapret) sub += t(" · zapret работает");
  }
  else sub = V.servers.length || V.settings.zapret ? t("Нажми на гору, чтобы подключиться") : t("Добавь сервер в большом окне");
  $("m-sub").textContent = !V.kill_on && !V.proxy_blocked && connectionError || sub;
  $("m-sub").title = connectionError;
  $("m-sub").classList.toggle("pending", busy && connecting);
  $("m-speed").classList.toggle("idle", !V.connected);
  $("m-pause").classList.toggle("hidden", !(V.connected && !busy && !V.settings.zapret && !V.zapret_testing));

  const mode = V.settings.zapret ? "zapret" : V.settings.tun ? "tun" : "proxy";
  for (const b of document.querySelectorAll("#m-mode button")) {
    b.classList.toggle("active", b.dataset.mode === (modeWant || mode));
    b.disabled = busy;
  }
  if (modeWant === mode) modeWant = null;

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
for (const b of document.querySelectorAll("#m-mode button")) {
  b.onclick = async () => {
    if (busy || !V || b.classList.contains("active")) return;
    modeWant = b.dataset.mode;
    render();
    try { await invoke("mini_mode", { mode: b.dataset.mode }); }
    catch { modeWant = null; await refresh(); }
    setTimeout(() => { if (modeWant) { modeWant = null; refresh(); } }, 8000); // не дождались — показать как есть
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
  try { V = await invoke("tg_set", { on, cf: !!V.settings.tg_cf }); }
  catch { await refresh(); return invoke("show_main_window"); }
  render();
  if (on && V.tg && V.tg.running && !linked) await tgOpen();
};
$("m-tg-open").onclick = () => tgOpen();
function hhmm(unix) {
  const d = new Date(unix * 1000), p = (x) => String(x).padStart(2, "0");
  return `${p(d.getHours())}:${p(d.getMinutes())}`;
}
$("m-pause").onclick = async () => {
  if (busy) return;
  try { V = await invoke("pause_vpn", { minutes: 15 }); } catch { await refresh(); }
  render();
};

let viewRequest = 0;
async function refresh() {
  const request = ++viewRequest;
  let view;
  try { view = await invoke("get_view"); } catch { return; }
  if (request !== viewRequest) return;
  V = view;
  render();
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
    V = await invoke(isOn() ? "disconnect" : "connect");
    ++viewRequest;
  }
  catch (error) {
    if (String(error) === "NEED_ADMIN") invoke("show_main_window");
    else connectionError = String(error);
    refresh();
  }
  finally { busy = false; connecting = false; render(); }
};
$("m-open").onclick = () => invoke("show_main_window");
$("m-server").onclick = () => invoke("show_main_window");

listen("state-changed", () => { connectionError = ""; refresh(); });
listen("connect-stage", ({ payload }) => { if (connecting) { connectStage = payload; render(); } });
listen("stats", (e) => {
  const s = e.payload;
  $("m-down").textContent = fmtSpeed(s.down_speed || 0);
  $("m-up").textContent = fmtSpeed(s.up_speed || 0);
  ping = s.ping ?? null;
});
// Окно показали снова — свежее состояние (пока было скрыто, подключение могли поменять из трея).
document.addEventListener("visibilitychange", () => { if (!document.hidden) refresh(); });
setInterval(() => { if (V && connSince && !document.hidden) render(); }, 1000);
refresh().then(() => {
  if (V) invoke("smoke_ready", { keys: Object.keys(V).length, welcome: false }).catch(() => {});
});
