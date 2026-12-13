// Заглушка window.__TAURI__ для превью окна в браузере (dev/preview/serve.py).
// Состояние — из ?state=empty|off|on (по умолчанию off). В сборку не попадает.
(() => {
  const q = new URLSearchParams(location.search);
  const mode = q.get("state") || "off";
  const settings = window.__RX_SETTINGS;
  const srv = (id, name, summary, sub, group, mbps, stab) => ({
    id, name, summary, address: "203.0.113." + id.length, port: 443, sub_id: sub, group,
    stab: stab == null ? null : { pct: stab, weak: false, n: 40 }, mbps, hidden: null,
  });
  const servers = mode === "empty" ? [] : [
    srv("a1", "🇳🇱 Нидерланды", "VLESS · Reality · nl1.example.com", "s1", null, 184.2, 99),
    srv("a2", "🇩🇪 Германия", "VLESS · xHTTP · de.example.com", "s1", null, 96.4, 97),
    srv("a3", "🇫🇮 Финляндия", "Trojan · TLS · fi.example.com", "s1", null, 61.0, 88),
    srv("a4", "🇺🇸 США", "Hysteria2 · us.example.com", "s1", null, null, null),
    srv("b1", "Мой VPS", "VLESS · Reality · 198.51.100.7", null, "Свои", 240.5, 100),
  ];
  const on = mode === "on";
  const view = {
    connection_gen:1, servers, list_filter: { hide_dead: false, dedup: false }, lang: q.get("lang") || "ru",
    subscriptions: mode === "empty" ? [] : [{ id: "s1", name: "Мой VPN-сервис", url: "https://example.com/sub", nodes: 4, updated: 0, usage: { upload: 1e9, download: 21e9, total: 100e9, expire: Date.now() / 1000 + 86400 * 23 } }],
    settings, selected: mode === "empty" ? null : "a1", auto: false, connected: on, active_id: on ? "a1" : null,
    active_name: on ? "🇳🇱 Нидерланды" : null, tun_active: false, is_admin: false, testing: false, speed_all: false,
    lists: null, lists_busy: false, core_installed: mode !== "empty", core_dir: "C:\\rxvpn\\data\\core",
    data_dir: "C:\\rxvpn\\data", portable: true, admin_ok: true, zapret_active: false, zapret_name: null,
    zapret_testing: false,
    tg: { running: false, port: 1443, link: "", active: 0, total: 0, web: 0, cloudflare: 0, direct: 0, failed: 0, last_error: "" },
    doh: { running: false, label: "", queries: 0, cached: 0, failed: 0, last_error: "" },
    vps: q.get("vps") ? [{ id: "v1", name: "Мой VPS", host: "198.51.100.7", ssh_port: 22, port: 443, sni: "www.apple.com",
      xray_version: "26.10.21", os: "Ubuntu 24.04", arch: "amd64", host_key: "SHA256:abc", key_fp: "SHA256:def", password_off: true, node_id: "b1",
      friends: [{ id: "aaaaaaaaaa", name: "Саша", enabled: true, limit_gb: 50, expires: Math.floor(Date.now() / 1000) + 86400 * 23 },
                { id: "bbbbbbbbbb", name: "Дима", enabled: true, limit_gb: 10, expires: 0 }] }] : [], tor: null, wl_switched: false, health: [], hybrid_active: false, is_windows: true,
    // ?shield=tun|proxy|bad — строка «что защищено»; ?upd=1 — плашка обновления.
    shield: !on ? [] : ({
      tun: [{ level: "ok", text: "Всё через VPN", hint: "" }, { level: "ok", text: "Kill switch включён", hint: "" }, { level: "ok", text: "DNS через VPN", hint: "" }],
      bad: [{ level: "ok", text: "Всё через VPN", hint: "" }, { level: "bad", text: "Kill switch снят", hint: "" }, { level: "bad", text: "DNS идёт мимо VPN", hint: "" }],
    })[q.get("shield")] || [{ level: "warn", text: "Через VPN — только браузер", hint: "" }],
    // ?upd=1 — короткое «что нового», ?upd=long — длинное, как в настоящем манифесте (до 300 знаков).
    update: q.get("upd") ? { version: "0.18.0", notes: q.get("upd") === "long" ? "Серверы из подписок с маскировкой sudoku и header-custom теперь подключаются (после обновления нажми «Обновить подписки»). На главной кнопка «Обновления» — проверить новую версию сейчас; сам rxvpn проверяет её каждые 3 часа." : "Состояние защиты на главной, kill switch переживает падение rxvpn" } : null,
  };
  const handlers = {};
  let beforePreview;
  const services = [
    { key: "chatgpt", name: "ChatGPT", sites: ["openai.com", "chatgpt.com"] },
    { key: "gemini", name: "Gemini", sites: ["gemini.google.com", "full:accounts.google.com"] },
    { key: "youtube", name: "YouTube Premium", sites: ["youtube.com"] },
    { key: "netflix", name: "Netflix", sites: ["netflix.com"] },
  ];
  settings.site_servers ??= [];
  let stop = false, choices = [];
  let generation = 0;
  let stats = null;
  const log = [
    "[rxvpn] запуск 0.12.0",
    on ? "[rxvpn] подключено: 🇳🇱 Нидерланды (VLESS · Reality)" : "[rxvpn] отключено",
  ];
  const answers = {
    services_list: () => services,
    stop_service_scan: () => { stop = true; },
    scan_services: async ({ keys, progress, recommend }) => {
      stop = false;
      const selected = services.filter((s) => keys.includes(s.key));
      progress.onmessage({ type: "started", data: servers.length });
      for (const server of servers) {
        await new Promise((resolve) => setTimeout(resolve, 250));
        if (stop) return [true, null];
        progress.onmessage({ type: "result", data: { id: server.id,
          services: selected.map(({ key, name }) => ({ key, name, ok: key === "netflix" ? null : true })) } });
      }
      choices = selected.filter((s) => s.key !== "netflix").map(({ key, name, sites }, i) => ({
        key, elapsed_ms: 420 + i * 120, rule: { name, sites, server: i ? "a2" : "a1", sub: "s1", backup: "a3", backup_sub: "s1" },
      }));
      return [false, recommend ? { token: "preview", choices } : null];
    },
    apply_service_pick: ({ keys }) => {
      for (const { key, rule } of choices) if (keys.includes(key)) {
        settings.site_servers = settings.site_servers.filter((r) => r.name !== rule.name).concat(rule);
      }
      return view;
    },
    problem_report: ({detailed})=>detailed?"Preview · example.org · logs":"Preview · version only",
    get_view: () => view,
    preview_profile: ({profile})=>{
      beforePreview=view.settings;
      view.settings={...view.settings,...profile};
      return "preview";
    },
    finish_profile: ({keep})=>{
      if(!keep && beforePreview)view.settings=beforePreview;
      beforePreview=null;
      return view;
    },
    save_settings: ({settings})=>{view.settings=settings;return view;},
    toggle_favorite: ({id,sub})=>{
      view.favorites ??= [];
      const i=view.favorites.findIndex(([a,b])=>a===id&&b===sub);
      if(i<0)view.favorites.push([id,sub]);else view.favorites.splice(i,1);
      return view;
    },
    quality_history: ()=>Array.from({length:168},(_,i)=>{
      const h=Math.floor(Date.now()/3600000)-167+i;
      return {h,ok:18,fail:i%13===0?2:0,ms:18*(45+(i*31)%53),drops:i%19===0?1:0,last_drop:h*3600+5};
    }),
    set_sub_hours: ({id,hours})=>{view.sub_intervals??={};view.sub_intervals[id]=hours;},
    set_screen_privacy: ({enabled})=>{view.screen_privacy=enabled;},
    connection_report: ()=>({generation:view.connection_gen,tun:true,kill:true,https:true,
      ipv4:"192.0.2.4",ipv6:"2001:db8::4",routed:"192.0.2.4",
      dns:[{servers:[{ip:"192.0.2.5",country_code:"CZ",asn:"Example"}]},"ipleak.net"]}),
    get_mini_view: () => ({ view, generation, stats: view.connected && stats?.generation === generation ? stats : null }),
    get_log: () => log,
    take_startup_action: () => null,
    connect: () => new Promise((r) => setTimeout(() => { generation++; view.connected = true; view.active_id = view.selected; r(view); }, 4000)), // как настоящий: несколько секунд
    disconnect: () => { generation++; view.connected = false; view.paused = false; view.pause_until = null; return view; },
    pause_vpn: ({ minutes }) => { generation++; view.connected = false; view.paused = true; view.pause_until = minutes ? Math.floor(Date.now() / 1000) + minutes * 60 : null; return view; },
    vps_traffic: () => ({ by: { owner: [1e9, 9e9, false], aaaaaaaaaa: [2.1e9, 17.3e9, false], bbbbbbbbbb: [1.2e9, 9.6e9, true] } }),
    app_traffic: () => { const k = (Date.now() / 1000) % 1e4; return [["firefox.exe", 2.1e6, 48e6 + k * 9e4], ["Telegram.exe", 0.9e6, 12e6], ["steam.exe", 0.2e6, 3.4e6], ["svchost.exe", 0.1e6, 0.4e6]].map(([name, up, down]) => ({ name, up, down })); },
    // Мастер первого запуска (?state=empty → «Вставить из буфера»); ?wiz=dead — серверы не отвечают.
    read_clipboard: () => "vless://example",
    import_text: () => { view.servers = [srv("a1", "🇳🇱 Нидерланды", "VLESS · Reality · nl1.example.com", null, null, null, null), srv("a2", "🇩🇪 Германия", "VLESS · xHTTP · de.example.com", null, null, null, null)]; view.selected = "a1"; return { added: 2, updated: 0, errors: [] }; },
    download_core: () => new Promise((r) => setTimeout(() => { view.core_installed = true; r(view); }, 2000)),
    test_all: () => new Promise((r) => setTimeout(() => r(view.servers.map((s, i) => ({ id: s.id, ms: q.get("wiz") === "dead" ? null : 48 + i * 30 }))), 2000)),
    select_server: ({ id }) => { view.selected = id; view.active_name = view.servers.find((s) => s.id === id)?.name; return view; },
    feedback_options: () => ({ chat: false, form: false }),
    update_status: () => ({ configured: true, current: "0.21.0", version: null, notes: null }),
    update_check: () => ({ configured: true, current: "0.21.0", version: null, notes: null }),
  };
  window.__TAURI__ = {
    core: {
      Channel: class {},
      invoke: async (cmd, args) => {
        console.debug("invoke", cmd, args);
        const f = answers[cmd];
        if (f) return structuredClone(await f(args));
        return null;
      },
    },
    event: {
      listen: async (name, cb) => { (handlers[name] ||= []).push(cb); return () => {}; },
    },
  };
  // Run /?state=on&test=monitor with the preview server, without a live VPN.
  if (q.get("test") === "monitor") addEventListener("load", async ()=>{
    const byId=id=>document.getElementById(id);
    const dialog=()=>document.querySelector("dialog[open]");
    const delay=()=>new Promise(resolve=>setTimeout(resolve,80));
    const verify=(ok,step)=>{if(!ok)throw Error(step);};
    try {
      await delay();
      byId("network-home").click();
      await dialog().querySelector(".run-check").onclick();
      verify(dialog().textContent.includes("192.0.2.5") && dialog().textContent.includes("2001:db8::4"),"addresses");
      view.connection_gen++;
      for(const cb of handlers["state-changed"])cb({});
      await delay();
      verify(!dialog().textContent.includes("192.0.2.5"),"stale DNS");
      dialog().close();
      byId("btn-quality").click();
      await delay();
      verify(dialog().querySelectorAll(".latency-chart button").length===24,"day");
      dialog().querySelector(".monitor-period").lastElementChild.click();
      verify(dialog().querySelectorAll(".latency-chart button").length===28,"week");
      dialog().close();
      for(const [mode,expected] of [["custom",6],["off",0],["inherit",null]]){
        byId("btn-subscriptions").click();
        const d=dialog(),menu=d.querySelectorAll("select")[1];
        menu.value=mode;
        menu.onchange();
        if(mode==="custom")d.querySelector("input").value="6";
        await d.querySelector("button.run-check").onclick();
        verify(view.sub_intervals.s1===expected,mode);
      }
      await byId("privacy-toggle").onclick();
      verify(view.screen_privacy && dialog().id==="screen-privacy","cover");
      verify(getComputedStyle(byId("cur-name")).visibility==="hidden","server hidden");
      await byId("privacy-exit").onclick();
      verify(!dialog() && !view.screen_privacy,"restore");
      document.body.textContent="PASS: diagnostics / stale DNS / 24h / 7d / schedules / privacy";
    }catch(e){
      dialog()?.close();
      document.body.textContent="FAIL: "+e.message;
    }
  });
  // /?test=controls — only preview commands. No real settings, clipboard or messages.
  if(q.get("test")==="controls")addEventListener("load",async()=>{
    const wait=(n=65)=>new Promise(resolve=>setTimeout(resolve,n));
    const byId=id=>document.getElementById(id);
    const open=()=>document.querySelector("dialog[open]");
    const errors=[];
    let passed=0;
    const check=(test,step)=>{if(test)passed++;else errors.push(step);};
    addEventListener("error",event=>errors.push(event.message));
    addEventListener("unhandledrejection",event=>errors.push(String(event.reason)));
    Object.assign(answers,{
      phone_routing:()=>({qr:null}),net_now:()=>({online:true,wifi:null}),list_processes:()=>[],
      problem_report_copy:({shown})=>{check(shown===byId("report-text").textContent,"copy mismatch");},
      problem_report_save:({shown})=>{check(shown===byId("report-text").textContent,"save mismatch");},
      speed_test:()=>{throw Error("HTTP 429");},
      check_ip:()=>({connected:true,tun:true,vpn:null,v6:{verdict:"no_ipv6"}}),
      check_dns:()=>({leak:{servers:[]},verdict:{level:"warn",text:"DNS unavailable"},how:"example",service:"test"}),
      feedback_send:()=>{throw Error("unexpected send");}
    });
    try {
      await wait(350);
      for(const tab of document.querySelectorAll("#tabs [data-page]")){
        tab.click();await wait();
        check(document.querySelector(".page.active")?.dataset.page===tab.dataset.page,tab.dataset.page);
      }
      const paths={help:"help",filters:"filter",sites:"sites",pick:"pick",sitesrv:"sitesrv",apps:"apps",rules:"rules",net:"net",wl:"wl","hyb-sites":"hyb",doh:"doh",diag:"diag",ip:"checks",speed:"checks",phone:"phone",report:"report",settings:"settings","vps-new":"vps","apps-traffic":"apps-traffic"};
      for(const [id,target] of Object.entries(paths)){
        const control=byId("btn-"+id);
        const page=control.closest("section.page");
        if(page)document.querySelector('#tabs [data-page="'+page.dataset.page+'"]')?.click();
        control.click();await wait();
        check(open()?.id==="dlg-"+target,id+"="+(open()?.id||"none"));
        if(id==="speed")check(byId("st-meta").textContent.includes("429"),"rate limit");
        if(id==="report"){
          check(byId("report-text").textContent==="Preview · version only","brief");
          byId("btn-report-copy").click();
          byId("report-full").click();await wait();
          check(byId("report-text").textContent.includes("example.org"),"details");
          byId("btn-report-save").click();
          byId("btn-report-close").click();await wait();
          control.click();await wait();
          check(!byId("report-full").checked&&!byId("report-text").textContent.includes("example.org"),"reset");
        }
        for(const d of document.querySelectorAll("dialog[open]")) d.close();
        await wait();
      }
      for(const row of document.querySelectorAll(".wn-row")){
        const [page,button]=row.dataset.go.split(":");
        check(!!document.querySelector('#tabs [data-page="'+page+'"]')&&(!button||!!byId(button)),row.dataset.go);
      }
      document.querySelector('#tabs [data-page="home"]').click();
      const toggle=byId("btn-connect");
      toggle.click();await wait(4250);
      check(view.connected,"connect");
      toggle.click();await wait(250);
      check(!view.connected,"disconnect");
    } catch(e){errors.push(String(e));}
    for(const d of document.querySelectorAll("dialog[open]")) d.close();
    document.body.textContent=passed+" OK | "+(errors.join(" / ")||"PASS");
  });
  // Regression test: run serve.py and open /?test=profiles (default Russian UI).
  // Exercise the same controls and Tauri events as users, never call profiles() directly.
  if (q.get("test") === "profiles") addEventListener("load", async () => {
    const dialog = () => document.querySelector("dialog[open]");
    const button = text => [...dialog().querySelectorAll("button")].find(b => b.textContent.startsWith(text));
    const check = (ok, step) => { if (!ok) throw Error(step); };
    const wait = async (fn, step, timeout = 2000) => {
      const end = Date.now() + timeout;
      while (!fn()) {
        check(Date.now() < end, step);
        await new Promise(resolve => setTimeout(resolve, 50));
      }
    };
    const choose = async (keep) => {
      const label = keep ? "Оставить" : "Вернуть сейчас";
      await wait(() => dialog() && button(label), label);
      button(label).click();
      await wait(() => !dialog(), "close");
    };
    const tray = key => {
      check(handlers["profile-select"]?.length === 1, "tray listener");
      handlers["profile-select"][0]({payload:key});
    };
    try {
      await wait(() => document.getElementById("profiles").onclick && document.getElementById("connect-caption").textContent, "startup");
      document.getElementById("profiles").click();
      check(dialog() && button("Игры"), "sidebar");
      button("Игры").click();
      await choose(true);
      check(view.settings.tun && view.settings.auto_priority === "latency", "keep games");
      tray("video");
      await wait(() => dialog() && button("Оставить"), "tray preview");
      check(!view.settings.tun && view.settings.auto_priority === "speed", "video");
      await choose(false);
      check(view.settings.auto_priority === "latency", "undo");
      dispatchEvent(new KeyboardEvent("keydown", {ctrlKey:true, key:"k", code:"KeyK"}));
      button("Профили").click();
      check(button("Работа"), "Ctrl+K");
      button("Работа").click();
      await wait(() => dialog() && button("Оставить"), "preview work");
      await wait(() => !dialog(), "timeout", 23000);
      check(view.settings.auto_priority === "latency", "rollback");
      document.querySelector('[data-go="home:profiles"]').click();
      button("Запомнить текущий режим").click();
      for (const [key, tun, route, priority] of [
        ["global", true, "global", "auto"],
        ["work", false, "bypassru", "auto"],
        ["games", true, "bypassru", "latency"],
        ["video", false, "global", "speed"],
        ["custom", true, "bypassru", "latency"],
      ]) {
        tray(key);
        await choose(true);
        const s = view.settings;
        check(s.tun === tun && s.route === route && s.auto_priority === priority, key);
      }
      document.body.textContent = "PASS: sidebar / keep / tray / undo / Ctrl+K / 20s rollback / custom / all tray presets";
    } catch (e) {
      dialog()?.close();
      document.body.textContent = "FAIL: " + e.message;
    }
  });
  // Живой график скорости для состояния «on».
  if (on) {
    let t = 0;
    setInterval(() => {
      t++;
      const down = Math.round(2.5e6 + Math.sin(t / 3) * 1.4e6 + Math.random() * 6e5);
      stats = { generation, up_speed: Math.round(down / 9), down_speed: down, up_total: 31e6 + t * 3e5, down_total: 412e6 + t * down, ping: 42 };
      for (const cb of handlers.stats || []) cb({ payload: stats });
    }, 1000);
  }
})();
