const COLORES = { malicioso: "#d7263d", incierto: "#f4a71d", benigno: "#2a9d8f" };

const el = (id) => document.getElementById(id);
let cy = null;

let NODOS = {};
let HIJOS = {};
let PADRES = {};
let RAICES = [];
let MOSTRAR_RAIZ = new Set();
let EXPANDIDOS = new Set();

const ETIQUETAS_METRICAS = {
  total: "Funciones totales",
  conservadas: "A revisar (F_red)",
  ruido: "Ruido eliminado",
  semillas: "Semillas",
  rr: "Reducción (RR)",
  nrr_real: "NRR real",
  rfr: "Cobertura relev. (RFR)",
  rfl: "Pérdida relev. (RFL)",
  cobertura_comportamiento: "Cobertura comport.",
  bloques_conservados: "Bloques conservados",
  fragmentacion_grafo: "Fragmentación grafo",
};
const DESTACADAS = new Set(["rr", "rfr"]);

async function cargarMuestras() {
  const r = await fetch("/api/samples");
  const { samples } = await r.json();
  const sel = el("sample");
  sel.innerHTML = "";
  for (const s of samples) {
    const o = document.createElement("option");
    o.value = o.textContent = s;
    sel.appendChild(o);
  }
}

function pintarMetricas(m) {
  const cont = el("metricas");
  cont.innerHTML = "";
  for (const [k, etiqueta] of Object.entries(ETIQUETAS_METRICAS)) {
    if (!(k in m)) continue;
    let v = m[k];
    if (v === null || v === undefined) v = "n/d";
    const row = document.createElement("div");
    row.className = "m-row" + (DESTACADAS.has(k) ? " destacado" : "");
    row.style.display = "contents";
    row.innerHTML = `<div class="m-label">${etiqueta}</div><div class="m-val">${v}</div>`;
    cont.appendChild(row);
  }
}

function pintarRevision(items) {
  const ul = el("revision");
  ul.innerHTML = "";
  for (const it of items) {
    const li = document.createElement("li");
    li.style.borderLeftColor = COLORES[it.clase];
    const comp = it.comportamientos.length ? it.comportamientos.join(", ") : it.motivo;
    li.innerHTML = `<div class="nom">${it.nombre}${it.es_semilla ? " ●" : ""}</div>
                    <div class="comp">${comp}</div>`;
    li.onclick = () => verCodigo(it.id);
    ul.appendChild(li);
  }
}

function pintarDetalle(d) {
  const box = el("detalle");
  box.classList.remove("oculto");
  const badge = `<span class="badge" style="background:${COLORES[d.clase]}">${d.clase}</span>`;
  const nh = (HIJOS[d.id] || []).length;
  const sufijo = nh
    ? `<div class="campo">llama a ${nh} función(es) — clic en el nodo para desplegar</div>`
    : `<div class="campo">no llama a otras funciones del subgrafo (hoja)</div>`;
  box.innerHTML = `<h4>${d.label} ${badge}</h4>
    <div><span class="campo">categoría:</span> ${d.categoria}</div>
    ${d.comportamientos ? `<div><span class="campo">comportamientos:</span> ${d.comportamientos}</div>` : ""}
    <div><span class="campo">motivo:</span> ${d.motivo || "—"}</div>
    <div><span class="campo">bloques:</span> ${d.bloques} · <span class="campo">instr:</span> ${d.instr}</div>
    ${sufijo}
    <button class="vercodigo" id="btn-codigo">Ver código (análisis) ⟩</button>`;
  el("btn-codigo").onclick = () => verCodigo(d.id);
}

function indexar(elements, raices, entry) {
  NODOS = {};
  HIJOS = {};
  PADRES = {};
  for (const e of elements) {
    if (e.data.source === undefined) {
      NODOS[e.data.id] = e.data;
      HIJOS[e.data.id] = HIJOS[e.data.id] || [];
      PADRES[e.data.id] = PADRES[e.data.id] || [];
    }
  }
  for (const e of elements) {
    if (e.data.source !== undefined) {
      const { source, target } = e.data;
      if (NODOS[source] && NODOS[target]) {
        HIJOS[source].push(target);
        PADRES[target].push(source);
      }
    }
  }

  RAICES = (raices || []).filter((id) => NODOS[id]);
  if (!RAICES.length) {
    RAICES = Object.keys(NODOS).filter((id) => !PADRES[id].length);
  }
  if (!RAICES.length) RAICES = Object.keys(NODOS).slice(0, 1);
}

function calcularVisibles() {
  const vis = new Set(MOSTRAR_RAIZ);
  let cambio = true;
  while (cambio) {
    cambio = false;
    for (const n of Array.from(vis)) {
      if (!EXPANDIDOS.has(n)) continue;
      for (const h of HIJOS[n]) {
        if (!vis.has(h)) { vis.add(h); cambio = true; }
      }
    }
  }
  return vis;
}

function etiquetaNodo(id) {
  const base = NODOS[id].label;
  const nh = HIJOS[id].length;
  if (!nh) return base;
  return base + (EXPANDIDOS.has(id) ? "  ▾" : "  ▸");
}

function sincronizar(centrarEn) {
  const vis = calcularVisibles();

  const nodos = [];
  for (const id of vis) {
    const d = Object.assign({}, NODOS[id]);
    d.display = etiquetaNodo(id);
    d.expandible = HIJOS[id].length > 0;
    d.expandido = EXPANDIDOS.has(id);
    nodos.push({ data: d });
  }
  const aristas = [];
  for (const id of vis) {
    if (!EXPANDIDOS.has(id)) continue;
    for (const h of HIJOS[id]) {
      if (vis.has(h)) {
        const ca = NODOS[id].clase, cb = NODOS[h].clase;
        const sev = { benigno: 1, incierto: 2, malicioso: 3 };
        const clase = sev[ca] >= sev[cb] ? ca : cb;
        aristas.push({ data: { id: id + "->" + h, source: id, target: h, clase } });
      }
    }
  }

  cy.elements().remove();
  cy.add(nodos.concat(aristas));
  cy.layout({
    name: "breadthfirst",
    directed: true,
    roots: Array.from(MOSTRAR_RAIZ).filter((r) => vis.has(r)),
    spacingFactor: 1.15,
    padding: 30,
    animate: false,
  }).run();

  if (centrarEn && cy.getElementById(centrarEn).nonempty()) {
    const n = cy.getElementById(centrarEn);
    cy.animate({ center: { eles: n }, zoom: Math.min(1.3, cy.zoom()) },
               { duration: 250 });
    n.flashClass("sel", 700);
  } else {
    cy.fit(undefined, 40);
  }
}

function alternar(id) {
  if (!HIJOS[id] || !HIJOS[id].length) return;
  if (EXPANDIDOS.has(id)) EXPANDIDOS.delete(id);
  else EXPANDIDOS.add(id);
  sincronizar(id);
}

function revelarYenfocar(id) {
  if (!NODOS[id]) return;
  const pila = [id];
  const vistos = new Set();
  while (pila.length) {
    const n = pila.pop();
    if (vistos.has(n)) continue;
    vistos.add(n);
    const ps = PADRES[n];
    if (!ps.length) {
      MOSTRAR_RAIZ.add(n);
    } else {
      for (const p of ps) { EXPANDIDOS.add(p); pila.push(p); }
    }
  }
  sincronizar(id);
  pintarDetalle(NODOS[id]);
}

function crearCy() {
  cy = cytoscape({
    container: el("cy"),
    style: [
      { selector: "node", style: {
        "background-color": (n) => COLORES[n.data("clase")] || "#999",
        "width": (n) => 16 + Math.min(44, (n.data("bloques") || 1) * 1.1),
        "height": (n) => 16 + Math.min(44, (n.data("bloques") || 1) * 1.1),
        "label": "data(display)", "font-size": 9, "color": "#1d2733",
        "text-valign": "bottom", "text-margin-y": 3,
        "text-background-color": "#ffffff", "text-background-opacity": 0.75,
        "text-background-padding": 2, "min-zoomed-font-size": 7,
      }},
      { selector: "node[?es_semilla]", style: {
        "border-width": 3, "border-color": "#7a0010",
      }},
      { selector: "node[?expandible][!expandido]", style: {
        "border-width": 3, "border-color": "#334", "border-style": "double",
      }},
      { selector: "edge", style: {
        "width": 1.6, "line-color": (e) => COLORES[e.data("clase")] || "#bbb",
        "target-arrow-color": (e) => COLORES[e.data("clase")] || "#bbb",
        "target-arrow-shape": "triangle", "arrow-scale": 0.8,
        "curve-style": "bezier", "opacity": 0.65,
      }},
      { selector: ".sel", style: { "border-width": 5, "border-color": "#111" } },
    ],
    wheelSensitivity: 0.25,
  });
  cy.on("tap", "node", (ev) => {
    const id = ev.target.id();
    pintarDetalle(NODOS[id]);
    alternar(id);
  });
}

function expandirTodo() {
  MOSTRAR_RAIZ = new Set(RAICES);
  for (const id of Object.keys(NODOS)) {
    if (HIJOS[id].length) EXPANDIDOS.add(id);
  }
  sincronizar();
}

function reiniciarVista() {

  MOSTRAR_RAIZ = new Set(RAICES.length ? [RAICES[0]] : []);
  EXPANDIDOS = new Set(MOSTRAR_RAIZ);
  sincronizar();
}

async function analizar() {
  const sample = el("sample").value;
  if (!sample) return;
  const k = el("k").value;
  const ruido = el("ruido").checked;
  const centralidad = el("centralidad").checked;
  el("run").textContent = "Analizando…";
  const r = await fetch(`/api/analyze?sample=${encodeURIComponent(sample)}&k=${k}&ruido=${ruido}&centralidad=${centralidad}`);
  el("run").textContent = "Analizar";
  if (!r.ok) {
    let msg = "Error al analizar";
    try { msg = (await r.json()).error || msg; } catch (e) {}
    alert(msg);
    return;
  }
  const data = await r.json();

  pintarMetricas(data.metricas);
  pintarRevision(data.revision);
  el("detalle").classList.add("oculto");

  indexar(data.elements, data.raices, data.entry);
  if (!cy) crearCy();
  reiniciarVista();

  codigoActual = null;
  codigoHist = [];
  const raiz = RAICES[0] || data.entry;
  if (raiz) verCodigo(raiz, true, true);
}

function buscar(texto) {
  const q = (texto || "").trim().toLowerCase();
  if (!q) return;

  const match = Object.keys(NODOS).find((id) => {
    const n = NODOS[id];
    return id.toLowerCase().includes(q) || (n.label || "").toLowerCase().includes(q);
  });
  if (match) revelarYenfocar(match);
}

function exportarPNG() {
  if (!cy) return;
  const png = cy.png({ full: true, scale: 2, bg: "#ffffff" });
  const a = document.createElement("a");
  const nombre = (el("sample").value || "grafo") + ".png";
  a.href = png; a.download = nombre;
  a.click();
}

let cyc = null;
let dagreListo = false;
let codigoActual = null;
let codigoHist = [];

function asegurarDagre() {
  if (dagreListo) return true;
  try {
    if (window.cytoscapeDagre) { cytoscape.use(window.cytoscapeDagre); dagreListo = true; }
  } catch (e) {  }
  return dagreListo;
}

let htmlLabelListo = false;
function asegurarHtmlLabel() {
  if (htmlLabelListo) return true;
  try {
    if (window.cytoscapeNodeHtmlLabel) { window.cytoscapeNodeHtmlLabel(cytoscape); htmlLabelListo = true; }
  } catch (e) {  }
  return htmlLabelListo;
}

function esc(s) {
  return (s || "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function lineasBloque(b) {
  return b.instr.map((ins) => {
    const raw = ins.t || "";
    const sp = raw.indexOf(" ");
    let mn = raw, ops = "";
    if (sp > 0) { mn = raw.slice(0, sp); ops = raw.slice(sp + 1); }
    return { mn: mn.toLowerCase(), ops, call: ins.call || null, comp: ins.comportamiento || null };
  });
}

function htmlBloque(b) {
  const short = (b.id || "").replace(/^0x/, "");
  const lineas = lineasBloque(b);
  let cuerpo = "";
  let maxLen = ("loc_" + short + ":").length;
  for (const l of lineas) {
    const base = l.mn + (l.ops ? " " + l.ops : "");
    let cmt = "", extra = 0;
    if (l.comp) { cmt = `<span class="cmt">  ; ⟵ ${esc(l.comp)}</span>`; extra = l.comp.length + 7; }
    else if (l.call) { cmt = `<span class="cmt2">  ; ${esc(l.call)}</span>`; extra = l.call.length + 4; }
    maxLen = Math.max(maxLen, base.length + extra);
    cuerpo += `<div class="idaln${l.comp ? " sem" : ""}">` +
              `<span class="mn">${esc(l.mn)}</span>` +
              (l.ops ? ` <span class="op">${esc(l.ops)}</span>` : "") +
              cmt + `</div>`;
  }
  const cls = b.clase || "benigno";
  const html = `<div class="idablk cls-${cls}">` +
               `<div class="idablk-h">loc_${esc(short)}:</div>${cuerpo}</div>`;
  const w = Math.max(150, Math.min(720, Math.round(maxLen * 7.3) + 26));
  const h = (lineas.length + 1) * 16 + 16;
  return { html, w, h };
}

function colorFlujo(tipo) {
  const t = (tipo || "").toUpperCase();
  if (t.includes("CONDITIONAL")) return "#2a9d8f";
  if (t.includes("FALL")) return "#d7263d";
  return "#2b6cb0";
}

function textoBloque(b) {
  return b.instr.map((ins) => {
    let s = (ins.a || "").replace(/^0x/, "") + "  " + (ins.t || "");
    if (ins.comportamiento) s += "   ; ⟵ " + ins.comportamiento;
    return s;
  }).join("\n") || "(sin instrucciones)";
}

function bloqueTieneComp(b) {
  return b.instr.some((i) => i.comportamiento);
}

function renderCFG(d) {
  const cont = el("cfg");
  if (cyc) { cyc.destroy(); cyc = null; }
  if (!d.disponible || !d.bloques.length) {
    cont.innerHTML = `<div class="aviso">Esta extracción no incluye desensamblado.<br>
      Vuelve a extraer la muestra con la versión nueva
      (<code>rf extract</code> o <code>scripts\\build_controlado.ps1</code>) para ver el código.</div>`;
    return;
  }
  cont.innerHTML = "";
  const ids = new Set(d.bloques.map((b) => b.id));
  const nodos = d.bloques.map((b) => {
    const hb = htmlBloque(b);
    return { data: { id: b.id, texto: textoBloque(b), html: hb.html,
                     w: hb.w, h: hb.h, clase: b.clase || "benigno" } };
  });
  const aristas = [];
  for (const b of d.bloques) {
    for (const fl of (b.flows || [])) {
      if (!ids.has(fl.to)) continue;
      aristas.push({ data: { id: b.id + ">" + fl.to, source: b.id, target: fl.to } });
    }
  }
  asegurarHtmlLabel();
  cyc = cytoscape({
    container: cont,
    elements: nodos.concat(aristas),
    style: [

      { selector: "edge", style: {
        "width": 1.6, "line-color": "#64748b", "target-arrow-color": "#64748b",
        "target-arrow-shape": "triangle", "arrow-scale": 1,
        "curve-style": "taxi", "taxi-direction": "downward",
        "taxi-turn": 18, "taxi-turn-min-distance": 5,
      }},
    ],
    wheelSensitivity: 0.25,
  });

  if (typeof cyc.nodeHtmlLabel === "function") {

    cyc.style().selector("node").style({
      "shape": "rectangle", "width": "data(w)", "height": "data(h)",
      "background-opacity": 0, "border-width": 0, "label": "",
    }).update();
    cyc.nodeHtmlLabel([{
      query: "node", halign: "center", valign: "center",
      halignBox: "center", valignBox: "center",
      tpl: (data) => data.html,
    }]);
  } else {

    cyc.style().selector("node").style({
      "shape": "rectangle", "background-color": "#ffffff", "border-width": 2,
      "border-color": (n) => COLORES[n.data("clase")] || "#6b7a88",
      "label": "data(texto)", "text-wrap": "wrap", "text-max-width": 640,
      "text-valign": "center", "text-halign": "center", "text-justification": "left",
      "font-family": "Consolas, monospace", "font-size": 11, "color": "#1d2733",
      "padding": "6px", "width": "label", "height": "label",
    }).update();
  }

  const usarDagre = asegurarDagre();
  cyc.layout(usarDagre
    ? { name: "dagre", rankDir: "TB", nodeSep: 45, rankSep: 60, edgeSep: 20 }
    : { name: "breadthfirst", directed: true, spacingFactor: 1.1, padding: 20 }
  ).run();

  cyc.fit(undefined, 30);
}

function itemRef(x) {
  const li = document.createElement("li");
  li.style.borderLeftColor = COLORES[x.clase] || "#ccc";
  li.textContent = x.nombre;
  li.onclick = () => verCodigo(x.id);
  return li;
}

function pintarLlamadas(ll) {
  const a = el("callees"), p = el("callers");
  a.innerHTML = ""; p.innerHTML = "";
  if (!ll.a.length) a.innerHTML = "<li class='vacio'>—</li>";
  for (const x of ll.a) a.appendChild(itemRef(x));
  if (!ll.por.length) p.innerHTML = "<li class='vacio'>—</li>";
  for (const x of ll.por) p.appendChild(itemRef(x));
}

function pintarMetaCodigo(d) {
  const comp = d.comportamientos && d.comportamientos.length ? d.comportamientos.join(", ") : "—";
  el("codigo-meta").innerHTML =
    `<span class="badge" style="background:${COLORES[d.clase]}">${d.clase}</span>` +
    `<div><span class="campo">comportamientos:</span> ${comp}</div>` +
    `<div><span class="campo">motivo:</span> ${d.motivo || "—"}</div>`;
}

function cerrarCodigo() {
  el("codigo").classList.add("oculto");
  if (cyc) { cyc.destroy(); cyc = null; }
  codigoActual = null;
  codigoHist = [];
}

function volverCodigo() {
  if (!codigoHist.length) return;
  const prev = codigoHist.pop();
  verCodigo(prev, false);
}

async function verCodigo(id, registrar = true, auto = false) {
  const sample = el("sample").value;
  if (!sample || !id) return;
  const k = el("k").value;
  const centralidad = el("centralidad").checked;
  const r = await fetch(
    `/api/funcion?sample=${encodeURIComponent(sample)}&id=${encodeURIComponent(id)}&k=${k}&centralidad=${centralidad}`);
  if (!r.ok) {
    if (auto) return;
    let msg = "No se pudo cargar el código";
    try { msg = (await r.json()).error || msg; } catch (e) {}
    alert(msg);
    return;
  }
  const d = await r.json();
  if (!d.disponible && auto) return;
  if (registrar && codigoActual && codigoActual !== id) codigoHist.push(codigoActual);
  codigoActual = id;
  el("codigo").classList.remove("oculto");
  el("codigo-titulo").textContent = d.nombre + "  ·  " + d.id;
  el("codigo-volver").style.display = codigoHist.length ? "" : "none";
  pintarMetaCodigo(d);
  pintarLlamadas(d.llamadas);
  renderCFG(d);
}

el("codigo-cerrar").onclick = cerrarCodigo;
el("codigo-volver").onclick = volverCodigo;
document.addEventListener("keydown", (ev) => {
  if (ev.key === "Escape" && !el("codigo").classList.contains("oculto")) cerrarCodigo();
});

el("k").oninput = () => (el("kval").textContent = el("k").value);
el("run").onclick = analizar;
el("reset").onclick = reiniciarVista;
el("expandir").onclick = expandirTodo;
el("exportar").onclick = exportarPNG;
el("buscar").addEventListener("keydown", (ev) => {
  if (ev.key === "Enter") buscar(ev.target.value);
});

cargarMuestras().then(() => { if (el("sample").value) analizar(); });
