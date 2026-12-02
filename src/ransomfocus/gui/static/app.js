const COLORES = { malicioso: "#d7263d", incierto: "#f4a71d", benigno: "#2a9d8f" };

const el = (id) => document.getElementById(id);
let cy = null;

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
    li.onclick = () => enfocar(it.id);
    ul.appendChild(li);
  }
}

function pintarDetalle(d) {
  const box = el("detalle");
  box.classList.remove("oculto");
  const badge = `<span class="badge" style="background:${COLORES[d.clase]}">${d.clase}</span>`;
  box.innerHTML = `<h4>${d.label} ${badge}</h4>
    <div><span class="campo">categoría:</span> ${d.categoria}</div>
    ${d.comportamientos ? `<div><span class="campo">comportamientos:</span> ${d.comportamientos}</div>` : ""}
    <div><span class="campo">motivo:</span> ${d.motivo || "—"}</div>
    <div><span class="campo">bloques:</span> ${d.bloques} · <span class="campo">instr:</span> ${d.instr}</div>`;
}

function enfocar(id) {
  if (!cy) return;
  const n = cy.getElementById(id);
  if (n.empty()) return;
  cy.animate({ center: { eles: n }, zoom: 1.4 }, { duration: 300 });
  n.flashClass("sel", 800);
  pintarDetalle(n.data());
}

function render(elements) {
  cy = cytoscape({
    container: el("cy"),
    elements,
    style: [
      { selector: "node", style: {
        "background-color": (n) => COLORES[n.data("clase")] || "#999",
        "width": (n) => 14 + Math.min(40, (n.data("bloques") || 1) * 1.1),
        "height": (n) => 14 + Math.min(40, (n.data("bloques") || 1) * 1.1),
        "label": "data(label)", "font-size": 7, "color": "#223",
        "text-valign": "bottom", "text-margin-y": 2,
        "min-zoomed-font-size": 6,
      }},
      { selector: "node[?es_semilla]", style: {
        "border-width": 3, "border-color": "#7a0010",
      }},
      { selector: "edge", style: {
        "width": 1.3, "line-color": (e) => COLORES[e.data("clase")] || "#bbb",
        "target-arrow-color": (e) => COLORES[e.data("clase")] || "#bbb",
        "target-arrow-shape": "triangle", "arrow-scale": 0.7,
        "curve-style": "bezier", "opacity": 0.55,
      }},
      { selector: ".sel", style: { "border-width": 5, "border-color": "#111" } },
    ],
    layout: { name: "cose", animate: false, nodeRepulsion: 6000, idealEdgeLength: 60 },
  });
  cy.on("tap", "node", (ev) => pintarDetalle(ev.target.data()));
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
  if (!r.ok) { alert("Error al analizar"); return; }
  const data = await r.json();
  pintarMetricas(data.metricas);
  pintarRevision(data.revision);
  el("detalle").classList.add("oculto");
  render(data.elements);
}

el("k").oninput = () => (el("kval").textContent = el("k").value);
el("run").onclick = analizar;

cargarMuestras().then(() => { if (el("sample").value) analizar(); });
