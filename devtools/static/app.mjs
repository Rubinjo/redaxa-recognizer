import { segments } from "./spans.mjs";

const $ = id => document.getElementById(id);
const input = $("text");
const sources = [...$("sources").querySelectorAll("button")];
const example = `Mijn naam is Sophie de Vries en ik woon in Amsterdam.
Mail naar sophie@example.nl of bel 06-12345678.
Mijn BSN is 123456782 en mijn postcode is 1015 DV.
Rekeningnummer: NL91 ABNA 0417 1643 00.`;

let config;
let original = "";
let result = null;
let source = "all";
let selection = null;
let revision = 0;
let running = false;
let copyTimer;

function node(tag, className, text) {
  const element = document.createElement(tag);
  element.className = className;
  if (text !== undefined) element.textContent = text;
  return element;
}

function error(message = "") {
  $("error").textContent = message;
  $("error").hidden = !message;
}

function updateControls() {
  const length = Array.from(original).length;
  $("length").textContent = length.toLocaleString("en-US") + " characters";
  const tooLong = config && length > config.max_length;
  if (tooLong) error("Input exceeds the limit of " + config.max_length.toLocaleString("en-US") + " characters.");
  $("analyze").disabled = !config || running || !original.trim() || tooLong;
  $("analyze").querySelector("span").textContent = running ? "Analyzing…" : "Analyze text";
  $("clear").disabled = !length;
}

function updateOutput() {
  clearTimeout(copyTimer);
  $("copy").querySelector("span").textContent = "Copy";
  $("copy").disabled = !result;
  $("masked").classList.toggle("placeholder", !result);
  $("masked").textContent = result ? result.outputs[$("strategy").value] : "Masked text will appear here.";
}

function resetFilters() {
  source = "all";
  const types = [...new Set(result?.entities.map(e => e.label))].sort();
  $("labels").replaceChildren(new Option("All types", ""), ...types.map(t => new Option(t, t)));
  $("labels").disabled = !types.length;
  for (const button of sources) {
    const key = button.dataset.source;
    const count = result?.entities.filter(e => key === "all" || e.source === key).length ?? 0;
    button.querySelector("span").textContent = count;
    button.disabled = count === 0;
  }
}

function showResults() {
  const count = result?.entities.length ?? 0;
  $("count").textContent = count;
  $("duration").hidden = !result;
  if (result) $("duration").querySelector("span").textContent = result.elapsed_ms + " ms";
  resetFilters();
  renderFindings();
  updateOutput();
  updateControls();
}

function setText(value, editing = false) {
  revision++;
  // The textarea converts CRLF to LF. Preserve file bytes' original line endings until edited.
  original = value;
  if (!editing) input.value = value;
  error();
  if (result || !editing) {
    result = null;
    showResults();
  } else updateControls();
}

function scoreText(entity) {
  if (entity.confidence == null) return "—";
  if (entity.confidence >= 0.9995 && entity.confidence < 1) return ">99.9%";
  return (entity.confidence * 100).toFixed(1) + "%";
}

function entry(entity) {
  const row = node("button", "row");
  row.id = "entity-" + entity.id;
  row.setAttribute("aria-pressed", "false");
  const name = node("span", "name");
  name.append(node("span", "value", entity.value), node("span", "type", entity.label));
  const badge = node("span", "badge " + entity.source, entity.source === "model" ? "Model" : "Regex");
  const score = node("span", "score");
  if (entity.confidence != null) {
    const bar = document.createElement("progress");
    bar.value = entity.confidence;
    bar.setAttribute("aria-hidden", "true");
    score.title = String(entity.confidence);
    score.append(bar);
  } else score.title = "No confidence score";
  score.append(scoreText(entity));
  const detail = node("span", "details",
    "Range [" + entity.start + ", " + entity.end + ") · Original label " + entity.original_label +
    (entity.confidence == null ? "" : " · Score " + entity.confidence));
  detail.hidden = true;
  row.append(name, badge, score, detail);
  row.addEventListener("click", () => selectFinding(entity.id, false));
  return row;
}

const highlights = new Map();

function selectFinding(id, fromText) {
  function activate(key, active) {
    const row = $("entity-" + key);
    row.setAttribute("aria-pressed", String(active));
    row.querySelector(".details").hidden = !active;
    for (const mark of highlights.get(key)) {
      mark.classList.toggle("selected", active);
      mark.classList.toggle("model", (active ? result.entities[key].source : mark.dataset.source) === "model");
      mark.classList.toggle("regex", !mark.classList.contains("model"));
    }
  }
  if (selection !== null) activate(selection, false);
  selection = id;
  activate(id, true);
  const target = fromText ? $("entity-" + id) : highlights.get(id)[0];
  if (!fromText) $("entity-" + id).scrollIntoView({ block: "nearest" });
  target.scrollIntoView({ block: "nearest" });
}

function renderFindings() {
  selection = null;
  highlights.clear();
  const type = $("labels").value;
  const visible = (result?.entities ?? []).filter(e =>
    (source === "all" || e.source === source) && (!type || e.label === type));
  for (const button of sources) {
    button.setAttribute("aria-pressed", String(button.dataset.source === source));
  }
  const list = node("div", "");
  list.id = "list";
  for (const finding of visible) list.append(entry(finding));
  $("rows").replaceChildren(list);
  $("rows").hidden = !visible.length;
  $("rows").scrollTop = 0;
  $("empty").hidden = !!visible.length;
  $("empty").textContent = !result ? (running ? "Analyzing text…" : "Analyze text to see detected entities.")
    : result.entities.length ? "No entities match these filters." : "No entities detected.";
  const preview = $("highlighted");
  preview.classList.toggle("placeholder", !result);
  preview.replaceChildren();
  if (!result) {
    preview.textContent = "Detected spans will appear here.";
    return;
  }
  for (const part of segments(original, visible)) {
    if (!part.ids.length) {
      preview.append(part.text);
      continue;
    }
    const first = result.entities[part.ids[0]];
    const mark = node("mark", first.source, part.text);
    mark.dataset.source = first.source;
    mark.classList.toggle("overlap", part.ids.length > 1);
    mark.title = part.ids.map(id => {
      const e = result.entities[id];
      return [e.label, e.source, scoreText(e)].join(" · ");
    }).join("\n");
    if (part.ids.length > 1) mark.title += "\nClick again to cycle through overlaps.";
    for (const id of part.ids) {
      if (!highlights.has(id)) highlights.set(id, []);
      highlights.get(id).push(mark);
    }
    mark.addEventListener("click", () => {
      const next = (part.ids.indexOf(selection) + 1) % part.ids.length;
      selectFinding(part.ids[next], true);
    });
    preview.append(mark);
  }
}

async function analyze() {
  if ($("analyze").disabled) return;
  const request = ++revision;
  running = true;
  error();
  result = null;
  showResults();
  try {
    const response = await fetch("/inspector/analyze", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: original }),
    });
    if (!response.ok) throw new Error();
    const data = await response.json();
    if (request !== revision) return;
    data.entities.forEach((entity, id) => { entity.id = id; });
    result = data;
    $("status").textContent = data.entities.length + " entities detected.";
  } catch {
    if (request === revision) error("Analysis failed. Check the local service and try again.");
  } finally {
    running = false;
    showResults();
  }
}

input.addEventListener("input", () => setText(input.value, true));
input.addEventListener("keydown", event => {
  if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) {
    event.preventDefault();
    analyze();
  }
});
$("analyze").onclick = analyze;
$("clear").onclick = () => { setText(""); input.focus(); };
$("sample-button").onclick = () => { setText(example); input.focus(); };
$("open").onclick = () => $("file").click();
$("file").onchange = async event => {
  const file = event.target.files[0];
  event.target.value = "";
  if (!file) return;
  if (!config || file.size > 4 * config.max_length + 3) {
    error("Choose a smaller UTF-8 text or Markdown file.");
    return;
  }
  const request = ++revision;
  try {
    const text = new TextDecoder("utf-8", { fatal: true }).decode(await file.arrayBuffer());
    if (text.includes("\0")) throw new Error();
    if (request === revision) setText(text);
  } catch {
    if (request === revision) error("Could not read this file. Choose UTF-8 text or Markdown.");
  }
};
$("strategy").onchange = updateOutput;
$("labels").onchange = renderFindings;
for (const button of sources) {
  button.onclick = () => { source = button.dataset.source; renderFindings(); };
}
$("copy").onclick = async () => {
  if (!result) return;
  try {
    await navigator.clipboard.writeText($("masked").textContent);
    $("copy").querySelector("span").textContent = "Copied";
    clearTimeout(copyTimer);
    copyTimer = setTimeout(() => { $("copy").querySelector("span").textContent = "Copy"; }, 1600);
  } catch {
    error("Clipboard unavailable. Select the masked text and copy it manually.");
  }
};

setText(example);
try {
  const response = await fetch("/inspector/config");
  if (!response.ok) throw new Error();
  config = await response.json();
  $("engine").textContent = [config.model ? "GLiNER2" : "", config.rules ? config.rules +
    (config.rules === 1 ? " regex rule" : " regex rules") : ""].filter(Boolean).join("  ·  ");
  $("strategy").value = config.strategy;
  updateControls();
  if (revision === 1) analyze();
} catch {
  $("engine").textContent = "Offline";
  error("Could not connect to the inspector. Reload the page to retry.");
}
