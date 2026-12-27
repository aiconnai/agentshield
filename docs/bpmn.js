const launch = document.querySelector("#open-diagrams");
const dialog = document.querySelector("#diagrams");
const stage = dialog.querySelector("#diagram-canvas");
const picker = dialog.querySelector("select");
const back = dialog.querySelector("#diagram-back");
const related = dialog.querySelector("nav");
const status = dialog.querySelector("[role=status]");
const trail = [];
const diagrams = new Map();
const links = new Map();
let viewer, canvas, current, busy = false;

launch.hidden = false;
launch.onclick = async () => {
  dialog.showModal();
  if (busy || current) return;
  busy = true;
  status.textContent = "Loading diagrams…";
  try {
    const [, response] = await Promise.all([
      import("./vendor/bpmn-js/bpmn-viewer.production.min.js"),
      fetch(document.querySelector("#bpmn a[download]").href)
    ]);
    if (!response.ok) throw new Error(String(response.status));
    // Use one navigation history for both call activities and collapsed subprocesses.
    viewer = new window.BpmnJS({
      container: stage,
      additionalModules: [{
        drilldownBreadcrumbs: ["value", null],
        drilldownOverlayBehavior: ["value", null]
      }]
    });
    await viewer.importXML(await response.text());
    canvas = viewer.get("canvas");
    for (const diagram of viewer.getDefinitions().diagrams) {
      const id = diagram.plane.bpmnElement.id;
      diagrams.set(id, diagram);
      picker.add(new Option(diagrams.size + " · " + diagram.name, id));
    }
    await show(picker.value);
  } catch (error) {
    failed(error);
  }
};
dialog.querySelector("#close-diagrams").onclick = () => dialog.close();

function failed(error) {
  console.error(error);
  viewer?.destroy();
  picker.replaceChildren();
  related.replaceChildren();
  related.hidden = dialog.querySelector(".diagram-tools").hidden = true;
  current = canvas = viewer = null;
  diagrams.clear();
  trail.length = 0;
  busy = false;
  status.textContent = "Unable to open diagrams. Close and retry, or download the BPMN file.";
}

async function show(id, previousView) {
  busy = true;
  const diagram = diagrams.get(id);
  await viewer.open(diagram);
  current = id;
  picker.value = id;
  back.disabled = !trail.length;
  dialog.querySelector(".diagram-tools").hidden = false;
  related.replaceChildren();
  links.clear();
  for (const node of diagram.plane.bpmnElement.flowElements || []) {
    const target = node.calledElement?.split(":").pop() || node.id;
    if (!diagrams.has(target)) continue;
    canvas.addMarker(node.id, "linked");
    links.set(node.id, target);
    const button = document.createElement("button");
    button.textContent = "↳ " + node.name;
    button.lang = "pt-BR";
    button.onclick = () => navigate(target);
    related.append(button);
  }
  related.hidden = !links.size;
  related.scrollLeft = 0;
  status.textContent = "Drag to pan. Pinch or use + / − to zoom." +
    (links.size ? " Open a green block or use the shortcuts below." : "");
  busy = false;
  if (!dialog.open) return;
  canvas.resized();
  if (previousView) canvas.viewbox(previousView);
  else fit();
  updateZoom();
}

function navigate(id) {
  if (busy || current === id) return;
  trail.push({ id: current, view: canvas.viewbox() });
  show(id).catch(failed);
}
picker.onchange = () => navigate(picker.value);
back.onclick = () => {
  if (busy || !trail.length) return;
  const entry = trail.pop();
  show(entry.id, entry.view).catch(failed);
};

function updateZoom() {
  dialog.querySelector("#zoom-actual").textContent = Math.round(canvas.zoom() * 100) + "%";
}
function fit() {
  canvas.zoom("fit-viewport", "auto");
  zoom(.94);
}
function zoom(factor, center = "auto") {
  canvas.zoom(Math.min(5, Math.max(.01, canvas.zoom() * factor)), center);
  updateZoom();
}
dialog.querySelector("#zoom-fit").onclick = fit;
dialog.querySelector("#zoom-actual").onclick = () => zoom(1 / canvas.zoom());
dialog.querySelector("#zoom-in").onclick = () => zoom(1.5);
dialog.querySelector("#zoom-out").onclick = () => zoom(1 / 1.5);
new ResizeObserver(() => {
  if (dialog.open && current && !busy) {
    canvas.resized();
    fit();
  }
}).observe(dialog);

stage.onkeydown = event => {
  if (!current || busy || event.ctrlKey || event.metaKey) return;
  const directions = { ArrowLeft: [64, 0], ArrowRight: [-64, 0], ArrowUp: [0, 64], ArrowDown: [0, -64] };
  if (event.key === "+" || event.key === "=") zoom(1.5);
  else if (event.key === "-") zoom(1 / 1.5);
  else if (Object.hasOwn(directions, event.key)) {
    const [dx, dy] = directions[event.key];
    canvas.scroll({ dx, dy });
  } else return;
  event.preventDefault();
};

function localPoint(x, y) {
  const rect = stage.getBoundingClientRect();
  return { x: x - rect.left, y: y - rect.top };
}
stage.onwheel = event => {
  if (!current || busy) return;
  event.preventDefault();
  zoom(event.deltaY < 0 ? 1.15 : 1 / 1.15, localPoint(event.clientX, event.clientY));
};

// Keep taps distinct from drags, including when one finger leaves a pinch.
const pointers = new Map();
let tap;
stage.onpointerdown = event => {
  if (!current || busy || event.button !== 0 || event.target.closest("a")) return;
  stage.setPointerCapture(event.pointerId);
  pointers.set(event.pointerId, event);
  tap = pointers.size === 1 ? event : null;
};
function gesture() {
  const [a, b = a] = pointers.values();
  return {
    x: (a.clientX + b.clientX) / 2, y: (a.clientY + b.clientY) / 2,
    span: Math.hypot(a.clientX - b.clientX, a.clientY - b.clientY)
  };
}
stage.onpointermove = event => {
  if (!pointers.has(event.pointerId)) return;
  if (tap && Math.hypot(tap.clientX - event.clientX, tap.clientY - event.clientY) < 5) return;
  tap = null;
  const before = gesture();
  pointers.set(event.pointerId, event);
  const after = gesture();
  canvas.scroll({ dx: after.x - before.x, dy: after.y - before.y });
  if (before.span && after.span) zoom(after.span / before.span, localPoint(after.x, after.y));
};
stage.onpointerup = event => {
  if (!pointers.delete(event.pointerId) || !tap) return;
  const target = links.get(tap.target.closest("[data-element-id]")?.dataset.elementId);
  tap = null;
  if (target) navigate(target);
};
stage.onlostpointercapture = event => pointers.delete(event.pointerId);
