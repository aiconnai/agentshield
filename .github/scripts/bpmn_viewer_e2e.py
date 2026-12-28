"""Run with Playwright Chromium installed: python .github/scripts/bpmn_viewer_e2e.py desktop|mobile."""

import argparse
import threading
import xml.etree.ElementTree as ET
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from playwright.sync_api import Page, expect, sync_playwright

DOCS = Path(__file__).resolve().parents[2] / "docs"
VIEWPORTS = {"desktop": [(1440, 900)], "mobile": [(390, 844), (320, 568), (844, 390)]}


def model():
    root = ET.parse(DOCS / "architecture/agentshield-v1.2.4-processes.bpmn")
    shapes = {
        plane.attrib["bpmnElement"]: sorted(
            shape.attrib["bpmnElement"] for shape in plane.findall("{*}BPMNShape")
        )
        for plane in root.findall(".//{*}BPMNPlane")
    }
    edges = {
        plane.attrib["bpmnElement"]: sorted(
            edge.attrib["bpmnElement"] for edge in plane.findall("{*}BPMNEdge")
        )
        for plane in root.findall(".//{*}BPMNPlane")
    }
    links = {key: {} for key in shapes}
    for process in root.findall(".//{*}process") + root.findall(".//{*}subProcess"):
        flows = sorted(flow.attrib["id"] for flow in process.findall("{*}sequenceFlow"))
        assert flows == edges[process.attrib["id"]], process.attrib["id"]
        for node in process:
            if node.tag.endswith("}callActivity"):
                target = node.attrib["calledElement"].split(":")[-1]
            elif node.tag.endswith("}subProcess"):
                target = node.attrib["id"]
            else:
                continue
            assert target in shapes, target
            links[process.attrib["id"]][node.attrib["id"]] = target
    assert len(shapes) == 31
    assert sum(map(len, links.values())) == 36
    assert sum(map(len, edges.values())) == 561
    return shapes, links, edges


def touch_gestures(page: Page, stage, viewport):
    session = page.context.new_cdp_session(page)
    box = stage.bounding_box()
    x, y = box["x"] + box["width"] / 2, box["y"] + box["height"] / 2

    def touch(event, *offsets):
        session.send("Input.dispatchTouchEvent", {
            "type": "touch" + event,
            "touchPoints": [{"x": x + dx, "y": y + dy} for dx, dy in offsets],
        })

    # Space the moves across frames and decelerate before lifting. A one-frame
    # fling can make Chromium consume the next tap to stop momentum.
    def frame():
        page.evaluate("() => new Promise(resolve => requestAnimationFrame(resolve))")

    initial = page.locator("#zoom-actual").inner_text()
    touch("Start", (-25, 0), (25, 0))
    for radius in (40, 55, 65, 69, 70):
        frame()
        touch("Move", (-radius, 0), (radius, 0))
    touch("End")
    expect(page.locator("#zoom-actual")).not_to_have_text(initial)
    assert int(page.locator("#zoom-actual").inner_text()[:-1]) > int(initial[:-1])
    before = viewport.get_attribute("transform")
    touch("Start", (0, 0))
    for dx in (15, 30, 45, 51, 54, 55):
        frame()
        touch("Move", (dx, round(dx * 20 / 55)))
    frame()
    touch("End")
    expect(viewport).not_to_have_attribute("transform", before)
    frame()


def check_retry(page, url):
    for resource in ("**/*.bpmn", "**/bpmn-viewer.production.min.js"):
        page.route(resource, lambda route: route.abort(), times=1)
        page.goto("about:blank")
        page.goto(url + "#bpmn")
        page.click("#open-diagrams")
        expect(page.locator("#diagrams p")).to_contain_text("Unable to open")
        page.click("#close-diagrams")
        page.click("#open-diagrams")
        expect(page.locator("#diagram-picker")).to_have_value("P_CLI")
        expect(page.locator("#diagram-picker option")).to_have_count(31)
        page.click("#close-diagrams")


def check_history(page, stage, picker, shortcuts, mobile):
    # Exercise the last shortcut so focus and horizontal scroll must both return.
    shortcuts.last.focus()
    offset = shortcuts.last.evaluate("el => el.parentElement.scrollLeft")
    page.keyboard.press("Enter")
    expect(picker).to_have_value("P_Wrap")
    expect(stage).to_be_focused()
    expect(page.locator("#diagram-name")).to_have_text(
        picker.locator("option:checked").inner_text().split(" · ", 1)[1]
    )
    page.locator("#diagram-back").press("Enter")
    expect(shortcuts.last).to_be_focused()
    expect(picker).to_have_value("P_CLI")
    assert abs(shortcuts.last.evaluate("el => el.parentElement.scrollLeft") - offset) < 2

    # Compare model coordinates, not just the rounded percentage in the toolbar.
    page.click("#zoom-actual")
    stage.press("ArrowRight")
    stage.press("ArrowDown")
    measure = """() => {
        const svg = document.querySelector('#diagram-canvas .viewport');
        const m = svg.transform.baseVal.getItem(0).matrix;
        const box = svg.ownerSVGElement.getBoundingClientRect();
        return [m.a, (box.width/2-m.e)/m.a, (box.height/2-m.f)/m.a];
    }"""
    original = page.evaluate(measure)
    assert abs(original[0] - 1) < .005, original

    def preserved():
        page.wait_for_function("""expected => {
            const actual = (""" + measure + """)();
            return Math.abs(actual[0] - expected[0]) < .005 && Math.abs(actual[1]-expected[1]) < 2
                && Math.abs(actual[2]-expected[2]) < 2;
        }""", arg=original)

    size = page.viewport_size
    page.set_viewport_size(dict(width=size["height"], height=size["width"])
                           if mobile else dict(width=1200, height=850))
    preserved()
    page.keyboard.press("Escape")
    expect(page.locator("#open-diagrams")).to_be_focused()
    page.locator("#open-diagrams").press("Enter")
    expect(stage).to_be_visible()
    preserved()
    page.set_viewport_size(size)
    preserved()
    shortcuts.first.press("Enter")
    expect(picker).to_have_value("P_Consult")
    page.locator("#diagram-back").press("Enter")
    expect(picker).to_have_value("P_CLI")
    preserved()
    page.click("#zoom-fit")


def exercise(page: Page, url: str, mobile: bool):
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    shapes, links, edges = model()
    picker = page.locator("#diagram-picker")
    stage = page.locator("#diagram-canvas")
    viewport = stage.locator(".viewport")
    zoom = page.locator("#zoom-actual")
    shortcuts = page.locator("#diagrams nav button")

    def activate(selector):
        element = page.locator(selector)
        element.tap() if mobile else element.click()

    def rendered(process):
        # A changed select value alone does not mean the SVG has been replaced.
        expect(picker).to_have_value(process)
        expect(stage.locator(f'.djs-shape[data-element-id="{shapes[process][0]}"]')).to_be_visible()

    check_retry(page, url)
    page.goto(url)
    if mobile:
        activate(".menu-toggle")
    activate('nav a[href="#bpmn"]')
    activate("#open-diagrams")
    rendered("P_CLI")
    expect(picker.locator("option")).to_have_count(31)
    assert set(picker.locator("option").evaluate_all("opts => opts.map(o => o.value)")) == set(shapes)

    check_history(page, stage, picker, shortcuts, mobile)
    fitted = zoom.inner_text()
    activate("#zoom-actual")
    expect(zoom).to_have_text("100%")
    activate("#zoom-in")
    expect(zoom).to_have_text("150%")
    assert abs(viewport.evaluate("v => v.transform.baseVal.getItem(0).matrix.a") - 1.5) < 0.01
    activate("#zoom-out")
    expect(zoom).to_have_text("100%")
    if mobile and page.context.browser.browser_type.name == "chromium":
        touch_gestures(page, stage, viewport)
    elif not mobile:
        stage.hover()
        # Dispatch synchronously so an unchanged scale is meaningful.
        stage.dispatch_event("wheel", {"deltaX": 100, "deltaY": 0})
        expect(zoom).to_have_text("100%")
        page.mouse.wheel(0, -100)
        expect(zoom).to_have_text("115%")
        before = viewport.get_attribute("transform")
        page.mouse.down()
        page.mouse.move(640, 350, steps=5)
        page.mouse.up()
        expect(viewport).not_to_have_attribute("transform", before)
    activate("#zoom-fit")
    expect(zoom).to_have_text(fitted)

    # Follow nested calls on the SVG itself as well as the accessible shortcuts.
    for source, node in [("P_CLI", "CLI_Scan"), ("P_Scan", "Scan_Core"), ("P_Proxy", "Proxy_Message")]:
        if picker.input_value() != source:
            picker.select_option(source)
        rendered(source)
        activate(f'.djs-shape[data-element-id="{node}"] .djs-visual')
        rendered(links[source][node])
    activate("#diagram-back")
    rendered("P_Proxy")

    picker.select_option("P_CLI")
    rendered("P_CLI")
    activate("#zoom-in")
    previous = zoom.inner_text()
    activate("#diagrams nav button:first-child")
    rendered("P_Consult")
    activate("#diagram-back")
    rendered("P_CLI")
    expect(zoom).to_have_text(previous)

    for process, destinations in links.items():
        picker.select_option(process)
        rendered(process)
        # bpmn-js creates additional SVG shapes for external labels.
        actual = stage.locator(".djs-shape:not([data-element-id$=_label])").evaluate_all(
            "nodes => nodes.map(n => n.dataset.elementId).sort()"
        )
        assert actual == shapes[process], (process, set(actual) ^ set(shapes[process]))
        # The semantic flows, DI edges and visible SVG paths must match.
        paths = stage.locator(".djs-connection").evaluate_all("""connections =>
            connections.map(c => {
                const path = c.querySelector('.djs-visual > path');
                return path && path.getTotalLength() > 0 && path.getClientRects().length
                    ? c.dataset.elementId : 'empty:' + c.dataset.elementId;
            }).sort()""")
        assert paths == edges[process], (process, set(paths) ^ set(edges[process]))
        activate("#zoom-fit")
        assert stage.evaluate("""el => {
            const frame = el.getBoundingClientRect();
            const content = el.querySelector('.viewport').getBoundingClientRect();
            return content.width > 0 && content.height > 0 &&
                content.left >= frame.left - 1 && content.right <= frame.right + 1 &&
                content.top >= frame.top - 1 && content.bottom <= frame.bottom + 1;
        }"""), process
        expect(shortcuts).to_have_count(len(destinations))
        assert page.locator("#diagrams").evaluate(
            "d => d.scrollWidth <= d.clientWidth && d.scrollHeight <= d.clientHeight"
        ), process
        for index, (node, target) in enumerate(destinations.items()):
            print(f"{process} / {node} -> {target}", flush=True)
            expect(stage.locator(f'.linked[data-element-id="{node}"]')).to_be_visible()
            activate(f'.djs-shape[data-element-id="{node}"] .djs-visual')
            rendered(target)
            activate("#diagram-back")
            rendered(process)
            activate(f"#diagrams nav button:nth-child({index + 1})")
            rendered(target)
            activate("#diagram-back")
            rendered(process)

    if mobile:
        activate("#close-diagrams")
    else:
        page.keyboard.press("Escape")
    expect(page.locator("#diagrams")).to_be_hidden()
    assert not errors, errors


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("device", choices=VIEWPORTS)
    parser.add_argument("--browser", choices=["chromium", "webkit", "firefox"], default="chromium")
    args = parser.parse_args()
    device = args.device
    mobile = device == "mobile"
    handler = partial(SimpleHTTPRequestHandler, directory=str(DOCS))
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server, sync_playwright() as pw:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            browser = getattr(pw, args.browser).launch()
            for width, height in VIEWPORTS[device]:
                page = browser.new_page(
                    viewport={"width": width, "height": height},
                    has_touch=mobile, is_mobile=mobile, reduced_motion="reduce",
                )
                page.set_default_timeout(10000)
                exercise(page, f"http://127.0.0.1:{server.server_port}/", mobile)
                page.close()
                print(f"{width}x{height}: 31 diagrams, 561 edges, 36 SVG links and 36 shortcuts passed", flush=True)
            browser.close()
        finally:
            server.shutdown()


if __name__ == "__main__":
    main()
