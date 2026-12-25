/** Opt-in, development-only DOM audit. Never imported into production builds. */
export async function observeAccessibility() {
  const axe = (await import("axe-core")).default;
  const output = document.createElement("output");
  output.hidden = true;
  output.id = "qa-accessibility-report";
  document.body.append(output);
  const root = document.getElementById("root");
  if (!root) return;
  let timer: ReturnType<typeof setTimeout> | undefined,
    busy = false;
  const observer = new MutationObserver(schedule);
  function observe() {
    observer.observe(root!, {
      childList: true,
      subtree: true,
      characterData: true,
    });
  }
  function schedule() {
    if (timer) clearTimeout(timer);
    timer = setTimeout(() => void audit(), 200);
  }
  async function audit() {
    if (busy) return;
    busy = true;
    observer.disconnect();
    try {
      const result = await axe.run(document, {
        runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21aa"] },
      });
      output.textContent = JSON.stringify({
        width: innerWidth,
        page: document.querySelector("h1")?.textContent ?? "loading",
        at: new Date().toISOString(),
        violations: result.violations.map((item) => ({
          id: item.id,
          impact: item.impact,
          help: item.help,
          targets: item.nodes.map((node) => node.target),
        })),
        incomplete: result.incomplete.map((item) => item.id),
        passes: result.passes.length,
      });
    } catch {
      output.textContent = JSON.stringify({
        error: "Accessibility audit failed",
      });
    } finally {
      busy = false;
      observe();
    }
  }
  window.addEventListener("resize", schedule);
  observe();
  schedule();
}
