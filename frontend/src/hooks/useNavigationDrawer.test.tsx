import { useCallback, useRef, useState } from "react";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { useNavigationDrawer } from "./useNavigationDrawer";
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});
function Harness() {
  const [open, setOpen] = useState(false);
  const drawer = useRef<HTMLElement | null>(null),
    trigger = useRef<HTMLButtonElement | null>(null);
  const close = useCallback(() => setOpen(false), []);
  useNavigationDrawer(open, close, drawer, trigger);
  return (
    <>
      <button ref={trigger} onClick={() => setOpen(true)}>
        Open
      </button>
      {open && (
        <aside ref={drawer}>
          <button>First</button>
          <button onClick={close}>Last</button>
        </aside>
      )}
    </>
  );
}
it("contains keyboard focus, closes on Escape and restores trigger/body scrolling", () => {
  vi.stubGlobal("matchMedia", () => ({
    matches: true,
    addEventListener: vi.fn(),
    removeEventListener: vi.fn(),
  }));
  render(<Harness />);
  const trigger = screen.getByRole("button", { name: "Open" });
  fireEvent.click(trigger);
  const first = screen.getByRole("button", { name: "First" }),
    last = screen.getByRole("button", { name: "Last" });
  expect(document.activeElement).toBe(first);
  expect(document.body.style.overflow).toBe("hidden");
  first.focus();
  fireEvent.keyDown(document, { key: "Tab", shiftKey: true });
  expect(document.activeElement).toBe(last);
  fireEvent.keyDown(document, { key: "Tab" });
  expect(document.activeElement).toBe(first);
  fireEvent.keyDown(document, { key: "Escape" });
  expect(screen.queryByText("Last")).toBeNull();
  expect(document.activeElement).toBe(trigger);
  expect(document.body.style.overflow).not.toBe("hidden");
});
