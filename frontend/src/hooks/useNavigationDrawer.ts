import { useEffect } from "react";
import type { RefObject } from "react";
export function useNavigationDrawer(
  open: boolean,
  close: () => void,
  drawer: RefObject<HTMLElement | null>,
  trigger: RefObject<HTMLButtonElement | null>,
) {
  useEffect(() => {
    if (!open) return;
    const element = drawer.current;
    if (!element) return;
    const originalTrigger = trigger.current;
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    const controls = () =>
      Array.from(
        element.querySelectorAll<HTMLElement>(
          'a[href],button:not([disabled]),input:not([disabled]),[tabindex="0"]',
        ),
      ).filter(
        (node) =>
          getComputedStyle(node).display !== "none" &&
          getComputedStyle(node).visibility !== "hidden",
      );
    controls()[0]?.focus();
    function keydown(event: KeyboardEvent) {
      if (event.key === "Escape") {
        event.preventDefault();
        close();
        return;
      }
      if (event.key !== "Tab") return;
      const list = controls(),
        first = list[0],
        last = list.at(-1);
      if (!first) return;
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last?.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    }
    const media = window.matchMedia("(max-width:760px)");
    const resize = () => {
      if (!media.matches) close();
    };
    document.addEventListener("keydown", keydown);
    media.addEventListener("change", resize);
    return () => {
      document.body.style.overflow = previousOverflow;
      document.removeEventListener("keydown", keydown);
      media.removeEventListener("change", resize);
      originalTrigger?.focus();
    };
  }, [open, close, drawer, trigger]);
}
