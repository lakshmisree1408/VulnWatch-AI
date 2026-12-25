import { useEffect, useState } from "react";

export type Resource<T> =
  | { status: "loading"; data?: never; error?: never }
  | { status: "success"; data: T; error?: never }
  | { status: "error"; data?: never; error: string };
export function useResource<T>(loader: (signal: AbortSignal) => Promise<T>) {
  const [entry, setEntry] = useState<{
    loader: typeof loader;
    result: Resource<T>;
  } | null>(null);
  useEffect(() => {
    const controller = new AbortController();
    void loader(controller.signal)
      .then((data) => {
        if (!controller.signal.aborted)
          setEntry({ loader, result: { status: "success", data } });
      })
      .catch((error: unknown) => {
        if (!controller.signal.aborted)
          setEntry({
            loader,
            result: {
              status: "error",
              error:
                error instanceof Error
                  ? error.message
                  : "Unable to load intelligence.",
            },
          });
      });
    return () => controller.abort();
  }, [loader]);
  // Derive loading from the request identity so stale responses never appear under new filters.
  const resource: Resource<T> =
    entry?.loader === loader ? entry.result : { status: "loading" };
  return resource;
}
