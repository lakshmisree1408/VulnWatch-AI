import type { Reference } from "../platformApi";
import { safeExternalUrl } from "../platformApi";
export function ReferenceLinks({ references }: { references: Reference[] }) {
  return (
    <ul className="reference-list">
      {references.map((source, index) => {
        const url = safeExternalUrl(source.url);
        return url ? (
          <li key={index}>
            <a href={url} target="_blank" rel="noreferrer">
              {source.title} ↗
            </a>
            {source.vendor_advisory && " · NVD-tagged vendor advisory"}
          </li>
        ) : null;
      })}
    </ul>
  );
}
