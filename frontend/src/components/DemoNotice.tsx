export function DemoNotice(){
 if(import.meta.env.VITE_DEMO_MODE!=='true')return null;
 return <aside className="demo-notice" aria-label="Demonstration dataset">ISOLATED DEMONSTRATION · Cached public CVEs and hypothetical inventory. Deterministic analysis; no live source synchronization or LLM generation.</aside>;
}
