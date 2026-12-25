import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "./index.css";
import App from "./App.tsx";
import { AuthGate } from "./components/AuthGate";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <AuthGate>
      <App />
    </AuthGate>
  </StrictMode>,
);

if (import.meta.env.DEV && import.meta.env.VITE_A11Y_AUDIT === "true") {
  void import("./qaAccessibility").then((module) =>
    module.observeAccessibility(),
  );
}
