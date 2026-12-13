import { createRoot } from "react-dom/client";
import { ThemeProvider } from "next-themes";
import App from "./App.tsx";
import "./index.css";

// Light / dark / system. The class lands on <html> before first paint is
// possible to avoid only with a blocking script; next-themes injects one.
createRoot(document.getElementById("root")!).render(
  <ThemeProvider attribute="class" defaultTheme="system" enableSystem storageKey="sc-theme" disableTransitionOnChange>
    <App />
  </ThemeProvider>,
);
