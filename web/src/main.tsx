import { createRoot } from "react-dom/client";
import "@fontsource-variable/ibm-plex-sans";
import App from "./App";
import "./styles/tokens.css";
import "./styles/base.css";
import "./styles/components.css";
import "./styles/screens/auth.css";
import "./styles/screens/queue.css";
import "./styles/screens/settings.css";
import "./styles/screens/logs.css";
import "./styles/screens/policies.css";
import "./styles/layout.css";

createRoot(document.getElementById("root")!).render(<App />);
