import { StrictMode } from "react";
import { createRoot } from "react-dom/client";

import "../index.css";
import "./landing.css";
import { Landing } from "./Landing";

const root = document.getElementById("root");
if (!root) throw new Error("#root element missing from landing.html");
createRoot(root).render(
  <StrictMode>
    <Landing />
  </StrictMode>,
);
