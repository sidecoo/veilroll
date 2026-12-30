import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "./styles.css";
import { OfflineApp } from "./OfflineApp";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <OfflineApp />
  </StrictMode>,
);
