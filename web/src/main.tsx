import { render } from "preact";
import App from "./app";
import "./style.css";

const root = document.getElementById("app");
if (!root) {
  throw new Error("PicoPersonal app root element was not found.");
}
render(<App />, root);
