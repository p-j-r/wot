import "./styles.css";
import { WotForgeApp } from "./app.ts";
import { getWotTrustedTypesPolicy } from "./security/trustedTypes.ts";

getWotTrustedTypesPolicy();

const root = document.getElementById("app");
if (root) {
  const app = new WotForgeApp(root);
  void app.mount();
}
