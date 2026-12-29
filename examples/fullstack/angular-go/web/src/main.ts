import { bootstrapApplication } from "@angular/platform-browser";
import { appConfig } from "./app/app.config";
import { Root } from "./app/root";

bootstrapApplication(Root, appConfig).catch(() => {
  document.body.textContent = "The page could not start.";
});
