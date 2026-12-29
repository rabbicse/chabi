import { provideHttpClient, withFetch, withNoXsrfProtection } from "@angular/common/http";
import type { ApplicationConfig } from "@angular/core";
import { provideRouter } from "@angular/router";
import { routes } from "./routes";

// Angular's HttpClient XSRF support is switched off on purpose: it copies a cookie into a
// header, and this app has no such cookie. The CSRF defence is the backend's exact Origin
// check plus its JSON-only rule (CONTRACT.md), which a cross-site form cannot satisfy.
export const appConfig: ApplicationConfig = {
  providers: [provideHttpClient(withFetch(), withNoXsrfProtection()), provideRouter(routes)],
};
