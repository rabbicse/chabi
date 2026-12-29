import { inject } from "@angular/core";
import { Router, type CanActivateFn, type Routes } from "@angular/router";
import { AppService } from "./app.service";

// Signed-out visits to signed-in pages go to /signin; signed-in visits to the
// sign-in pages go to /dashboard.
const signedIn: CanActivateFn = async () => {
  // inject() only works before the first await.
  const app = inject(AppService);
  const router = inject(Router);
  await app.ready();
  return app.viewer() ? true : router.parseUrl("/signin");
};

const signedOut: CanActivateFn = async () => {
  const app = inject(AppService);
  const router = inject(Router);
  await app.ready();
  return app.viewer() ? router.parseUrl("/dashboard") : true;
};

const loaded: CanActivateFn = async () => {
  await inject(AppService).ready();
  return true;
};

export const routes: Routes = [
  { path: "", pathMatch: "full", canActivate: [loaded], loadComponent: () => import("./pages/home").then((m) => m.Home) },
  { path: "signin", pathMatch: "full", canActivate: [signedOut], loadComponent: () => import("./pages/signin").then((m) => m.SignIn) },
  { path: "signin/mfa", canActivate: [signedOut], loadComponent: () => import("./pages/mfa").then((m) => m.Mfa) },
  { path: "signup", canActivate: [signedOut], loadComponent: () => import("./pages/signup").then((m) => m.SignUp) },
  { path: "dashboard", canActivate: [signedIn], loadComponent: () => import("./pages/dashboard").then((m) => m.Dashboard) },
  { path: "sessions", canActivate: [signedIn], loadComponent: () => import("./pages/sessions").then((m) => m.Sessions) },
  { path: "security", canActivate: [signedIn], loadComponent: () => import("./pages/security").then((m) => m.Security) },
  { path: "reports", canActivate: [signedIn], loadComponent: () => import("./pages/reports").then((m) => m.Reports) },
  { path: "**", canActivate: [loaded], loadComponent: () => import("./pages/not-found").then((m) => m.NotFound) },
];
