/**
 * What "@chabi/sdk/server" is in a browser bundle: the names of that entry, on classes
 * that cannot be made. The code that handles the client secret is not in the bundle.
 *
 * New, not independently reviewed, not published yet.
 */
function refuse(): never {
  throw new Error("@chabi/sdk/server holds a client secret and must not run in a browser");
}

export class ConfidentialClient {
  constructor(_options: unknown) {
    refuse();
  }
}

export class RefreshGate {
  constructor(_options: unknown) {
    refuse();
  }
}
