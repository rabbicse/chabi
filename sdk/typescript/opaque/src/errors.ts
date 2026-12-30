/** An error from the Chabi API or from this client. `status` is 0 when no HTTP answer arrived. */
export class ChabiOpaqueError extends Error {
  readonly status: number;
  readonly code: string;
  /** Readable as a property only, so that it is not printed with the error: it can hold a token, or what a user typed. */
  declare readonly details: Readonly<Record<string, string>>;

  constructor(status: number, code: string, message: string, details: Record<string, string> = {}) {
    super(message);
    this.name = "ChabiOpaqueError";
    this.status = status;
    this.code = code;
    Object.defineProperty(this, "details", { value: Object.freeze({ ...details }), enumerable: false });
  }
}
