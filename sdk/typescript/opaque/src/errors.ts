/** An error from the Chabi API or from this client. `status` is 0 when no HTTP answer arrived. */
export class ChabiOpaqueError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details: Readonly<Record<string, string>>;

  constructor(status: number, code: string, message: string, details: Record<string, string> = {}) {
    super(message);
    this.name = "ChabiOpaqueError";
    this.status = status;
    this.code = code;
    this.details = Object.freeze({ ...details });
  }
}
