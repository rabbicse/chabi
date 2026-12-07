import { NextResponse } from "next/server";
import { chabi } from "@/lib/chabi";
import { opaqueRoute } from "@/lib/opaque-route";

// First OPAQUE sign-in message: the browser's ke1 goes to Chabi with the client secret.
export const POST = opaqueRoute({ email: 254, ke1: 4096 }, async (b) =>
  NextResponse.json(await chabi.opaqueLoginStart(b.email, b.ke1)),
);
