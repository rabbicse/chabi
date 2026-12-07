import { NextResponse } from "next/server";
import { chabi } from "@/lib/chabi";
import { opaqueRoute } from "@/lib/opaque-route";

export const POST = opaqueRoute({ email: 254, name: 200, registration_request: 4096 }, async (b) =>
  NextResponse.json(await chabi.opaqueRegisterStart(b.email, b.name, b.registration_request)),
);
