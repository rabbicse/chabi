import { NextResponse } from "next/server";
import { chabi } from "@/lib/chabi";
import { opaqueRoute } from "@/lib/opaque-route";

// Answers {} on purpose: the new user's profile is not sent to the browser.
export const POST = opaqueRoute({ registration_id: 4096, record: 4096 }, async (b) => {
  await chabi.opaqueRegisterFinish(b.registration_id, b.record);
  return NextResponse.json({});
});
