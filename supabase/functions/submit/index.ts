// Public endpoint for website forms. Validates server-side, then inserts with the service role.
// Secrets (set with `supabase secrets set`): IP_SALT, ALLOWED_ORIGINS (comma-separated site URLs).
import { createClient } from "npm:@supabase/supabase-js@2";

const db = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!, {
  auth: { persistSession: false },
});
const ORIGINS = (Deno.env.get("ALLOWED_ORIGINS") ?? "").split(",").map((s) => s.trim()).filter(Boolean);
const SALT = Deno.env.get("IP_SALT") ?? "";

const line = (v: unknown, max: number) =>
  String(v ?? "").replace(/[\u0000-\u001f\u007f]/g, " ").replace(/\s+/g, " ").trim().slice(0, max);
const text = (v: unknown, max: number) =>
  String(v ?? "").replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g, "").trim().slice(0, max);
const mobile = (v: unknown) => {
  let d = String(v ?? "").replace(/\D/g, "");
  if (d.length > 10) d = d.replace(/^(91|0)/, "");
  return /^[6-9]\d{9}$/.test(d) ? d : null;
};
const emailOk = (s: string) => /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(s);
const sha = async (s: string) =>
  [...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)))]
    .map((x) => x.toString(16).padStart(2, "0")).join("");

Deno.serve(async (req) => {
  const origin = req.headers.get("origin") ?? "";
  const h = {
    "Access-Control-Allow-Origin": ORIGINS.length ? (ORIGINS.includes(origin) ? origin : ORIGINS[0]) : "*",
    "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Vary": "Origin",
    "Content-Type": "application/json",
  };
  const out = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: h });

  if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: h });
  if (req.method !== "POST") return out(405, { error: "Method not allowed" });
  if (ORIGINS.length && origin && !ORIGINS.includes(origin)) return out(403, { error: "Forbidden" });

  let b: Record<string, unknown>;
  try { b = await req.json(); } catch { return out(400, { error: "Invalid request." }); }
  if (b.website) return out(200, { ok: true }); // honeypot: bots get a fake success

  const kind = b.type;
  if (kind !== "inquiry" && kind !== "application") return out(400, { error: "Invalid request." });

  const name = line(b.name, 100);
  const phone = mobile(b.phone);
  if (name.length < 2) return out(400, { error: "Please enter your full name." });
  if (!phone) return out(400, { error: "Enter a valid 10-digit Indian mobile number." });

  // Rate limit: max 8 submissions per hour per IP (stored only as a salted hash).
  const ip = (req.headers.get("x-forwarded-for") ?? "").split(",")[0].trim() || "unknown";
  const ip_hash = await sha(ip + SALT);
  const hourAgo = new Date(Date.now() - 3600_000).toISOString();
  const [a, c] = await Promise.all(["inquiries", "career_applications"].map((t) =>
    db.from(t).select("id", { count: "exact", head: true }).eq("ip_hash", ip_hash).gte("created_at", hourAgo)
  ));
  if ((a.count ?? 0) + (c.count ?? 0) >= 8) return out(429, { error: "Too many submissions. Please call us instead." });

  // Duplicate protection: same mobile + same form within 10 minutes counts as already received.
  const table = kind === "inquiry" ? "inquiries" : "career_applications";
  const dup = await db.from(table).select("id").eq("phone", phone)
    .gte("created_at", new Date(Date.now() - 600_000).toISOString()).limit(1);
  if (dup.data?.length) return out(200, { ok: true, duplicate: true });

  if (kind === "inquiry") {
    const email = line(b.email, 200);
    if (email && !emailOk(email)) return out(400, { error: "Enter a valid email address." });
    const g = parseInt(String(b.guards ?? ""), 10);
    const { error } = await db.from("inquiries").insert({
      name, phone, ip_hash,
      email: email || null,
      organization: line(b.organization, 150) || null,
      service: line(b.service, 100) || null,
      location: line(b.location, 150) || null,
      guards: g >= 1 && g <= 10000 ? g : null,
      message: text(b.message, 2000) || null,
    });
    if (error) { console.error(error.message); return out(500, { error: "Could not save. Please call us." }); }
    return out(200, { ok: true });
  }

  // Career application, optional resume (PDF/DOC/DOCX, <= 2 MB) uploaded via signed URL.
  const r = b.resume as { name?: string; size?: number } | undefined;
  let resume_path: string | null = null;
  if (r) {
    const ext = line(r.name, 200).split(".").pop()?.toLowerCase() ?? "";
    const size = Number(r.size);
    if (!["pdf", "doc", "docx"].includes(ext) || !(size > 0 && size <= 2097152)) {
      return out(400, { error: "Resume must be a PDF or Word file under 2 MB." });
    }
    resume_path = `${crypto.randomUUID()}.${ext}`;
  }
  const { error } = await db.from("career_applications").insert({
    name, phone, ip_hash, resume_path,
    location: line(b.location, 150) || null,
    experience: line(b.experience, 100) || null,
    position: line(b.position, 100) || null,
  });
  if (error) { console.error(error.message); return out(500, { error: "Could not save. Please call us." }); }

  let upload: { url: string } | undefined;
  if (resume_path) {
    const s = await db.storage.from("resumes").createSignedUploadUrl(resume_path);
    if (s.data) upload = { url: s.data.signedUrl };
  }
  return out(200, { ok: true, upload });
});
