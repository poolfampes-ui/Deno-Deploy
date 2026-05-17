const TARGET_DOMAIN = (Deno.env.get("TARGET_DOMAIN") || "").replace(/\/$/, "");

const BLOCKED = new Set([
  "host","connection","keep-alive","proxy-authenticate","proxy-authorization",
  "te","trailer","transfer-encoding","upgrade","forwarded",
  "x-forwarded-host","x-forwarded-proto","x-forwarded-port"
]);

Deno.serve(async (req: Request) => {
  if (!TARGET_DOMAIN) {
    return new Response("Misconfigured: TARGET_DOMAIN is not set", { status: 500 });
  }

  try {
    const parsed = new URL(req.url);
    const endpoint = TARGET_DOMAIN + parsed.pathname + parsed.search;

    const outHeaders = new Headers();
    let ipCache: string | null = null;

    for (const [k, v] of req.headers.entries()) {
      const key = k.toLowerCase();
      if (BLOCKED.has(key)) continue;
      if (key === "x-real-ip") { ipCache = v; continue; }
      if (key === "x-forwarded-for") { ipCache = ipCache || v; continue; }
      outHeaders.set(key, v);
    }

    if (ipCache) outHeaders.set("x-forwarded-for", ipCache);

    const cfg: RequestInit = {
      method: req.method,
      headers: outHeaders,
      redirect: "manual",
    };

    if (!["GET", "HEAD"].includes(req.method)) {
      cfg.body = req.body;
    }

    const res = await fetch(endpoint, cfg);

    const cleanHeaders = new Headers();
    res.headers.forEach((val, key) => {
      if (key.toLowerCase() !== "transfer-encoding") {
        cleanHeaders.set(key, val);
      }
    });

    return new Response(res.body, {
      status: res.status,
      headers: cleanHeaders,
    });

  } catch (_e) {
    return new Response("Bad Gateway: Relay Failed", { status: 502 });
  }
});
