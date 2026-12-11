import https from "node:https";

const UPSTREAM = "api.telegram.org";
const MAX_DURATION = 55000;

const SECURITY_HEADERS = {
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "x-frame-options": "DENY"
};

const BOT_PATH_RE =
  /^\/(file\/)?bot(\d{5,}):([A-Za-z0-9_-]{20,})\/(.+)$/;

const buckets = new Map();

function json(res, status, body) {
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    ...SECURITY_HEADERS
  });

  res.end(JSON.stringify(body));
}

function error(res, status, description) {
  json(res, status, {
    ok: false,
    error_code: status,
    description
  });
}

function rateLimited(key, max = 600) {
  const now = Date.now();
  let bucket = buckets.get(key);

  if (!bucket || now >= bucket.resetAt) {
    buckets.set(key, {
      count: 1,
      resetAt: now + 60000
    });

    return false;
  }

  bucket.count++;

  return bucket.count > max;
}

function proxy(req, res, path) {
  const headers = {};

  if (req.headers["content-type"]) {
    headers["content-type"] = req.headers["content-type"];
  }

  if (req.headers.accept) {
    headers.accept = req.headers.accept;
  }

  const upstream = https.request({
    hostname: UPSTREAM,
    port: 443,
    path,
    method: req.method,
    headers,
    timeout: MAX_DURATION
  }, (response) => {
    const responseHeaders = {
      ...SECURITY_HEADERS
    };

    for (const name of [
      "content-type",
      "content-length",
      "content-disposition",
      "content-encoding"
    ]) {
      if (response.headers[name]) {
        responseHeaders[name] = response.headers[name];
      }
    }

    res.writeHead(
      response.statusCode || 502,
      responseHeaders
    );

    response.pipe(res);
  });

  upstream.on("timeout", () => {
    upstream.destroy();

    if (!res.headersSent) {
      error(res, 504, "Gateway Timeout");
    }
  });

  upstream.on("error", () => {
    if (!res.headersSent) {
      error(res, 502, "Bad Gateway");
    } else {
      res.destroy();
    }
  });

  req.on("aborted", () => upstream.destroy());

  req.pipe(upstream);
}

export default function handler(req, res) {
  const url = new URL(
    req.url || "/",
    "https://proxy.invalid"
  );

  // Убираем внутренний префикс /api, добавленный Vercel.
  const path =
    url.pathname.replace(/^\/api(?=\/|$)/, "") || "/";

  // Проверка работоспособности прокси.
  if (path === "/healthz" && req.method === "GET") {
    return json(res, 200, { ok: true });
  }

  // Главная страница.
  if (path === "/" && req.method === "GET") {
    res.writeHead(200, {
      "content-type": "text/plain; charset=utf-8",
      ...SECURITY_HEADERS
    });

    return res.end("Telegram Bot API Proxy is running");
  }

  // Разрешённые HTTP-методы.
  if (!["GET", "POST", "HEAD"].includes(req.method)) {
    return error(res, 405, "Method Not Allowed");
  }

  // Проверяем формат Telegram Bot API URL.
  if (!BOT_PATH_RE.test(path)) {
    return error(res, 404, "Not Found");
  }

  // Ограничение количества запросов с одного IP.
  const forwarded = req.headers["x-forwarded-for"];

  const ip = typeof forwarded === "string"
    ? forwarded.split(",")[0].trim()
    : "unknown";

  if (rateLimited(`ip:${ip}`)) {
    return error(res, 429, "Too Many Requests");
  }

  // Общее ограничение запросов.
  if (rateLimited("global", 6000)) {
    return error(res, 429, "Too Many Requests");
  }

  // ВАЖНО: передаём path без префикса /api.
  // Например: /botTOKEN/getMe
  return proxy(req, res, path + url.search);
}
