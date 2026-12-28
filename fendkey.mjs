#!/usr/bin/env node

// src/index.ts
import { rm as rm4 } from "node:fs/promises";
import { homedir as homedir2 } from "node:os";
import { join as join5, resolve } from "node:path";
import { createInterface } from "node:readline/promises";
import { parseArgs } from "node:util";

// src/commands.ts
import { randomUUID as randomUUID2 } from "node:crypto";
import { appendFile, mkdir, readdir as readdir3, readFile as readFile4, rm as rm2, stat as stat3, writeFile as writeFile2 } from "node:fs/promises";
import { homedir } from "node:os";
import { basename as basename4, dirname as dirname4, join as join4, relative, sep } from "node:path";

// ../../packages/core/src/keys.ts
import { Buffer as Buffer2 } from "node:buffer";

// ../../packages/core/src/services/aws.ts
import { AwsV4Signer } from "./libraries.mjs";

// ../../packages/core/src/services/simple.ts
var COMMON_HEADERS = ["accept", "accept-language", "content-type", "idempotency-key", "if-match", "if-none-match", "prefer", "user-agent"];
var SEGMENT = /^(?:[A-Za-z0-9_.~:@!$&'()*+,=-]|%(?![01]|2[5DEFdef]|3[0-9]|[46][1-9A-Fa-f]|[57][0-9AFaf]|5[Cc]|7[Ee])[0-9A-Fa-f]{2})+$/;
function isSafePath(pathname) {
  return pathname === "/" || pathname.slice(1).replace(/\/$/, "").split("/").every((segment) => SEGMENT.test(segment));
}
function inspectPath({ method, url, body }) {
  const violation = !isSafePath(url.pathname) ? "path_invalid" : method === "GET" && body ? "body_on_get" : url.searchParams.has("_method") ? "param_invalid" : null;
  return { path: url.pathname, target: url.pathname + url.search, body: null, amount: null, currency: null, violation };
}
var hideSecrets = (inspect2, secrets) => (input) => {
  const result = inspect2(input);
  return secrets.test(`${input.method} ${input.url.pathname.replace(/\/$/, "")}`) ? { ...result, violation: result.violation ?? "secret_in_answer" } : result;
};
function withoutParams(url, drop) {
  const [address = "", query] = url.split(/\?(.*)/s);
  if (query === void 0) return url;
  const kept = query.split("&").filter((pair) => ![...new URLSearchParams(pair)].some(([name, value]) => drop(name, value)));
  return kept.join("&") ? `${address}?${kept.join("&")}` : address;
}
function simpleService({
  label,
  category,
  origin,
  param,
  header = "authorization",
  prefix = header === "authorization" ? "Bearer " : "",
  // In an address, any other character would be written another way, and an answer that repeats it would not be cleaned.
  realKeyPattern = param ? /^[\w.~-]{8,1000}$/ : /^[\x21-\x7e]{8,1000}$/,
  headers = [],
  slow = false,
  suggestedRules = [{ methods: ["GET"], path: "/**" }],
  mcpHeaders,
  inspect: inspect2 = inspectPath,
  secrets,
  authenticate = async (request, realKey) => {
    if (!param) return request.headers.set(header, prefix + realKey);
    const url = withoutParams(request.url, (name) => name === param);
    request.url = `${url}${url.includes("?") ? "&" : "?"}${param}=${realKey}`;
  }
}) {
  return {
    label,
    category,
    origin,
    realKeyPattern,
    suggestedRules,
    mcpHeaders,
    authenticate,
    inspect: secrets ? hideSecrets(inspect2, secrets) : inspect2,
    forwardHeaders: [...COMMON_HEADERS, ...headers],
    inspectedBodyLimit: () => 0,
    limitsAmounts: false,
    timeoutMs: slow ? 6e5 : 3e4,
    mcpBody: "json"
  };
}

// ../../packages/core/src/services/aws.ts
var CREDENTIAL = /^AWS4-HMAC-SHA256 Credential=[^/\s,]+\/\d{8}\/([a-z]{2}(?:-[a-z]+)+-\d)\/([a-z0-9-]+)\/aws4_request,/;
var SERVICES = {
  bedrock: { host: "bedrock-runtime", protocol: "rest" },
  dynamodb: { host: "dynamodb", protocol: "target" },
  events: { host: "events", protocol: "target" },
  lambda: { host: "lambda", protocol: "rest" },
  logs: { host: "logs", protocol: "target" },
  s3: { host: "s3", protocol: "s3" },
  secretsmanager: { host: "secretsmanager", protocol: "target" },
  ses: { host: "email", protocol: "rest" },
  sns: { host: "sns", protocol: "query" },
  sqs: { host: "sqs", protocol: "target" }
};
var S3_PARAMS = /* @__PURE__ */ new Set([
  "continuation-token",
  "delimiter",
  "encoding-type",
  "list-type",
  "max-keys",
  "partNumber",
  "prefix",
  "start-after",
  "uploadId",
  "uploads",
  "versionId",
  "x-id"
]);
var S3_FORBIDDEN_HEADERS = /^x-amz-(copy-source|acl|grant-)/;
function readScope(headers) {
  const [, region, name] = CREDENTIAL.exec(headers.get("authorization") ?? "") ?? [];
  const service = name && Object.hasOwn(SERVICES, name) ? SERVICES[name] : void 0;
  return region && name && service ? { region, name, ...service } : null;
}
function inspect({ method, url, headers, body }) {
  const scope = readScope(headers);
  const result = { path: url.pathname, target: url.pathname + url.search, body, amount: null, currency: null, violation: null };
  if (!scope) return { ...result, violation: "aws_service_unsupported" };
  const { name, host, region, protocol } = scope;
  result.origin = `https://${host}.${region}.amazonaws.com`;
  result.path = `/${name}${url.pathname === "/" ? "" : url.pathname}`;
  const reject = (violation) => ({ ...result, violation });
  if (!isSafePath(url.pathname)) return reject("path_invalid");
  if (method === "GET" && body) return reject("body_on_get");
  if (protocol === "s3") {
    const params = new URLSearchParams(url.search);
    if ([...params.keys()].some((param) => !S3_PARAMS.has(param))) return reject("s3_operation_forbidden");
    if ([...headers.keys()].some((header) => S3_FORBIDDEN_HEADERS.test(header))) return reject("s3_operation_forbidden");
    if (headers.get("x-amz-content-sha256")?.startsWith("STREAMING-AWS4")) return reject("s3_signed_stream_unsupported");
    return { ...result, target: url.pathname + (params.size ? `?${params}` : ""), body: null };
  }
  const target = headers.get("x-amz-target");
  if (protocol === "rest") return target === null ? result : reject("aws_action_invalid");
  if (url.pathname !== "/" || url.search || method !== "POST") return reject("aws_action_invalid");
  if (protocol === "target") {
    if (!headers.get("content-type")?.toLowerCase().startsWith("application/x-amz-json-")) return reject("content_type_unsupported");
    const action = /^[A-Za-z0-9_]+\.([A-Za-z]+)$/.exec(target ?? "")?.[1];
    return action ? { ...result, path: `/${name}/${action}` } : reject("aws_action_invalid");
  }
  const form = new URLSearchParams(body);
  const actions = form.getAll("Action");
  if (target !== null || actions.length !== 1 || !/^[A-Za-z]+$/.test(actions[0])) return reject("aws_action_invalid");
  return { ...result, path: `/${name}/${actions[0]}`, body: form.toString() };
}
var aws = {
  label: "AWS",
  category: "cloud",
  origin: "https://amazonaws.com",
  realKeyPattern: /^AKIA[A-Z0-9]{12,124}:[A-Za-z0-9/+=]{40}$/,
  forwardHeaders: [
    "accept",
    "content-encoding",
    "content-md5",
    "content-type",
    "if-match",
    "if-none-match",
    "range",
    "user-agent",
    "x-amz-checksum-*",
    "x-amz-client-context",
    "x-amz-content-sha256",
    "x-amz-decoded-content-length",
    "x-amz-invocation-type",
    "x-amz-log-type",
    "x-amz-meta-*",
    "x-amz-sdk-checksum-algorithm",
    "x-amz-target",
    "x-amz-trailer"
  ],
  // S3 files are streamed, whatever their size. Other services need the whole body to be signed.
  inspectedBodyLimit: (headers) => readScope(headers)?.protocol === "s3" ? 0 : 6 * 1024 * 1024,
  limitsAmounts: false,
  timeoutMs: 6e5,
  suggestedRules: [
    { methods: ["GET"], path: "/s3/my-bucket/**" },
    { methods: ["POST"], path: "/dynamodb/GetItem" }
  ],
  mcpBody: null,
  inspect,
  async authenticate({ method, url, headers, body }, realKey) {
    const scope = readScope(headers);
    if (!scope) throw new Error("Missing AWS scope");
    const separator = realKey.indexOf(":");
    headers.delete("authorization");
    if (scope.name !== "s3") headers.delete("x-amz-content-sha256");
    const signed = await new AwsV4Signer({
      method,
      url,
      headers,
      body: body || void 0,
      service: scope.name,
      region: scope.region,
      accessKeyId: realKey.slice(0, separator),
      secretAccessKey: realKey.slice(separator + 1)
    }).sign();
    for (const [name, value] of signed.headers) headers.set(name, value);
  }
};

// ../../packages/core/src/services/custom.ts
import { z } from "./libraries.mjs";
var RESERVED = /^(host|connection|content-length|cookie|expect|te|trailer|transfer-encoding|upgrade|cf-.*|x-forwarded-.*|x-real-ip|x-fendkey-.*)$/;
var headerName = z.string().trim().toLowerCase().regex(/^[a-z0-9-]{1,60}$/).refine((name) => !RESERVED.test(name), "Reserved header");
function isPublicOrigin(value) {
  if (!URL.canParse(value)) return false;
  const { protocol, hostname, port, origin } = new URL(value);
  return protocol === "https:" && port === "" && value === origin && /^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]$/.test(hostname) && !/(^|\.)(localhost|local|internal|lan|home|test|invalid|onion|fendkey\.com)$/.test(hostname);
}
var customSchema = z.strictObject({
  name: z.string().trim().min(1).max(40),
  origin: z.string().trim().refine(isPublicOrigin, "Use a public address such as https://api.example.com, without a path"),
  header: headerName.default("authorization"),
  prefix: z.string().regex(/^([A-Za-z][A-Za-z0-9-]{0,30} ?)?$/).default("Bearer "),
  /** Parameter of the address that carries the key, for an API that does not read a header: `header` then serves for nothing. */
  param: z.string().trim().regex(/^[A-Za-z][A-Za-z0-9_.-]{0,40}$/).optional(),
  forwardHeaders: z.array(headerName.refine((name) => name !== "authorization", "Reserved header")).max(10).default([])
});
function supabaseProject(origin) {
  const [, project] = /^https:\/\/([a-z]{20})\.supabase\.co\/?$/.exec(origin.trim()) ?? [];
  return project ? {
    name: "Supabase",
    origin: `https://${project}.supabase.co`,
    header: "apikey",
    prefix: "",
    forwardHeaders: ["accept-profile", "content-profile", "x-upsert", "x-client-info", "x-region", "x-supabase-api-version", "cache-control"]
  } : null;
}
function customService(custom) {
  const service = describe(custom);
  if (custom?.header !== "apikey" || !custom.origin.endsWith(".supabase.co")) return service;
  return {
    ...service,
    async authenticate(request, realKey) {
      await service.authenticate(request, realKey);
      if (realKey.startsWith("eyJ")) request.headers.set("authorization", `Bearer ${realKey}`);
    }
  };
}
var AGGREGATES = /(^|[.,:])(count|sum|avg|min|max)\(\)/g;
function inspectData(input) {
  const result = inspectPath(input);
  const linked = input.url.pathname.startsWith("/rest/v1/") && input.url.searchParams.getAll("select").some((columns) => columns.replace(/\s/g, "").replace(AGGREGATES, "").includes("("));
  return linked ? { ...result, beyond: "embed_forbidden" } : result;
}
function describe(custom) {
  return simpleService({
    label: custom?.name ?? "API",
    category: "other",
    origin: custom?.origin ?? "https://invalid",
    slow: true,
    header: custom?.header,
    prefix: custom?.prefix,
    param: custom?.param,
    headers: custom?.forwardHeaders,
    inspect: inspectData
  });
}

// ../../packages/core/src/services/stripe.ts
var PATH = /^(\/[A-Za-z0-9_.-]+)+$/;
var PARAM = /^[A-Za-z0-9_]+(\[[^[\]]*\])*$/;
var stripe = {
  label: "Stripe",
  category: "payments",
  origin: "https://api.stripe.com",
  realKeyPattern: /^(sk|rk)_(test|live)_[A-Za-z0-9]{8,500}$/,
  forwardHeaders: ["accept", "content-type", "idempotency-key", "stripe-version", "user-agent"],
  inspectedBodyLimit: () => 64 * 1024,
  limitsAmounts: true,
  timeoutMs: 3e4,
  suggestedRules: [
    { methods: ["GET"], path: "/v1/charges/*" },
    { methods: ["GET"], path: "/v1/refunds/*" },
    { methods: ["POST"], path: "/v1/refunds", amount: { maxPerRequest: 5e3, maxPerDay: 2e4 } }
  ],
  mcpBody: "form",
  authenticate: async (request, realKey) => request.headers.set("authorization", `Bearer ${realKey}`),
  inspect({ method, url, headers, body }) {
    const query = new URLSearchParams(url.search);
    const form = new URLSearchParams(body);
    const search = query.size ? `?${query}` : "";
    const result = {
      path: url.pathname,
      target: url.pathname + search,
      body: method === "GET" ? "" : form.toString(),
      amount: null,
      currency: null
    };
    const reject = (violation) => ({ ...result, violation });
    if (!PATH.test(url.pathname)) return reject("path_invalid");
    if (headers.has("stripe-account") || headers.has("stripe-context")) return reject("account_switch_forbidden");
    if (method === "GET" && body) return reject("body_on_get");
    if (body && !headers.get("content-type")?.toLowerCase().startsWith("application/x-www-form-urlencoded")) {
      return reject("content_type_unsupported");
    }
    const names = [...query.keys(), ...form.keys()];
    if (names.some((name) => !PARAM.test(name))) return reject("param_invalid");
    const roots = names.map((name) => name.split("[", 1)[0]);
    const beyond = roots.includes("expand") ? { beyond: "expand_forbidden" } : {};
    const amounts = roots.filter((root) => root === "amount").length;
    if (amounts === 0 || method === "GET") return { ...result, ...beyond, violation: null };
    const amount = form.get("amount");
    if (amounts > 1 || amount === null || !/^\d{1,12}$/.test(amount)) return reject("amount_invalid");
    const currencies = [...query.getAll("currency"), ...form.getAll("currency")];
    if (currencies.length > 1 || roots.filter((root) => root === "currency").length !== currencies.length) return reject("currency_invalid");
    return { ...result, ...beyond, amount: Number(amount), currency: currencies[0]?.toLowerCase() ?? null, violation: null };
  }
};

// ../../packages/core/src/services/detect.ts
var SIGNS = [
  // Claude Code's own sign-in tokens start with "sk-ant-oat": they are not API keys.
  { service: "anthropic", value: /^sk-ant-(?!oat)/ },
  { service: "openrouter", value: /^sk-or-/ },
  { service: "stripe", value: /^(sk|rk)_(live|test)_/ },
  // Several services copy OpenAI's "sk-": the variable's name decides.
  { service: "deepseek", value: /^sk-/, name: /DEEPSEEK/ },
  { service: "openai", value: /^sk-(proj|svcacct|admin)-|^sk-\w{20}T3BlbkFJ/ },
  { service: "openai", value: /^sk-/, name: /OPENAI/ },
  { service: "github", value: /^(gh[pousr]_|github_pat_)/ },
  { service: "groq", value: /^gsk_/ },
  { service: "replicate", value: /^r8_/ },
  { service: "resend", value: /^re_[A-Za-z0-9]{6,12}_[A-Za-z0-9]{18,}$/ },
  { service: "resend", value: /^re_/, name: /RESEND/ },
  { service: "sendgrid", value: /^SG\./ },
  { service: "brevo", value: /^xkeysib-/ },
  { service: "hubspot", value: /^pat-[a-z]{2}\d-/ },
  { service: "notion", value: /^(ntn|secret)_/, name: /NOTION/ },
  { service: "airtable", value: /^pat\w{14}\./ },
  { service: "slack", value: /^xox[bp]-/ },
  { service: "supabase", value: /^sbp_/ },
  // Google uses the same shape for Maps and Firebase keys, which are public.
  { service: "gemini", value: /^AIza/, name: /GEMINI|GENERATIVE|GOOGLE_AI/ },
  { service: "aws", value: /^AKIA/ },
  { service: "twilio", value: /^\w{32}$/, name: /TWILIO.*(AUTH_TOKEN|API_(KEY_)?SECRET)$/ },
  { service: "xai", value: /^xai-/ },
  { service: "perplexity", value: /^pplx-/ },
  { service: "tavily", value: /^tvly-/ },
  { service: "firecrawl", value: /^fc-[0-9a-f]{32}$/ },
  { service: "fireworks", value: /^fw_/, name: /FIREWORKS/ },
  { service: "render", value: /^rnd_/ },
  { service: "figma", value: /^figd_/ },
  { service: "typeform", value: /^tfp_/ },
  // Its other keys are meant for apps, where anyone can read them.
  { service: "revenuecat", value: /^sk_/, name: /REVENUE_?CAT/ },
  { service: "cohere", name: /COHERE.*KEY$|^CO_API_KEY$/ },
  { service: "together", name: /TOGETHER.*KEY$/ },
  { service: "asana", name: /ASANA.*TOKEN$/ },
  { service: "intercom", name: /INTERCOM.*TOKEN$/ },
  { service: "postmark", name: /POSTMARK_(?!ACCOUNT).*TOKEN$/ },
  { service: "lemonsqueezy", name: /LEMON_?SQUEEZY.*KEY$/ },
  { service: "mailerlite", name: /MAILERLITE.*(KEY|TOKEN)$/ },
  { service: "calendly", name: /CALENDLY.*TOKEN$/ },
  { service: "webflow", name: /WEBFLOW.*TOKEN$/ },
  { service: "mistral", name: /MISTRAL.*(KEY|TOKEN)$/ },
  { service: "elevenlabs", name: /ELEVEN.*(KEY|TOKEN)$/ },
  { service: "vercel", name: /VERCEL.*TOKEN$/ },
  { service: "cloudflare", name: /(CLOUDFLARE|^CF).*API_TOKEN$/ },
  { service: "pipedrive", name: /PIPEDRIVE.*(KEY|TOKEN)$/ },
  { service: "attio", name: /ATTIO.*(KEY|TOKEN)$/ }
];
var comesInTwoParts = (service) => service === "aws" || service === "twilio";
function readSupabaseKey(value) {
  if (/^sb_secret_[\w-]{16,}$/.test(value)) return { project: null };
  const claims = /^eyJ[\w-]+\.(eyJ[\w-]+)\.[\w-]+$/.exec(value)?.[1];
  if (!claims) return null;
  try {
    const { role, ref } = JSON.parse(atob(claims.replaceAll("-", "+").replaceAll("_", "/")));
    return role === "service_role" && typeof ref === "string" ? { project: `https://${ref}.supabase.co` } : null;
  } catch {
    return null;
  }
}
var PUBLIC_NAME = /^(NEXT_PUBLIC|NUXT_PUBLIC|EXPO_PUBLIC|PUBLIC|VITE|REACT_APP|GATSBY)_/;
var isPublicName = (name) => PUBLIC_NAME.test(name.toUpperCase());
var SECRET_NAME = /(KEY|TOKEN|SECRET|PASSWORD|PASSWD|PASS|PWD|CREDENTIALS?)$/;
var PLACEHOLDER = /\$\{|\$\(|^<.*>$|^(your|my|insert|enter|todo|example|placeholder|dummy)[_\W]|^(change|replace)[_-]?me|^x{4,}|[_-]here$/i;
var URL_WITH_PASSWORD = /^[a-z][a-z0-9+.-]*:\/\/[^:/@\s]*:[^@\s]+@/i;
function detectSecret(name, value) {
  if (value.length < 8 || /^fendkey_/.test(value) || /^(pk|pb)_/.test(value) || PLACEHOLDER.test(value)) return null;
  const upper = name.toUpperCase();
  const sign = SIGNS.find((sign2) => (sign2.value?.test(value) ?? true) && (sign2.name?.test(upper) ?? true));
  if (sign && comesInTwoParts(sign.service) || sign && getService(sign.service, null).realKeyPattern.test(value)) return { service: sign.service };
  if (isPublicName(name)) return null;
  return SECRET_NAME.test(upper) || URL_WITH_PASSWORD.test(value) ? "other" : null;
}

// ../../packages/core/src/services/index.ts
var post = (...paths) => paths.map((path) => ({ methods: ["POST"], path }));
var get = (...paths) => paths.map((path) => ({ methods: ["GET"], path }));
var SLACK_READS = /\.(list|info|history|replies|members|test|lookupByEmail|get[A-Za-z]*|all|messages|files)$/;
function inspectSlack(input) {
  const result = inspectPath(input);
  return input.method === "GET" && !SLACK_READS.test(input.url.pathname) ? { ...result, violation: result.violation ?? "write_over_get" } : result;
}
var catalogue = {
  stripe,
  aws,
  openai: simpleService({
    label: "OpenAI",
    category: "ai",
    origin: "https://api.openai.com",
    slow: true,
    realKeyPattern: /^sk-[\w-]{16,300}$/,
    headers: ["openai-*"],
    suggestedRules: [...post("/v1/responses", "/v1/chat/completions", "/v1/embeddings"), ...get("/v1/models")],
    secrets: /^POST \/v1\/organization\/(admin_api_keys|projects\/[^/]+\/service_accounts)$/i
  }),
  anthropic: simpleService({
    label: "Anthropic",
    category: "ai",
    origin: "https://api.anthropic.com",
    slow: true,
    header: "x-api-key",
    realKeyPattern: /^sk-ant-[\w-]{16,300}$/,
    headers: ["anthropic-version", "anthropic-beta"],
    mcpHeaders: { "anthropic-version": "2023-06-01" },
    suggestedRules: [...post("/v1/messages", "/v1/messages/count_tokens"), ...get("/v1/models")]
  }),
  gemini: simpleService({
    label: "Google Gemini",
    category: "ai",
    origin: "https://generativelanguage.googleapis.com",
    slow: true,
    header: "x-goog-api-key",
    headers: ["x-goog-api-client"],
    suggestedRules: post("/v1beta/models/*")
  }),
  mistral: simpleService({
    label: "Mistral",
    category: "ai",
    origin: "https://api.mistral.ai",
    slow: true,
    suggestedRules: post("/v1/chat/completions")
  }),
  groq: simpleService({
    label: "Groq",
    category: "ai",
    origin: "https://api.groq.com",
    slow: true,
    suggestedRules: post("/openai/v1/chat/completions")
  }),
  deepseek: simpleService({
    label: "DeepSeek",
    category: "ai",
    origin: "https://api.deepseek.com",
    slow: true,
    suggestedRules: post("/chat/completions", "/v1/chat/completions")
  }),
  openrouter: simpleService({
    label: "OpenRouter",
    category: "ai",
    origin: "https://openrouter.ai",
    slow: true,
    headers: ["http-referer", "x-title"],
    suggestedRules: post("/api/v1/chat/completions"),
    // The second one hands out a code that anyone then trades for a real key, without FendKey.
    secrets: /^POST \/api\/v1\/(keys|auth\/keys(\/.*)?)$/i
  }),
  replicate: simpleService({
    label: "Replicate",
    category: "ai",
    origin: "https://api.replicate.com",
    slow: true,
    suggestedRules: [...post("/v1/predictions"), ...get("/v1/predictions/*")]
  }),
  elevenlabs: simpleService({
    label: "ElevenLabs",
    category: "ai",
    origin: "https://api.elevenlabs.io",
    slow: true,
    header: "xi-api-key",
    suggestedRules: post("/v1/text-to-speech/*"),
    secrets: /^POST \/v1\/service-accounts\/[^/]+\/api-keys$/i
  }),
  xai: simpleService({
    label: "xAI",
    category: "ai",
    origin: "https://api.x.ai",
    slow: true,
    suggestedRules: [...post("/v1/responses", "/v1/chat/completions"), ...get("/v1/models")]
  }),
  perplexity: simpleService({
    label: "Perplexity",
    category: "ai",
    origin: "https://api.perplexity.ai",
    slow: true,
    suggestedRules: post("/chat/completions", "/search"),
    secrets: /^POST \/generate_auth_token$/i
  }),
  cohere: simpleService({
    label: "Cohere",
    category: "ai",
    origin: "https://api.cohere.com",
    slow: true,
    suggestedRules: post("/v2/chat", "/v2/embed", "/v2/rerank")
  }),
  together: simpleService({
    label: "Together AI",
    category: "ai",
    origin: "https://api.together.xyz",
    slow: true,
    suggestedRules: post("/v1/chat/completions", "/v1/images/generations")
  }),
  fireworks: simpleService({
    label: "Fireworks AI",
    category: "ai",
    origin: "https://api.fireworks.ai",
    slow: true,
    suggestedRules: post("/inference/v1/chat/completions"),
    secrets: /^POST .*\/apiKeys$/i
  }),
  tavily: simpleService({
    label: "Tavily",
    category: "ai",
    origin: "https://api.tavily.com",
    slow: true,
    suggestedRules: post("/search", "/extract"),
    secrets: /^POST \/generate-keys$/i
  }),
  firecrawl: simpleService({
    label: "Firecrawl",
    category: "ai",
    origin: "https://api.firecrawl.dev",
    slow: true,
    suggestedRules: post("/v2/scrape", "/v2/search")
  }),
  github: simpleService({
    label: "GitHub",
    category: "code",
    origin: "https://api.github.com",
    headers: ["x-github-api-version"],
    realKeyPattern: /^(gh[pousr]_|github_pat_)\w{20,300}$/,
    // An SSH key or a runner keeps its access after the cut. A repository also answers to its number. Someone invited to a
    // repository keeps theirs too, but no key is handed out: that is for the rules, and its owner sees them at GitHub.
    secrets: /^POST (\/user\/(ssh_signing_)?keys|(\/repos\/[^/]+\/[^/]+|\/repositories\/[^/]+)\/keys|.*\/(registration-token|generate-jitconfig|access_tokens))$/i
  }),
  vercel: simpleService({
    label: "Vercel",
    category: "cloud",
    origin: "https://api.vercel.com",
    secrets: /^(GET .*\/(env|secrets)|POST .*\/(tokens?|api-keys)|\w+ .*\/((edge|global)-config\/[^/]+\/tokens?|sdk-keys|protection-bypass|credentials\/rotate))(\/|$)/i
  }),
  cloudflare: simpleService({
    label: "Cloudflare",
    category: "cloud",
    origin: "https://api.cloudflare.com",
    secrets: /^((POST|PUT) \/client\/v4\/(user|accounts\/[^/]+)\/tokens|POST .*\/(access\/service_tokens|r2\/temp-access-credentials|stream\/keys)|GET .*\/(cfd_tunnel|warp_connector)\/[^/]+\/token|\w+ .*\/(challenges\/widgets|images\/v1\/keys))(\/|$)/i
  }),
  // Management API only. A project's own data has its own address: see `supabaseProject`.
  supabase: simpleService({
    label: "Supabase",
    category: "cloud",
    origin: "https://api.supabase.com",
    secrets: /^(\w+ .*\/(api-keys|pgsodium|postgrest|claim-token|cli\/login-role|oauth\/token)(\/|$)|\w+ .*\/config\/auth$|GET .*\/(secrets|branches\/[^/]+)$)/i
  }),
  render: simpleService({
    label: "Render",
    category: "cloud",
    origin: "https://api.render.com",
    secrets: /^GET .*\/(env-vars|env-groups|secret-files|connection-info)(\/|$)/i
  }),
  hubspot: simpleService({ label: "HubSpot", category: "crm", origin: "https://api.hubapi.com" }),
  pipedrive: simpleService({ label: "Pipedrive", category: "crm", origin: "https://api.pipedrive.com", header: "x-api-token" }),
  attio: simpleService({ label: "Attio", category: "crm", origin: "https://api.attio.com" }),
  intercom: simpleService({ label: "Intercom", category: "crm", origin: "https://api.intercom.io", headers: ["intercom-version"] }),
  lemonsqueezy: simpleService({ label: "Lemon Squeezy", category: "payments", origin: "https://api.lemonsqueezy.com" }),
  revenuecat: simpleService({ label: "RevenueCat", category: "payments", origin: "https://api.revenuecat.com", headers: ["x-platform"] }),
  brevo: simpleService({
    label: "Brevo",
    category: "email",
    origin: "https://api.brevo.com",
    header: "api-key",
    secrets: /^POST \/v3\/corporate\/(ssoToken|subAccount\/(key|ssoToken))$/i
  }),
  resend: simpleService({
    label: "Resend",
    category: "email",
    origin: "https://api.resend.com",
    suggestedRules: post("/emails"),
    secrets: /^POST \/api-keys$/i
  }),
  sendgrid: simpleService({
    label: "SendGrid",
    category: "email",
    origin: "https://api.sendgrid.com",
    suggestedRules: post("/v3/mail/send"),
    secrets: /^POST \/v3\/api_keys$/i
  }),
  postmark: simpleService({
    label: "Postmark",
    category: "email",
    origin: "https://api.postmarkapp.com",
    header: "x-postmark-server-token",
    suggestedRules: post("/email"),
    secrets: /^\w+ \/server$/i
  }),
  mailerlite: simpleService({ label: "MailerLite", category: "email", origin: "https://connect.mailerlite.com", headers: ["x-version"] }),
  // The key is "<account or API key id>:<token>". An account's own page shows its token.
  twilio: simpleService({
    label: "Twilio",
    category: "other",
    origin: "https://api.twilio.com",
    realKeyPattern: /^(AC|SK)[0-9a-f]{32}:\w{32}$/,
    suggestedRules: post("/2010-04-01/Accounts/*/Messages.json"),
    secrets: /^(\w+ \/[\d-]+\/Accounts(\/[^/]+)?|\w+ \/[\d-]+\/Accounts\.\w+|POST .*\/(Signing)?Keys(\.\w+)?)$/i,
    authenticate: async ({ headers }, realKey) => headers.set("authorization", `Basic ${btoa(realKey)}`)
  }),
  notion: simpleService({
    label: "Notion",
    category: "productivity",
    origin: "https://api.notion.com",
    headers: ["notion-version"],
    mcpHeaders: { "notion-version": "2025-09-03" }
  }),
  airtable: simpleService({ label: "Airtable", category: "productivity", origin: "https://api.airtable.com" }),
  asana: simpleService({ label: "Asana", category: "productivity", origin: "https://app.asana.com" }),
  calendly: simpleService({ label: "Calendly", category: "productivity", origin: "https://api.calendly.com" }),
  typeform: simpleService({ label: "Typeform", category: "productivity", origin: "https://api.typeform.com" }),
  figma: simpleService({ label: "Figma", category: "productivity", origin: "https://api.figma.com", header: "x-figma-token" }),
  webflow: simpleService({ label: "Webflow", category: "productivity", origin: "https://api.webflow.com" }),
  slack: simpleService({
    label: "Slack",
    category: "productivity",
    origin: "https://slack.com",
    suggestedRules: post("/api/chat.postMessage"),
    inspect: inspectSlack
  })
};
function isServiceName(name) {
  return name === "custom" || Object.hasOwn(catalogue, name);
}
function getService(name, custom) {
  return name === "custom" ? customService(custom) : catalogue[name];
}

// ../../packages/core/src/keys.ts
var VIRTUAL_KEY = /^fendkey_([a-z0-9]+)_v1_[A-Za-z0-9_-]{43}$/;
var AGENT_TOKEN = /^fendkey_agent_v1_[A-Za-z0-9_-]{43}$/;
var isAgentToken = (token) => AGENT_TOKEN.test(token);
async function hashKey(key) {
  return Buffer2.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(key))).toString("hex");
}
function parseVirtualKey(key) {
  const service = VIRTUAL_KEY.exec(key)?.[1];
  return service && isServiceName(service) ? service : null;
}

// ../../packages/core/src/plans.ts
var PLANS = {
  free: { keys: 3, requests: 5e3, extra: null },
  pro: { keys: null, requests: 1e5, extra: 200 },
  max: { keys: null, requests: 5e5, extra: 100 }
};
var PLAN_NAMES = Object.keys(PLANS);

// ../../packages/core/src/policy.ts
import { z as z2 } from "./libraries.mjs";
var methods = ["GET", "POST", "PUT", "PATCH", "DELETE"];
var ruleSchema = z2.strictObject({
  methods: z2.array(z2.enum(methods)).min(1),
  /** "*" matches one segment except "search", a trailing "**" matches the rest. */
  path: z2.string().regex(/^(\/([A-Za-z0-9_.~:@-]+|\*))*(\/\*\*|\/)?$/).min(2).max(300),
  /** Requires an explicit amount and caps it, in the smallest currency unit. */
  amount: z2.strictObject({
    maxPerRequest: z2.int().positive(),
    maxPerDay: z2.int().positive(),
    /** What the caps are counted in. A request that states another currency is refused: 5000 yen is not 50 euros. */
    currency: z2.string().regex(/^[a-z]{3}$/).optional()
  }).optional()
});
var policySchema = z2.strictObject({
  rules: z2.array(ruleSchema).min(1).max(50),
  sessionTtlSeconds: z2.int().min(10).max(86400).default(300),
  /** Without this cap a session would simply reopen for ever, and the TTL would limit nothing. */
  maxSessionsPerDay: z2.int().positive().nullable().default(12),
  rateLimitPerMinute: z2.int().positive().max(1e3).default(10),
  lockOnViolation: z2.boolean().default(true),
  alertLevel: z2.enum(["silent", "notify"]).default("notify"),
  /** Refused from anywhere else than the places the owner knows: a stolen key is then worth nothing. */
  knownPlacesOnly: z2.boolean().default(false)
});
var presets = {
  /** An AI agent, now and then: short openings, an alert for each one, and a lock at the first forbidden request. */
  agent: policySchema.omit({ rules: true }).parse({}),
  /** A site or a script that runs all day: alerting at each opening would never stop, and a lock would take it down. It still alerts from a new city. */
  app: policySchema.omit({ rules: true }).parse({
    sessionTtlSeconds: 3600,
    maxSessionsPerDay: null,
    rateLimitPerMinute: 300,
    lockOnViolation: false,
    alertLevel: "silent"
  })
};

// ../../packages/core/src/services/plug.ts
var PROXY = "https://proxy.fendkey.com";
var addresses = {
  openai: [{ name: "OPENAI_BASE_URL", value: `${PROXY}/v1`, readBy: ["openai", "@ai-sdk/openai", "@langchain/openai", "py:openai", "py:langchain_openai"] }],
  anthropic: [{ name: "ANTHROPIC_BASE_URL", value: PROXY, readBy: ["@anthropic-ai/sdk", "@ai-sdk/anthropic", "py:anthropic"] }],
  gemini: [{ name: "GOOGLE_GEMINI_BASE_URL", value: PROXY, readBy: ["@google/genai", "py:google.genai", "py:google"] }],
  groq: [{ name: "GROQ_BASE_URL", value: PROXY, readBy: ["groq-sdk", "py:groq"] }],
  perplexity: [{ name: "PERPLEXITY_BASE_URL", value: PROXY, readBy: ["@perplexity-ai/perplexity_ai", "py:perplexity"] }],
  firecrawl: [{ name: "FIRECRAWL_API_URL", value: PROXY, readBy: ["@mendable/firecrawl-js", "firecrawl", "py:firecrawl"] }],
  resend: [{ name: "RESEND_BASE_URL", value: PROXY, readBy: ["resend"] }, { name: "RESEND_API_URL", value: PROXY, readBy: ["py:resend"] }]
};
var commandLines = {
  cloudflare: { command: "wrangler", reads: ["CLOUDFLARE_API_TOKEN", "CF_API_TOKEN"], address: { name: "CLOUDFLARE_API_BASE_URL", value: `${PROXY}/client/v4` } },
  supabase: { command: "supabase", reads: ["SUPABASE_ACCESS_TOKEN"], address: null },
  stripe: { command: "stripe", reads: ["STRIPE_API_KEY"], address: null },
  github: { command: "gh", reads: ["GH_TOKEN", "GITHUB_TOKEN"], address: null },
  vercel: { command: "vercel", reads: ["VERCEL_TOKEN"], address: null }
};
function plugOf(service, custom = null) {
  const from = service === "aws" ? "https://*.amazonaws.com" : getService(service, custom).origin;
  return { from, to: PROXY, env: (addresses[service] ?? []).map(({ name, value }) => ({ name, value })) };
}

// ../../packages/core/src/prompt.ts
var CLI_VERSION = "1.4.0";
var COMMAND = `npx -y https://fendkey.com/cli-${CLI_VERSION}.tgz`;
var TOOL_PAGE = { fr: "https://fendkey.com/fr/outil/", en: "https://fendkey.com/tool/" };
var TOOL_CODE = "https://fendkey.com/cli-source.txt";
var MCP_ADDRESS = "https://proxy.fendkey.com/mcp";
var connectPrompt = {
  fr: `Branche-toi sur FendKey, pour utiliser mes services sans jamais voir mes cl\xE9s. Je ne suis pas d\xE9veloppeur : occupe-toi de la technique, et ne me demande ni cl\xE9 ni jeton.

1. Ajoute le serveur MCP \xAB fendkey \xBB, \xE0 l\u2019adresse ${MCP_ADDRESS}
   Claude Code : claude mcp add --transport http --scope user fendkey ${MCP_ADDRESS}
   Codex : codex mcp add fendkey --url ${MCP_ADDRESS}
   Un autre outil : dans ses r\xE9glages MCP.
2. Ouvre sa page de connexion, et laisse-moi jusqu\u2019\xE0 10 minutes.
   Claude Code : claude mcp login fendkey
   Codex : codex mcp login fendkey
   La page montre un code. Je le tape dans FendKey et je choisis les cl\xE9s.
3. Quand c\u2019est fait, dis-moi comment te relancer pour que tu voies mes services.`,
  en: `Connect yourself to FendKey, to use my services without ever seeing my keys. I am not a developer: take care of the technical side, and never ask me for a key or a token.

1. Add the MCP server \u201Cfendkey\u201D, at the address ${MCP_ADDRESS}
   Claude Code: claude mcp add --transport http --scope user fendkey ${MCP_ADDRESS}
   Codex: codex mcp add fendkey --url ${MCP_ADDRESS}
   Another tool: in its MCP settings.
2. Open its sign-in page, and give me up to 10 minutes.
   Claude Code: claude mcp login fendkey
   Codex: codex mcp login fendkey
   The page shows a code. I type it in FendKey and pick the keys.
3. Once it is done, tell me how to restart you so that you can see my services.`
};

// ../../packages/core/src/guide.ts
var refusals = {
  not_allowed: "The rules of this key do not allow this method on this path.",
  key_blocked: "This key is frozen, or was replaced. Its owner sees which in FendKey, and only they can open it again.",
  plan_limit: "This FendKey account has used its requests for the month. Its owner can reopen its keys at https://app.fendkey.com/plan.",
  unknown_place: "This key only works from the places its owner knows, and this is not one of them. An agent that runs online rarely is: its address changes.",
  rate_limited: "Too many requests for the limit of this key. Wait a minute.",
  session_quota_exceeded: "This key has been opened as many times as its owner allows in a day.",
  amount_exceeded: "The amount is above what this key may send in one request.",
  daily_amount_exceeded: "The amount goes beyond what this key may send in a day.",
  amount_required: "State the amount. A refund without one would give everything back.",
  currency_mismatch: "This key works in another currency.",
  expand_forbidden: "This key may not use `expand`, which reads more than its rules cover. Ask for each object on its own path.",
  embed_forbidden: "This key may not read other tables through `select`, such as `select=*,orders(*)`, which reads more than its rules cover. Ask for each table on its own path.",
  secret_in_answer: "The answer would hold a key or a password. No rule can allow it.",
  not_a_page: "A browser asked for this address as a page. A FendKey key works from an app, a script or an agent, not from the address bar.",
  https_required: "Use https://. This request, and its key, were readable on the way: replace the key."
};
var others = Object.keys(catalogue).filter((service) => service !== "custom");
var rows = others.map((service) => {
  const lines = (addresses[service] ?? []).map(({ name, value, readBy }) => `\`${name}=${value}\`${readBy.every((one) => one.startsWith("py:")) ? " in Python" : ""}`);
  return `| \`${service}\` | ${catalogue[service].label} | ${plugOf(service).from} | ${lines.join(", ")} |`;
});
var agentGuide = `# FendKey: how to use a FendKey key

FendKey keeps real API keys out of projects and agents. A key that starts with \`fendkey_\` stands in for a real one. FendKey checks each request against the rules set by the key's owner, adds the real key, and passes the request on to the service.

## In short

1. The key names its service: \`fendkey_<service>_v1_\u2026\`. A key \`fendkey_stripe_v1_\u2026\` is for Stripe.
2. Send the request you would send to that service, to ${PROXY} instead. Same method, path, query, headers and body.
3. Put the FendKey key where the real key would go: in the same header, or in the same parameter of the address, such as \`?key=\` for Google Maps.

\`\`\`sh
# Stripe: https://api.stripe.com/v1/balance becomes
curl ${PROXY}/v1/balance -H "Authorization: Bearer $STRIPE_SECRET_KEY"
\`\`\`

${PROXY} is the only address for FendKey keys. https://api.fendkey.com serves the FendKey app and does not take them.

## With an official library

Change its address, and keep the rest of the code. Some libraries read it from the environment: then one line in the \`.env\` is enough.

| Service in the key | Name | Address to replace with ${PROXY} | Line for the \`.env\`, with the official library |
| --- | --- | --- | --- |
${rows.join("\n")}

- Stripe in JavaScript: \`new Stripe(key, { host: "${new URL(PROXY).host}" })\`.
- AWS: the FendKey key is the access key id, and the secret can be any text. Set the client's endpoint to ${PROXY}, and \`forcePathStyle: true\` for S3.
- \`custom\`: an API that the owner described in FendKey. The key does not say which one: ask them.

Command lines read the same keys, and most only talk to their own service:

- Wrangler needs \`${commandLines.cloudflare.address.name}=${commandLines.cloudflare.address.value}\` beside the key. It cannot send the files of a site (Pages, or a Worker with assets) with a FendKey key: that takes the real one.
- ${Object.values(commandLines).filter(({ address }) => !address).map(({ command }) => `\`${command}\``).join(", ")}: they do not work with a FendKey key. Call the API of the service instead, or ask the owner.

Requests go over HTTPS, from a server or a computer. Streamed answers work. WebSockets do not, nor do calls from a web page.

You can add the header \`X-FendKey-Reason\` with a few words on why you make the request: the owner reads it in their history.

## When a request is refused

An answer from FendKey itself looks like \`{"error":{"type":"fendkey_error","code":"\u2026","message":"\u2026"}}\`. The request was then not sent, except where the message says otherwise. Any other error comes from the service.

| Code | Meaning |
| --- | --- |
| \`invalid_key\` | The key is missing, incomplete or unknown, or another credential was sent beside it. |
${Object.entries(refusals).map(([code, meaning]) => `| \`${code}\` | ${meaning} |`).join("\n")}
| \`upstream_unreachable\` | The service did not answer. It may have done what was asked: check before you send it again. |

The rules are the owner's choice. Do not try other paths to find what is allowed: a refusal can freeze the key and alert the owner on their phone. Tell the owner which request was refused and why it is needed. They change the rules in FendKey.

A key that is not used leaves no trace: if you get the result another way, such as the service's website, your own key or a file found online, say so. The owner would otherwise believe that FendKey watched it.

## When the request does not leave your environment

Many agents run where the network is closed. The error then comes from there and not from FendKey: \`CONNECT tunnel failed, response 403\`, \`host_not_allowed\`, \`Could not resolve host\`, a timeout. The key is fine. Tell the person which address to allow, \`${new URL(PROXY).host}\`, and where:

- Claude Code on the web: the settings of the environment, *Network access*, *Limited*, then add it to *Allowed domains*. It applies within about a minute, or in a new session. The key itself can go in the *Network secrets* of the same page, for that address: it then never appears in the conversation.
- Codex on a computer: approve the command when it asks, or set \`network_access = true\` under \`[sandbox_workspace_write]\` in its configuration.
- Codex in the cloud: the internet access of the environment. Add the address, and allow every HTTP method if the key does more than read.
- Another tool: its list of allowed domains.

## When the service refuses the key

FendKey passes on the service's own answer, without \`fendkey_error\`.

- It speaks of an IP address, such as \`API_KEY_IP_ADDRESS_BLOCKED\` at Google: the real key only works from addresses its owner listed. FendKey has no address of its own: it calls from those of Cloudflare, which many others use and which can change. Do not add the one in the error message. The owner makes a second key for FendKey where the first was made, or removes that limit, and limits the key by API or by permission there instead.
- It speaks of a website or a referrer, such as \`API_KEY_HTTP_REFERRER_BLOCKED\`: same thing. A key made for web pages does not work from a server.
- It says that the key is invalid: the real key was revoked, or pasted wrong. The owner changes the real key in FendKey, and the FendKey key stays the same.

The same in the words of a person, to share with the owner: https://fendkey.com/help/ in English, https://fendkey.com/fr/aide/ in French.

## Taking care of the key

- It is a real credential: whoever holds it can use it within its rules. Keep it in an environment variable or an ignored \`.env\` file.
- Never print it, commit it, or put it in a web page or a mobile app.
- Send it to ${PROXY} and nowhere else.
- If it leaked, tell the owner: they freeze it or replace it in FendKey, and the real key does not change.

## Before you run the FendKey tool

\`${COMMAND}\` moves the real keys of a project to its owner's vault. Being careful with it is right: ${TOOL_PAGE.en} says what it reads, sends and changes, and who makes it. ${TOOL_CODE} is its code. If your rules forbid you to run a downloaded program, let the owner type the commands, and do the rest.

## Without a key

An agent can also use the owner's services without holding any key, through the MCP server ${MCP_ADDRESS}. The owner approves it once, with a code.

- Claude Code: \`claude mcp add --transport http --scope user fendkey ${MCP_ADDRESS}\`, then \`claude mcp login fendkey\`
- Codex: \`codex mcp add fendkey --url ${MCP_ADDRESS}\`, then \`codex mcp login fendkey\`

FendKey is made for people who are not all developers: tell them simply what you changed. Their dashboard: https://app.fendkey.com
`;

// ../mobile/src/lib/api.ts
var ApiError = class extends Error {
  // Written out in full: Node runs this file as is for the command line, and knows no shorter form.
  status;
  code;
  details;
  constructor(status, code, details) {
    super(code);
    this.status = status;
    this.code = code;
    this.details = details;
  }
};
function createApi({ baseUrl, getToken, onSignedOut, prove, sign, held, ownerKey, language, fetch: send = fetch }) {
  async function request(method, path, body, again = false, signature) {
    const token = getToken();
    const proof = signature ?? ((method !== "GET" || again) && !path.startsWith("/proof") ? held?.() : null);
    let response;
    try {
      response = await send(baseUrl + path, {
        method,
        // The session is the token alone. Cookies must not come back on their own.
        credentials: "omit",
        headers: {
          ...body === void 0 ? {} : { "content-type": "application/json" },
          ...token ? { authorization: `Bearer ${token}` } : {},
          ...language ? { "accept-language": language } : {},
          ...proof ? { "x-fendkey-proof": btoa(JSON.stringify(proof)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "") } : {}
        },
        body: body === void 0 ? void 0 : JSON.stringify(body),
        signal: AbortSignal.timeout(15e3)
      });
    } catch {
      throw new ApiError(0, "offline");
    }
    if (response.ok) return response;
    if (response.status === 401 && token) onSignedOut();
    const answer = await response.json().catch(() => null);
    const code = answer?.error?.code ?? answer?.code ?? (response.status === 429 ? "too_many_requests" : "unknown");
    if (code === "proof_required" && prove && !again && await prove()) return request(method, path, body, true);
    if (code === "signature_required" && sign && !signature) return request(method, path, body, true, await sign() ?? await Promise.reject(new ApiError(403, "proof_required")));
    throw new ApiError(response.status, code, answer?.error?.details ?? answer);
  }
  const json = async (method, path, body) => (await request(method, path, body)).json();
  const signed = async () => ({ proof: await sign?.() ?? await Promise.reject(new ApiError(0, "cancelled")) });
  const opening = async () => ownerKey ? { ownerKey: await ownerKey() } : {};
  const page = (before) => before ? `?before=${before}` : "";
  async function partly(method, path, body, count) {
    try {
      return await json(method, path, body);
    } catch (error) {
      const answer = error instanceof ApiError ? error.details : null;
      if (typeof answer?.[count] === "number" && Array.isArray(answer.failed)) return answer;
      throw error;
    }
  }
  return {
    /** Without a captcha, a code only goes to an account that exists, and the answer does not say so. */
    requestCode: (email, captcha) => request("POST", "/auth/email-otp/send-verification-otp", { email, type: "sign-in", ...captcha && { captcha } }),
    /** Returns the session token. */
    async signIn(email, otp) {
      const response = await request("POST", "/auth/sign-in/email-otp", { email, otp });
      const token = response.headers.get("set-auth-token");
      if (!token) throw new ApiError(response.status, "no_token");
      return token;
    },
    signOut: () => request("POST", "/auth/sign-out", {}),
    me: () => json("GET", "/me"),
    plan: () => json("GET", "/billing"),
    offers: () => json("GET", "/billing/prices"),
    /** Both give the address of a page of Stripe. */
    /** `cap` and `acceptsTerms`: for a first subscription. */
    checkout: (plan, interval, locale, first) => json("POST", "/billing/checkout", { plan, interval, locale, ...first }),
    /** More takes the passkey, less does not. */
    setExtra: (cap) => json("PUT", "/billing/extra", { cap }),
    billing: () => json("GET", "/billing/details"),
    /** `to`: straight to one thing, or else the whole of Stripe's page. */
    billingPortal: (locale, to) => json("POST", "/billing/portal", { locale, to }),
    cancelPlan: () => json("POST", "/billing/cancel"),
    /** Paying again takes the passkey. */
    resumePlan: () => json("POST", "/billing/resume"),
    withdraw: (name) => json("POST", "/billing/withdraw", { name }),
    // The owner's passkey. Screens go through `useSession`, not through these.
    /** `needsOwnerKey`: only a device that has the key of the vault may go on, or the code that brings it back would be lost. */
    newPasskey: () => json("POST", "/passkeys/new"),
    /**
     * The first one comes with the key of the vault. `ownerKey`: this device has it already, and a new recovery code must
     * open it. `unlock`: what the passkey computed, for it to open that key on the owner's next device. `device`: the token
     * of `askAsDevice`, when another device said yes.
     */
    savePasskey: (answer, more = {}) => json("POST", "/passkeys", { passkey: answer, ...more }),
    newProof: () => json("POST", "/proof/new"),
    /** Comes with the key of the vault when the passkey opens it, and `ownerKey` was not sent. */
    sendProof: (answer, more = {}) => json("POST", "/proof", { ...answer, ...more }),
    dropProof: () => request("DELETE", "/proof"),
    passkeys: async () => (await json("GET", "/passkeys")).passkeys,
    /** Asks for Face ID by itself, as `newRecoveryCode` does: no `confirmOwner` before. Refused with "last_passkey" when it is the only one. */
    deletePasskey: async (id) => request("DELETE", `/passkeys/${encodeURIComponent(id)}`, await signed()),
    /** The phone is lost: signs out every other device and forgets every passkey. "wrong_code" otherwise. */
    recover: (code) => json("POST", "/me/recover", { code }),
    /** The former code stops working. The new one is returned this one time. */
    newRecoveryCode: async () => {
      const kept = await opening();
      return (await json("POST", "/me/recovery-code", { ...kept, ...await signed() })).recoveryCode;
    },
    /** The key of a vault that has none yet. "owner_key_elsewhere": another device has it. */
    newOwnerKey: () => json("POST", "/me/owner-key", {}),
    /** The same key again. "wrong_code", or "owner_key_lost" when the code is older than the key. */
    findOwnerKey: (code) => json("POST", "/me/owner-key", { code }),
    /** Both are lost: another key, and nothing new from what was stored until now. Asks for Face ID by itself. */
    restartVault: async () => json("POST", "/me/owner-key", { restart: true, ...await signed() }),
    /** The owner wrote it down: `me().recoveryKept` becomes true. */
    keepRecoveryCode: () => request("POST", "/me/recovery-code/kept"),
    signOutOthers: () => json("POST", "/me/sign-out-others"),
    /** What the computer that shows this code asks for. "unknown_code" when it expired, was used, or never existed. */
    findComputer: (code) => json("POST", "/computers/find", { code }),
    /** Lets it do that, and nothing else, for a quarter of an hour. `agent`: for "connect", its name and the keys it may use. */
    approveComputer: async (code, agent) => request("POST", "/computers/approve", { code, ...agent && { agent }, ...await opening() }),
    /** This device cannot use the owner's passkey: it shows `code`, to type on one that can. Then it may create its own. */
    askAsDevice: () => json("POST", "/devices"),
    /** This device no longer asks. */
    dropDeviceAsk: () => request("DELETE", "/devices"),
    deviceState: async () => (await json("GET", "/devices/me")).state,
    /** Once approved: the key of the vault, for this device too. `token` is what `askAsDevice` gave. */
    takeOwnerKey: (token) => json("POST", "/devices/key", { token }),
    /** For a device that is trusted: another one that shows a code right now. */
    deviceWaiting: async () => (await json("GET", "/devices/waiting")).waiting,
    /** It is not theirs: signs it out. "not_found" when it is gone already. */
    refuseDevice: (id) => request("POST", "/devices/refuse", { id }),
    /** Asks for Face ID by itself, for this one device. */
    approveDevice: async (code) => {
      const kept = await opening();
      return request("POST", "/devices/approve", { code, ...kept, ...await signed() });
    },
    /** The three below are for the computer itself, which has no account: `token` is its only right, `code` is what it shows. */
    askAsComputer: (action, count) => json("POST", "/computers", { action, count }),
    computerState: () => json("GET", "/computers/me"),
    leaveComputer: () => request("DELETE", "/computers/me"),
    /**
     * Closes the account: every FendKey key stops, and everything is erased, history included. Nothing can be undone.
     * "account_not_deleted" means that a key could not be reached: the account still exists, and trying again is safe.
     */
    deleteAccount: () => request("DELETE", "/me"),
    places: () => json("GET", "/me/places"),
    /** "It is me": from there, an access that opens sends no alert. Without `logId`: from here. */
    trustPlace: (logId) => request("POST", "/me/places", { logId }),
    forgetPlace: (id) => request("DELETE", `/me/places/${id}`),
    mute: (minutes) => json("PUT", "/me/mute", { minutes }),
    /** Of the notifications and the emails. The screens have their own: see `loadLang`. */
    setLanguage: (locale) => request("PUT", "/me/language", { locale }),
    /** `locale` is the language of the notifications. */
    setPushToken: (pushToken, locale) => request("PUT", "/me/push-token", { pushToken, locale }),
    keys: async () => (await json("GET", "/keys")).keys,
    /** Refused with "plan_limit" (402) when the free plan is full. */
    createKey: async (input) => json("POST", "/keys", { ...input, ...!input.entryKey && await opening() }),
    /** The former key dies at once, for good. The new one is returned this one time. */
    replaceKey: async (id) => json("POST", `/keys/${id}/replace`, await opening()),
    /**
     * Same thing for the keys found in a leaked file, given by their hashes. Keys that were cut stay cut (`blocked`).
     * `superseded`: already replaced, and left alone unless `again`. `failed`: unknown, or not replaced.
     */
    replaceKeys: (hashes, attempt, again = false) => json("POST", "/keys/replace", { hashes, attempt, again }),
    /**
     * After a leak: every former key dies, new ones take over at once and are never shown. MCP agents keep working, and
     * the keys that were cut are on again. Projects need `fendkey replace` on the Mac. `failed`: ids to send again.
     */
    async regenerate(ids, onProgress = () => {
    }) {
      const total = { regenerated: 0, failed: [] };
      const kept = await opening();
      for (let i = 0; i < ids.length; i += 20) {
        const batch = ids.slice(i, i + 20);
        try {
          const answer = await partly("POST", "/keys/regenerate", { ids: batch, ...kept }, "regenerated");
          total.regenerated += answer.regenerated;
          total.failed.push(...answer.failed);
        } catch (error) {
          if (!total.regenerated) throw error;
          total.failed.push(...ids.slice(i));
          break;
        }
        onProgress(Math.min(i + 20, ids.length));
      }
      return total;
    },
    deleteKey: (id) => request("DELETE", `/keys/${id}`),
    /** Changes the real key behind every FendKey key of this vault entry. `failed`: keys that still use the former one. */
    changeRealKey: async (vaultId, realKey) => partly("PUT", `/vault/${vaultId}/key`, { realKey, ...await opening() }, "updated"),
    /** Refused with "vault_in_use" while a key still uses it. */
    deleteVault: (id) => request("DELETE", `/vault/${id}`),
    /** Replaces the whole policy: start from the key's current one. Applies to the very next request. */
    updateKey: (id, changes) => json("PATCH", `/keys/${id}`, changes),
    setSensitive: (id, sensitive) => json("PATCH", `/keys/${id}`, { sensitive }),
    block: (id) => json("POST", `/keys/${id}/block`),
    unblock: (id) => json("POST", `/keys/${id}/unblock`),
    /**
     * Cuts everything, or the sensitive keys. Returns the keys that are STILL OPEN, to be shown to the owner.
     * Any other failure throws: the app must then say that nothing is confirmed.
     */
    blockMany: (scope) => partly("POST", "/keys/block", { scope }, "blocked"),
    /** Turns back on what `blockMany` cut. Keys locked by FendKey, or cut one by one, stay off. */
    unblockMany: (scope) => partly("POST", "/keys/unblock", { scope }, "unblocked"),
    keyActivity: async (id, before) => (await json("GET", `/keys/${id}/activity${page(before)}`)).activity,
    /** The hours of a key with calls, in order. `from` and `to` in milliseconds, 92 days apart at most. */
    keyUsage: async (id, from, to) => (await json("GET", `/keys/${id}/usage?from=${from}&to=${to}`)).hours,
    /** The same for all of the keys together. */
    usage: async (from, to) => (await json("GET", `/usage?from=${from}&to=${to}`)).hours,
    activity: async (before) => (await json("GET", `/activity${page(before)}`)).activity,
    services: async () => (await json("GET", "/services")).services,
    presets: async () => (await json("GET", "/services")).presets,
    vault: async () => (await json("GET", "/vault")).vault,
    /** `entryKey` makes FendKey keys from it, for a computer that has not the owner's. */
    async addToVault(input) {
      await opening();
      return json("POST", "/vault", input);
    },
    agents: async () => (await json("GET", "/agents")).agents,
    createAgent: async (label, keyIds) => json("POST", "/agents", { label, keyIds, ...await opening() }),
    /** `gains`: a key is added. Taking one away works from any device. */
    setAgentKeys: async (id, keyIds, gains) => json("PUT", `/agents/${id}/keys`, { keyIds, ...gains && await opening() }),
    deleteAgent: (id) => request("DELETE", `/agents/${id}`)
  };
}

// src/elsewhere.ts
import { readFile as readFile3 } from "node:fs/promises";
import { join as join3 } from "node:path";

// src/env-file.ts
import { randomUUID } from "node:crypto";
import { chmod, readdir, readFile, realpath, rename, rm, stat, writeFile } from "node:fs/promises";
import { basename, dirname, join } from "node:path";
var LINE = /^(\s*(?:export\s+)?([A-Za-z_][\w.]*)\s*=\s*)(?:"([^"\\\n]*)"|'([^'\n]*)'|([^\s"'#][^\s#]*))(\s*(?:#.*)?)$/;
function parseEnv(text) {
  return text.split("\n").flatMap((line) => {
    const match = LINE.exec(line.replace(/\r$/, ""));
    return match ? [{ name: match[2], value: match[3] ?? match[4] ?? match[5] ?? "" }] : [];
  });
}
function rewriteEnv(text, change, added2 = []) {
  const lines = text.split("\n").map((raw) => {
    const line = raw.replace(/\r$/, "");
    const match = LINE.exec(line);
    if (!match) return raw;
    const [, start = "", name = "", double, single, bare = "", end = ""] = match;
    const next = change({ name, value: double ?? single ?? bare });
    if (next === void 0) return raw;
    const quote = double !== void 0 ? '"' : single !== void 0 ? "'" : "";
    return start + quote + next + quote + end + (raw.endsWith("\r") ? "\r" : "");
  });
  if (!added2.length) return lines.join("\n");
  const body = lines.join("\n");
  const extra = added2.map(({ name, value }) => `${name}=${value}
`).join("");
  return body + (body === "" || body.endsWith("\n") ? "" : "\n") + extra;
}
function removeVariables(text, names) {
  return text.split("\n").filter((raw) => !names.has(LINE.exec(raw.replace(/\r$/, ""))?.[2] ?? "")).join("\n");
}
var ENV_FILE = /^\.(env|dev\.vars)(\.[\w-]+)*$/;
var TEMPLATE = /\.(example|sample|template|dist|defaults?)$/;
var SKIPPED = /* @__PURE__ */ new Set(["node_modules", "Library", "AppData", "vendor", "dist", "build", "Pods"]);
var isEnvFile = (name) => ENV_FILE.test(name) && !TEMPLATE.test(name);
async function findEnvFiles(paths) {
  const found = /* @__PURE__ */ new Set();
  const walk = async (folder) => {
    const entries = await readdir(folder, { withFileTypes: true }).catch(() => []);
    await Promise.all(entries.map(async (entry) => {
      const path = join(folder, entry.name);
      if (entry.isFile() && isEnvFile(entry.name)) found.add(path);
      if (entry.isDirectory() && !entry.name.startsWith(".") && !SKIPPED.has(entry.name)) await walk(path);
    }));
  };
  for (const path of paths) {
    if ((await stat(path)).isDirectory()) await walk(path);
    else found.add(await realpath(path));
  }
  return [...found].sort();
}
async function openForUpdate(path) {
  const { mode } = await stat(path);
  const text = await readFile(path, "utf8");
  const draft = join(dirname(path), `.${basename(path)}.${randomUUID()}.tmp`);
  await writeFile(draft, "", { mode: 384 });
  return {
    text,
    // Empty, or a copy of what was just written: failing to remove it must not hide what happened before.
    discard: () => rm(draft, { force: true }).catch(() => {
    }),
    /** Applies the change to the file as it is now: an editor may have saved it in the meantime. */
    async save(change) {
      await writeFile(draft, change(await readFile(path, "utf8")), { mode: 384 });
      await chmod(draft, mode & 511);
      await rename(draft, path);
    }
  };
}

// src/plan.ts
import { basename as basename3, dirname as dirname3 } from "node:path";

// src/project.ts
import { readdir as readdir2, readFile as readFile2, stat as stat2 } from "node:fs/promises";
import { basename as basename2, dirname as dirname2, join as join2 } from "node:path";
var SOURCE = /\.(?:[cm]?[jt]sx?|py|vue|svelte|astro)$/;
var SCRIPT = /\.(?:sh|bash|zsh)$|^(?:package\.json|Makefile|wrangler\.(?:toml|jsonc?))$/;
var WRANGLER = /^wrangler\.(?:toml|jsonc?)$/;
var SKIPPED2 = /* @__PURE__ */ new Set(["node_modules", "Library", "vendor", "dist", "build", "Pods", "venv", "env", "__pycache__", "coverage"]);
var MAX_FILES = 3e3;
var MAX_BYTES = 5e5;
var MAX_LINE = 2e3;
var JS_IMPORT = /(?:\bfrom\s*|\bimport\s*\(?\s*|\brequire\s*\(\s*)["']([^"'\n]+)["']/g;
var PYTHON_IMPORT = /^\s*(?:from|import)\s+([\w.]+)/gm;
var SITE_SETTINGS = /^\s*\[(?:[\w.-]+\.)?(?:assets|site)\]|^\s*(?:assets|site)\s*=|pages_build_output_dir|"(?:assets|site)"\s*:/m;
var SITE_COMMAND = /\bwrangler(?:@[^\s"'`]+)?["'`]?[\s,]+["'`]?pages\b|\bwrangler\b[^\n]{0,300}--(?:assets|site)\b/;
var SITE_FRAMEWORK = /"(?:nuxt|nitro|nitropack|vinext|@(?:opennextjs|astrojs|react-router|remix-run)\/cloudflare|@cloudflare\/(?:vite-plugin|next-on-pages|kv-asset-handler)|@sveltejs\/adapter-cloudflare(?:-workers)?)"\s*:/;
var launch = (command) => new RegExp(
  `(?:^\\s*|["'\`]|[;&|(]\\s*|=\\S{0,200}\\s+|\\b(?:npx|bunx|exec|dlx|yarn|pnpm|sudo|then|do)\\b[^\\n;&|]{0,40}?[\\s"'\`])(?:[^\\s"'\`]{0,200}/)?${command}(?:@[^\\s"'\`]{1,40})?(?:["'\`]\\s*,|\\s+(?!(?:as|in|is|of|and|or|if|else|from|instanceof)\\b)[a-z-])`
);
var isSource = ({ file }) => SOURCE.test(file);
async function readProject(envFile) {
  const sources = [];
  let left = MAX_FILES;
  const walk = async (folder) => {
    const entries = await readdir2(folder, { withFileTypes: true }).catch(() => []);
    for (const entry of entries.sort((a, b) => a.name.localeCompare(b.name))) {
      const path = join2(folder, entry.name);
      if (entry.isDirectory() && !entry.name.startsWith(".") && !SKIPPED2.has(entry.name)) await walk(path);
      if (!entry.isFile() || !(SOURCE.test(entry.name) || SCRIPT.test(entry.name)) || --left < 0) continue;
      if (((await stat2(path).catch(() => null))?.size ?? Infinity) > MAX_BYTES) continue;
      sources.push({ file: path, text: await readFile2(path, "utf8").catch(() => "") });
    }
  };
  await walk(dirname2(envFile));
  const libraries = /* @__PURE__ */ new Set();
  for (const { file, text } of sources) {
    if (!SOURCE.test(file)) continue;
    const python = file.endsWith(".py");
    for (const [, name = ""] of text.matchAll(python ? PYTHON_IMPORT : JS_IMPORT)) {
      libraries.add(python ? `py:${name}` : name.split("/").slice(0, name.startsWith("@") ? 2 : 1).join("/"));
    }
  }
  const lines = (wanted, matches) => sources.flatMap(({ file, text }) => {
    if (!text.includes(wanted)) return [];
    return text.split("\n").flatMap((line, i) => matches(line) ? [{ file, line: i + 1 }] : []);
  });
  const settings = sources.filter(({ file }) => WRANGLER.test(basename2(file)));
  return {
    libraries,
    complete: left >= 0,
    find: (wanted) => lines(wanted, (line) => line.includes(wanted)),
    runs(command) {
      const pattern = launch(command);
      const places = lines(command, (line) => line.length <= MAX_LINE && pattern.test(line));
      return command === "wrangler" ? [...places, ...settings.map(({ file }) => ({ file, line: 1 }))] : places;
    },
    wrangler: {
      beside: settings.some(({ file }) => dirname2(file) === dirname2(envFile)),
      sendsFiles: settings.some(({ text }) => SITE_SETTINGS.test(text)) || sources.some(({ file, text }) => SITE_COMMAND.test(text) || basename2(file) === "package.json" && SITE_FRAMEWORK.test(text))
    }
  };
}

// src/plan.ts
var DEAF = {
  gemini: ["@ai-sdk/google", "@google/generative-ai", "py:google.generativeai"],
  groq: ["@ai-sdk/groq"],
  perplexity: ["@ai-sdk/perplexity"]
};
var labelOf = ({ service, custom }) => getService(service, custom ?? null).label;
function planFile(file, text, project) {
  const plan = {
    file,
    text,
    project: basename3(dirname3(file)),
    ready: [],
    needsCode: [],
    kept: [],
    inApp: [],
    exposed: [],
    others: [],
    protectedKeys: 0,
    added: []
  };
  const variables = parseEnv(text);
  const projects = new Set(variables.flatMap(({ value }) => supabaseProject(value)?.origin ?? []));
  const recognize = ({ name, value }) => {
    const supabase = readSupabaseKey(value);
    if (!supabase) return detectSecret(name, value);
    const custom = supabaseProject(supabase.project ?? (projects.size === 1 ? [...projects][0] : ""));
    return custom ? { service: "custom", custom } : "other";
  };
  for (const variable of variables) {
    if (parseVirtualKey(variable.value)) plan.protectedKeys++;
    const secret = recognize(variable);
    if (secret === null) continue;
    if (secret === "other") {
      plan.others.push(variable.name);
      continue;
    }
    const { service } = secret;
    const written = secret.custom ? [] : project.find(new URL(getService(service, null).origin).host);
    const uses = (libraries = []) => libraries.some((library) => project.libraries.has(library));
    const named2 = project.find(variable.name);
    const found = {
      ...variable,
      ...secret,
      places: written.length ? written : named2,
      written: written.length > 0 || service === "cloudflare" && uses(["cloudflare", "py:cloudflare"])
    };
    const addresses2 = (addresses[service] ?? []).filter(({ readBy }) => uses(readBy));
    const isFree = ({ name, value }) => !variables.some((other) => other.name === name && other.value !== value);
    const add = (lines) => {
      for (const { name, value } of lines) if (![...variables, ...plan.added].some((other) => other.name === name)) plan.added.push({ name, value, service });
    };
    if (comesInTwoParts(service)) {
      plan.inApp.push(found);
      continue;
    }
    if (isPublicName(variable.name)) {
      plan.exposed.push(found);
      continue;
    }
    const line = commandLines[service];
    const runs = line ? project.runs(line.command) : [];
    const isRead = line?.reads.includes(variable.name);
    if (line && runs.length && (isRead || named2.some(({ file: script }) => runs.some((place) => place.file === script)))) {
      found.command = { name: line.command, address: line.address, places: runs };
      const inCode = found.written || named2.some(isSource);
      if (line.address ? project.wrangler.sendsFiles : !inCode) plan.kept.push(found);
      else if (!line.address || !isFree(line.address)) plan.needsCode.push(found);
      else {
        const alone = isRead && project.complete && !inCode && project.wrangler.beside && /^\.env(\.local)?$/.test(basename3(file));
        (alone ? plan.ready : plan.needsCode).push(found);
        if (isRead) add([line.address]);
      }
      continue;
    }
    if (addresses2.length && project.complete && !uses(DEAF[service]) && !written.length && addresses2.every(isFree)) {
      plan.ready.push(found);
      add(addresses2);
    } else plan.needsCode.push(found);
  }
  return plan;
}

// src/elsewhere.ts
var SHELL = [".zshrc", ".zshenv", ".zprofile", ".bashrc", ".bash_profile", ".profile", ".env"];
var AI_TOOLS = [
  ".claude.json",
  ".claude/settings.json",
  ".cursor/mcp.json",
  ".codeium/windsurf/mcp_config.json",
  ".gemini/settings.json",
  "Library/Application Support/Claude/claude_desktop_config.json",
  "AppData/Roaming/Claude/claude_desktop_config.json"
];
function* textsOf(value, name = "") {
  if (typeof value === "string") yield { name, value: value.replace(/^Bearer\s+/i, "") };
  else if (value && typeof value === "object") for (const [key, inner] of Object.entries(value)) yield* textsOf(inner, Array.isArray(value) ? name : key);
}
var isKey = (found) => found !== null && found !== "other" && isServiceName(found.service);
async function findElsewhere(root) {
  const read = async (path, parse) => {
    const file = join3(root, path);
    const keys = /* @__PURE__ */ new Map();
    try {
      for (const { name, value } of parse(await readFile3(file, "utf8"))) {
        const found2 = detectSecret(name, value);
        if (isKey(found2)) keys.set(name, labelOf(found2));
      }
    } catch {
    }
    return { file, keys: [...keys].map(([name, label]) => ({ name, label })) };
  };
  const found = await Promise.all([
    ...SHELL.map((path) => read(path, parseEnv)),
    ...AI_TOOLS.map((path) => read(path, (text) => textsOf(JSON.parse(text)))),
    read(".aws/credentials", (text) => text.split("\n").flatMap((line) => {
      const [name = "", value = ""] = line.split("=").map((part) => part.trim());
      return [{ name: name.toUpperCase(), value }];
    }))
  ]);
  return found.filter(({ keys }) => keys.length);
}

// src/words.ts
var many = (n, one, more = `${one}s`) => `${n} ${n > 1 ? more : one}`;
var fr = {
  help: `FendKey : les cl\xE9s API de ton ordinateur, sous ton contr\xF4le.

  scan [dossiers]      cherche les cl\xE9s dans tes projets. Rien n\u2019est modifi\xE9 ni envoy\xE9.
  protect [dossiers]   met les vraies cl\xE9s dans ton coffre, et des cl\xE9s FendKey \xE0 leur place.
  finish               continue une fois le code tap\xE9 sur ton t\xE9l\xE9phone.
  undo [dossiers]      remet les vraies cl\xE9s \xE0 leur place.
  replace [dossiers]   apr\xE8s une fuite : remplace les cl\xE9s FendKey.
  clean                efface les sauvegardes, qui contiennent tes vraies cl\xE9s.

  --code    avec protect : aussi les cl\xE9s dont l\u2019adresse se change dans le code.
  --agent   avec protect : des droits plus serr\xE9s, pour des cl\xE9s qui servent \xE0 un agent IA.
  --again   avec replace : aussi les cl\xE9s d\xE9j\xE0 remplac\xE9es une fois.
  --yes     avec clean : sans poser la question.

Sans dossier, FendKey cherche dans tout ton dossier personnel. Aucune valeur n\u2019est jamais affich\xE9e.`,
  noSuchPath: "Ce dossier ou ce fichier n\u2019existe pas.",
  unreadable: (file) => `Illisible, ignor\xE9 : ${file}`,
  searching: "Recherche en cours\u2026",
  only: (folder) => `Seulement ici : ${folder}`,
  needsCode: "une adresse \xE0 changer dans le code",
  needsLine: (command) => `une ligne \xE0 donner aussi \xE0 ${command}`,
  commandStops: (command) => `la commande ${command} ne marche qu\u2019avec la vraie cl\xE9 : avec la cl\xE9 FendKey, elle s\u2019arr\xEAtera`,
  keptForSite: "laiss\xE9e telle quelle : Wrangler envoie ici les fichiers d\u2019un site, et il lui faut la vraie cl\xE9 pour \xE7a",
  keptForCommand: (command) => `laiss\xE9e telle quelle : la commande ${command} ne marche qu\u2019avec la vraie cl\xE9`,
  inApp: "\xE0 ajouter depuis l\u2019app",
  exposed: "visible par tous dans ton site ou ton app : \xE0 remplacer chez le fournisseur",
  alreadyDone: (n) => `${many(n, "cl\xE9")} d\xE9j\xE0 sous contr\xF4le`,
  others: (names) => `hors FendKey : ${names}`,
  elsewhere: "Aussi trouv\xE9, hors de tes projets. FendKey n\u2019y touche pas : ajoute ces cl\xE9s depuis l\u2019app, puis efface-les d\u2019ici.",
  summary: (files, ready, code) => `${many(files, "fichier")} : ${many(ready, "cl\xE9")} \xE0 prot\xE9ger tout de suite, ${code} avec un changement dans le code.`,
  lookAbove: (names, folder) => `Le dossier au-dessus contient ${names} : ${folder}. Si c\u2019est le m\xEAme projet, cherche l\xE0.`,
  untouched: "Rien n\u2019a \xE9t\xE9 modifi\xE9 ni envoy\xE9.",
  nothingHere: "Aucune cl\xE9 \xE0 prot\xE9ger automatiquement ici.",
  keepRights: "Chaque cl\xE9 garde les droits qu\u2019elle a aujourd\u2019hui. Tu pourras la geler et resserrer ses droits depuis l\u2019app.",
  agentRights: "Chaque cl\xE9 re\xE7oit les droits conseill\xE9s pour son service, et se g\xE8le au premier \xE9cart. Tu pourras les changer depuis l\u2019app.",
  plan: (keys, files) => `${many(keys, "cl\xE9")} dans ${many(files, "fichier")} : la vraie cl\xE9 part dans ton coffre FendKey, une cl\xE9 FendKey la remplace.`,
  goOn: "\xC9cris oui pour continuer :",
  yes: "oui",
  stopped: "Arr\xEAt\xE9. Rien n\u2019a chang\xE9.",
  noRoom: (needed, limit, used) => `Il faut ${many(needed, "cl\xE9 FendKey", "cl\xE9s FendKey")}, et ton offre en permet ${limit}${used ? `, dont ${used} d\xE9j\xE0 utilis\xE9e${used > 1 ? "s" : ""}` : ""}. Rien n\u2019a chang\xE9. Change d\u2019offre sur https://app.fendkey.com/plan, ou prot\xE8ge un seul dossier.`,
  changed: (file) => `${file} a chang\xE9 entre-temps. Relance la commande.`,
  filesLeft: (n) => `${many(n, "fichier n\u2019a pas \xE9t\xE9 modifi\xE9", "fichiers n\u2019ont pas \xE9t\xE9 modifi\xE9s")}.`,
  noneDone: "Aucune cl\xE9 n\u2019a \xE9t\xE9 prot\xE9g\xE9e.",
  done: (keys, files) => `${many(keys, "cl\xE9")} sous contr\xF4le, dans ${many(files, "fichier")}.`,
  codeToDo: "\xC0 changer dans le code, sinon ces cl\xE9s seront refus\xE9es :",
  codeChange({ service, custom }) {
    const { from, to } = plugOf(service, custom);
    const change = `${from} \u2192 ${to}`;
    if (custom) return `${change}, seulement l\xE0 o\xF9 cette cl\xE9 sert : la cl\xE9 publique garde l\u2019adresse d\u2019origine`;
    return service === "stripe" ? `${change} (en JavaScript : new Stripe(cl\xE9, { host: "${new URL(to).host}" }))` : change;
  },
  passLine: (command, line) => `${command} a besoin de la ligne ${line}. Le script qui lui donne la cl\xE9 doit la lui donner aussi`,
  noSiteFiles: "Wrangler ne peut pas envoyer les fichiers d\u2019un site (Pages, ou un Worker avec des fichiers) avec une cl\xE9 FendKey. Pour \xE7a, il lui faut la vraie cl\xE9.",
  afterwards: "Ensuite :",
  after: (backups, codeChanged) => [
    "Relance chaque projet et v\xE9rifie qu\u2019il r\xE9pond.",
    `Un projet ne marche plus ? Ceci remet tout comme avant : ${COMMAND} undo`,
    `Un site d\xE9j\xE0 en ligne garde tes vraies cl\xE9s et continue de marcher : ne change rien chez ton h\xE9bergeur maintenant. ${codeChanged ? "Mais si l\u2019adresse a chang\xE9 dans son code, sa prochaine mise en ligne devra apporter ensemble ce nouveau code et la cl\xE9 FendKey. Jamais l\u2019un sans l\u2019autre." : "Le jour o\xF9 tu veux le faire passer par FendKey, mets-y ensemble la cl\xE9 FendKey et la ligne d\u2019adresse ajout\xE9e au .env. Jamais la cl\xE9 seule."}`,
    `Quand tout marche, efface la sauvegarde, qui contient tes vraies cl\xE9s : ${COMMAND} clean   (${backups})`
  ],
  copiesElsewhere: "Ces fichiers contiennent encore une des vraies cl\xE9s que tu viens de prot\xE9ger. S\u2019ils ne servent plus, efface-les :",
  gained: (shared) => `Ce que tu y gagnes : tu peux geler ces cl\xE9s depuis ton t\xE9l\xE9phone, tu es pr\xE9venu si l\u2019une sert depuis un nouvel endroit, et ton historique montre \xE0 quoi elles servent.${shared ? " Les projets qui partageaient une vraie cl\xE9 ont maintenant chacun la leur : en geler une n\u2019arr\xEAte pas les autres." : ""}`,
  copyLeft: "Attention : une copie de tes vraies cl\xE9s est encore sur cet ordinateur. Elle vient de :",
  day: (date) => `le ${date.toLocaleDateString("fr-FR", { day: "numeric", month: "long", year: "numeric" })}`,
  more: (n) => `et ${many(n, "autre")}`,
  copyErase: `Si ces projets marchent, efface-la : ${COMMAND} clean`,
  // The owner's yes.
  typeCode: (code) => `Dans l\u2019app FendKey, touche \xAB Relier un ordinateur \xBB et tape ce code : ${code}`,
  codeLasts: "Il est valable 15 minutes. Ne le donne \xE0 personne d\u2019autre.",
  waiting: "En attente de ton t\xE9l\xE9phone\u2026",
  thenFinish: `Rien n\u2019a encore chang\xE9. Une fois le code tap\xE9 : ${COMMAND} finish`,
  approved: (account) => `Accord re\xE7u. Compte : ${account}`,
  expired: "Ce code a expir\xE9. Rien n\u2019a chang\xE9. Relance la commande.",
  notYet: `Le code n\u2019a pas encore \xE9t\xE9 tap\xE9 dans l\u2019app. Rien n\u2019a chang\xE9. Relance : ${COMMAND} finish`,
  nothingPending: "Aucune demande en attente. Lance d\u2019abord protect.",
  moreThanAsked: "Il y a plus de cl\xE9s que ce que tu as accept\xE9. Rien n\u2019a chang\xE9. Relance la commande.",
  tokensFound: (n) => `${many(n, "jeton de connexion", "jetons de connexion")} d\u2019agent trouv\xE9 : supprime la connexion dans l\u2019app et cr\xE9es-en une autre.`,
  noFendkeyKey: "Aucune cl\xE9 FendKey dans ces fichiers.",
  willDie: "Les cl\xE9s actuelles seront refus\xE9es aussit\xF4t, partout, y compris chez ton h\xE9bergeur.",
  replaceAsk: (keys, files) => `Remplacer ${many(keys, "cl\xE9 FendKey", "cl\xE9s FendKey")} dans ${many(files, "fichier")} ?`,
  superseded: (n, labels) => `${many(n, "cl\xE9 a d\xE9j\xE0 \xE9t\xE9 remplac\xE9e", "cl\xE9s ont d\xE9j\xE0 \xE9t\xE9 remplac\xE9es")} : ${labels}.`,
  supersededWhy: "Leur rempla\xE7ante sert peut-\xEAtre dans un autre dossier ou chez ton h\xE9bergeur. En faire une nouvelle la coupera l\xE0-bas.",
  againAsk: "En faire une nouvelle quand m\xEAme ?",
  againHow: "Pour en faire une nouvelle quand m\xEAme : la m\xEAme commande avec --again.",
  unchanged: "Rien n\u2019a chang\xE9.",
  unknownKeys: "Aucune de ces cl\xE9s n\u2019appartient \xE0 ton compte, ou elles \xE9taient d\xE9j\xE0 mortes.",
  replaced: (n) => `${many(n, "cl\xE9 remplac\xE9e", "cl\xE9s remplac\xE9es")}. Les anciennes ne marchent plus.`,
  stillCut: (n) => `${many(n, "cl\xE9 reste gel\xE9e", "cl\xE9s restent gel\xE9es")}, comme avant. \xC7a se d\xE9g\xE8le depuis l\u2019app.`,
  notReplaced: (n) => `${many(n, "cl\xE9 n\u2019a pas \xE9t\xE9 remplac\xE9e", "cl\xE9s n\u2019ont pas \xE9t\xE9 remplac\xE9es")} : inconnue de ton compte, ou FendKey n\u2019a pas r\xE9pondu. Relance la commande pour finir.`,
  unwritten: (files, recovery) => `Impossible d\u2019\xE9crire : ${files}. Les nouvelles cl\xE9s sont dans ${recovery}`,
  tellHost: "Un site en ligne se sert d\u2019une de ces cl\xE9s FendKey ? Mets la nouvelle chez ton h\xE9bergeur tout de suite : l\u2019ancienne y est d\xE9j\xE0 refus\xE9e. S\u2019il a ta vraie cl\xE9, ne change rien. Puis relance tes projets.",
  noBackup: "Aucune sauvegarde : il n\u2019y a rien \xE0 remettre.",
  undoAsk: (n) => `Remettre les vraies cl\xE9s dans ${many(n, "fichier")} ?`,
  undone: (keys, files) => `${many(keys, "vraie cl\xE9 remise", "vraies cl\xE9s remises")} dans ${many(files, "fichier")}. Relance tes projets.`,
  undoCode: "\xC0 remettre aussi dans le code, si tu l\u2019avais chang\xE9 :",
  ownAddress: "l\u2019adresse d\u2019origine",
  undoLeft: "Les cl\xE9s FendKey correspondantes ne servent plus : supprime-les depuis l\u2019app.",
  nothingToUndo: "Ces fichiers contiennent d\xE9j\xE0 tes vraies cl\xE9s.",
  cleanAsk: (n) => `${many(n, "sauvegarde contient", "sauvegardes contiennent")} tes vraies cl\xE9s. FendKey ne te les remontrera jamais : apr\xE8s \xE7a, plus de retour en arri\xE8re. Effacer ?`,
  cleanHow: `Pour effacer, une fois que la personne l\u2019a demand\xE9 : ${COMMAND} clean --yes`,
  cleaned: "Sauvegardes effac\xE9es. FendKey ne garde plus aucune vraie cl\xE9 sur cet ordinateur.",
  refused: (code) => `FendKey a refus\xE9 (${code}).`,
  errors: {
    offline: "FendKey ne r\xE9pond pas. V\xE9rifie ta connexion.",
    invalid_real_key: "Cette cl\xE9 n\u2019a pas la forme attendue par le service.",
    unauthorized: "L\u2019accord donn\xE9 sur ton t\xE9l\xE9phone a expir\xE9. Relance la commande.",
    proof_required: "L\u2019accord donn\xE9 sur ton t\xE9l\xE9phone a expir\xE9. Relance la commande.",
    too_many_requests: "Trop de demandes. R\xE9essaie dans une minute.",
    update_required: "Cette version de l\u2019outil est trop ancienne. Copie \xE0 nouveau le prompt depuis l\u2019app FendKey.",
    plan_limit: "Ton offre ne permet pas plus de cl\xE9s.",
    vault_full: "Ton coffre est plein. Supprime les vraies cl\xE9s qui ne servent plus depuis l\u2019app.",
    more_than_agreed: "Cette commande demande plus de cl\xE9s que le nombre accept\xE9 sur le t\xE9l\xE9phone. Relance-la."
  }
};
var en = {
  help: `FendKey: the API keys on your computer, under your control.

  scan [folders]      looks for keys in your projects. Nothing is changed or sent.
  protect [folders]   puts the real keys in your vault, and FendKey keys in their place.
  finish              goes on once the code is typed on your phone.
  undo [folders]      puts the real keys back.
  replace [folders]   after a leak: replaces the FendKey keys.
  clean               erases the backups, which hold your real keys.

  --code    with protect: also the keys whose address changes in the code.
  --agent   with protect: tighter rights, for keys that an AI agent uses.
  --again   with replace: also the keys already replaced once.
  --yes     with clean: without asking.

Without a folder, FendKey looks in your whole home folder. No value is ever shown.`,
  noSuchPath: "This folder or file does not exist.",
  unreadable: (file) => `Unreadable, skipped: ${file}`,
  searching: "Looking\u2026",
  only: (folder) => `Only here: ${folder}`,
  needsCode: "an address to change in the code",
  needsLine: (command) => `a line to give to ${command} too`,
  commandStops: (command) => `the ${command} command only works with the real key: with the FendKey key, it will stop`,
  keptForSite: "left as it is: Wrangler sends the files of a site here, and needs the real key for that",
  keptForCommand: (command) => `left as it is: the ${command} command only works with the real key`,
  inApp: "to add from the app",
  exposed: "visible to everyone in your site or app: replace it at the provider",
  alreadyDone: (n) => `${many(n, "key")} already under control`,
  others: (names) => `not for FendKey: ${names}`,
  elsewhere: "Also found, outside your projects. FendKey leaves these alone: add them from the app, then erase them here.",
  summary: (files, ready, code) => `${many(files, "file")}: ${many(ready, "key")} to protect right away, ${code} with a change in the code.`,
  lookAbove: (names, folder) => `The folder above holds ${names}: ${folder}. If it is the same project, look there.`,
  untouched: "Nothing was changed or sent.",
  nothingHere: "No key to protect automatically here.",
  keepRights: "Each key keeps the rights it has today. You can freeze it and narrow its rights from the app.",
  agentRights: "Each key gets the rights suggested for its service, and locks at the first step outside. You can change them from the app.",
  plan: (keys, files) => `${many(keys, "key")} in ${many(files, "file")}: the real key goes to your FendKey vault, a FendKey key takes its place.`,
  goOn: "Type yes to go on:",
  yes: "yes",
  stopped: "Stopped. Nothing changed.",
  noRoom: (needed, limit, used) => `This takes ${many(needed, "FendKey key")}, and your plan allows ${limit}${used ? `, ${used} already in use` : ""}. Nothing changed. Change your plan at https://app.fendkey.com/plan, or protect a single folder.`,
  changed: (file) => `${file} changed in the meantime. Run the command again.`,
  filesLeft: (n) => `${many(n, "file was not changed", "files were not changed")}.`,
  noneDone: "No key was protected.",
  done: (keys, files) => `${many(keys, "key")} under control, in ${many(files, "file")}.`,
  codeToDo: "To change in the code, or these keys will be refused:",
  codeChange({ service, custom }) {
    const { from, to } = plugOf(service, custom);
    const change = `${from} \u2192 ${to}`;
    if (custom) return `${change}, only where this key is used: the public key keeps the original address`;
    return service === "stripe" ? `${change} (in JavaScript: new Stripe(key, { host: "${new URL(to).host}" }))` : change;
  },
  passLine: (command, line) => `${command} needs the line ${line}. The script that gives it the key must give it that line too`,
  noSiteFiles: "Wrangler cannot send the files of a site (Pages, or a Worker with assets) with a FendKey key. For that, it needs the real key.",
  afterwards: "Next:",
  after: (backups, codeChanged) => [
    "Start each project again and check that it answers.",
    `A project stopped working? This puts everything back: ${COMMAND} undo`,
    `A site already online keeps your real keys and keeps working: change nothing at your hosting provider now. ${codeChanged ? "But if the address changed in its code, that new code and the FendKey key must go online together next time. Never one without the other." : "The day you want it to go through FendKey, set the FendKey key there together with the address line added to the .env. Never the key alone."}`,
    `Once everything works, erase the backup, which holds your real keys: ${COMMAND} clean   (${backups})`
  ],
  copiesElsewhere: "These files still hold one of the real keys you just protected. If they are of no more use, erase them:",
  gained: (shared) => `What you gain: you can freeze these keys from your phone, you are told if one is used from a new place, and your history shows what they are used for.${shared ? " Projects that shared one real key now have one each: freezing one does not stop the others." : ""}`,
  copyLeft: "Careful: a copy of your real keys is still on this computer. It comes from:",
  day: (date) => date.toLocaleDateString("en-US", { day: "numeric", month: "long", year: "numeric" }),
  more: (n) => `and ${many(n, "other")}`,
  copyErase: `If these projects work, erase it: ${COMMAND} clean`,
  typeCode: (code) => `In the FendKey app, tap "Link a computer" and type this code: ${code}`,
  codeLasts: "It is valid for 15 minutes. Give it to nobody else.",
  waiting: "Waiting for your phone\u2026",
  thenFinish: `Nothing has changed yet. Once the code is typed: ${COMMAND} finish`,
  approved: (account) => `Approved. Account: ${account}`,
  expired: "This code expired. Nothing changed. Run the command again.",
  notYet: `The code was not typed in the app yet. Nothing changed. Run again: ${COMMAND} finish`,
  nothingPending: "Nothing is waiting. Run protect first.",
  moreThanAsked: "There are more keys than you agreed to. Nothing changed. Run the command again.",
  tokensFound: (n) => `${many(n, "agent token")} found: delete the connection in the app and create another.`,
  noFendkeyKey: "No FendKey key in these files.",
  willDie: "The current keys will be refused at once, everywhere, including at your hosting provider.",
  replaceAsk: (keys, files) => `Replace ${many(keys, "FendKey key")} in ${many(files, "file")}?`,
  superseded: (n, labels) => `${many(n, "key was already replaced", "keys were already replaced")}: ${labels}.`,
  supersededWhy: "Its successor may be in use in another folder or at your hosting provider. Making a new one will stop it there.",
  againAsk: "Make a new one anyway?",
  againHow: "To make a new one anyway: the same command with --again.",
  unchanged: "Nothing changed.",
  unknownKeys: "None of these keys belongs to your account, or they were already dead.",
  replaced: (n) => `${many(n, "key")} replaced. The former ones no longer work.`,
  stillCut: (n) => `${many(n, "key stays", "keys stay")} frozen, as before. You unfreeze from the app.`,
  notReplaced: (n) => `${many(n, "key was not replaced", "keys were not replaced")}: unknown to your account, or FendKey did not answer. Run the command again to finish.`,
  unwritten: (files, recovery) => `Could not write: ${files}. The new keys are in ${recovery}`,
  tellHost: "Does a site online use one of these FendKey keys? Set the new one at your hosting provider at once: the former one is already refused there. If it has your real key, change nothing. Then start your projects again.",
  noBackup: "No backup: there is nothing to put back.",
  undoAsk: (n) => `Put the real keys back in ${many(n, "file")}?`,
  undone: (keys, files) => `${many(keys, "real key")} put back in ${many(files, "file")}. Start your projects again.`,
  undoCode: "To put back in the code too, if you had changed it:",
  ownAddress: "the original address",
  undoLeft: "The matching FendKey keys are no longer used: delete them from the app.",
  nothingToUndo: "These files already hold your real keys.",
  cleanAsk: (n) => `${many(n, "backup holds", "backups hold")} your real keys. FendKey will never show them to you again: after this, there is no way back. Erase?`,
  cleanHow: `To erase, once the person asked for it: ${COMMAND} clean --yes`,
  cleaned: "Backups erased. FendKey keeps no real key on this computer any more.",
  refused: (code) => `FendKey refused (${code}).`,
  errors: {
    offline: "FendKey does not answer. Check your connection.",
    invalid_real_key: "This key does not look like what the service gives.",
    unauthorized: "The approval given on your phone expired. Run the command again.",
    proof_required: "The approval given on your phone expired. Run the command again.",
    too_many_requests: "Too many requests. Try again in a minute.",
    update_required: "This version of the tool is too old. Copy the prompt from the FendKey app again.",
    plan_limit: "Your plan does not allow more keys.",
    vault_full: "Your vault is full. Delete the real keys that are no longer used from the app.",
    more_than_agreed: "This command asks for more keys than the number accepted on the phone. Run it again."
  }
};
var t = en;
var speak = (language) => {
  t = language.toLowerCase().startsWith("fr") ? fr : en;
};

// src/commands.ts
var Stop = class extends Error {
};
var named = (name) => name.replace(/[\p{C}\p{Zl}\p{Zp}]/gu, "?");
var show = (file) => named(file.startsWith(homedir() + sep) ? `~${file.slice(homedir().length)}` : file);
function explain(error) {
  if (!(error instanceof ApiError)) return error instanceof Error ? error.message : String(error);
  return t.errors[error.code] ?? t.refused(error.code);
}
async function readPlans(paths, { print }) {
  const files = await findEnvFiles(paths).catch(() => {
    throw new Stop(t.noSuchPath);
  });
  const plans = [];
  for (const file of files) {
    const text = await readFile4(file, "utf8").catch(() => null);
    if (text === null) print(t.unreadable(show(file)));
    else plans.push(planFile(file, text, await readProject(file)));
  }
  return plans;
}
var where = ({ file }, { places }) => {
  const shown = places.slice(0, 3).map((place) => `${named(relative(dirname4(file), place.file))}:${place.line}`);
  return shown.length ? ` (${shown.join(", ")}${places.length > 3 ? "\u2026" : ""})` : "";
};
function report(plans, { print }) {
  for (const plan of plans) {
    const { ready, needsCode, kept, inApp, exposed, others: others2, protectedKeys } = plan;
    if (![ready, needsCode, kept, inApp, exposed, others2].some((list) => list.length) && !protectedKeys) continue;
    print();
    print(show(plan.file));
    for (const key of ready) print(`  \u2713 ${key.name}  ${labelOf(key)}`);
    for (const key of needsCode) {
      const inCode = key.written || !key.command?.address;
      print(`  ~ ${key.name}  ${labelOf(key)}, ${inCode ? t.needsCode + where(plan, key) : t.needsLine(key.command.name) + where(plan, key.command)}`);
      if (key.command && !key.command.address) print(`    ${t.commandStops(key.command.name)}${where(plan, key.command)}`);
    }
    for (const key of kept) print(`  = ${key.name}  ${labelOf(key)}, ${key.command.address ? t.keptForSite : t.keptForCommand(key.command.name)}${where(plan, key.command)}`);
    for (const key of inApp) print(`  \u2192 ${key.name}  ${labelOf(key)}, ${t.inApp}`);
    for (const { name } of exposed) print(`  ! ${name}  ${t.exposed}`);
    if (protectedKeys) print(`  \u25CF ${t.alreadyDone(protectedKeys)}`);
    if (others2.length) print(`  \xB7 ${t.others(others2.join(", "))}`);
  }
}
async function remind({ print, home }) {
  const folders = /* @__PURE__ */ new Map();
  for (const { file, path } of await readBackups(home)) {
    const date = new Date(basename4(dirname4(path)).replace(/T(\d+)-(\d+)-(\d+)-(\d+)Z$/, "T$1:$2:$3.$4Z"));
    if (!folders.has(dirname4(file))) folders.set(dirname4(file), date);
  }
  if (!folders.size) return;
  print();
  print(t.copyLeft);
  for (const [folder, date] of [...folders].slice(0, NAMED)) print(`  ${show(folder)}${Number.isNaN(date.getTime()) ? "" : `, ${t.day(date)}`}`);
  if (folders.size > NAMED) print(`  ${t.more(folders.size - NAMED)}`);
  print(t.copyErase);
}
var NAMED = 5;
async function findAbove(path) {
  if (path === homedir() || !(await stat3(path).catch(() => null))?.isDirectory()) return null;
  for (const folder of [dirname4(path), dirname4(dirname4(path))]) {
    if (folder === homedir() || folder === dirname4(folder)) return null;
    const names = (await readdir3(folder, { withFileTypes: true }).catch(() => [])).filter((entry) => entry.isFile() && isEnvFile(entry.name)).map(({ name }) => name);
    if (names.length) return { folder, names: names.sort() };
  }
  return null;
}
async function scan(paths, context, everywhere) {
  const { print } = context;
  const plans = await readPlans(paths, context);
  report(plans, context);
  const elsewhere = everywhere ? await findElsewhere(everywhere) : [];
  if (elsewhere.length) {
    print();
    print(t.elsewhere);
    for (const { file, keys } of elsewhere) print(`  ${show(file)}  ${keys.map(({ name, label }) => `${named(name)} (${named(label)})`).join(", ")}`);
  }
  const count = (pick) => new Set(plans.flatMap(pick).map(({ value }) => value)).size;
  print();
  print(t.summary(plans.length, count((p) => p.ready), count((p) => p.needsCode)));
  if (!everywhere && plans.every((plan) => !plan.protectedKeys && ![plan.ready, plan.needsCode, plan.kept, plan.inApp, plan.exposed].some((list) => list.length))) {
    const above = (await Promise.all(paths.map(findAbove))).find(Boolean);
    if (above) print(t.lookAbove(above.names.map(named).join(", "), show(above.folder)));
  }
  print(t.untouched);
  await remind(context);
}
function policyFor(use, { service }) {
  return { ...presets[use], rules: use === "app" ? [{ methods: [...methods], path: "/**" }] : getService(service, null).suggestedRules };
}
var isSensitive = ({ service }) => service === "custom" || ["payments", "cloud"].includes(getService(service, null).category);
async function confirm(question, { ask }) {
  if (ask && (await ask(`${question} ${t.goOn} `)).trim().toLowerCase() !== t.yes) throw new Stop(t.stopped);
}
async function keepPrivate(folder, name, content) {
  await mkdir(folder, { recursive: true, mode: 448 });
  const path = join4(folder, name);
  await writeFile2(path, content, { mode: 384, flag: "wx" });
  return path;
}
async function findCopies(files, done) {
  const beside = await Promise.all([...new Set(done.map(({ plan }) => dirname4(plan.file)))].map(async (folder) => (await readdir3(folder, { withFileTypes: true }).catch(() => [])).filter((entry) => entry.isFile() && /^\.(env|dev\.vars)/.test(entry.name)).map(({ name }) => join4(folder, name))));
  const values = done.flatMap(({ keys }) => keys.map(({ value }) => value));
  const holds = await Promise.all([.../* @__PURE__ */ new Set([...files, ...beside.flat()])].sort().map(async (file) => {
    const text = await readFile4(file, "utf8").catch(() => "");
    return values.some((value) => text.includes(value)) ? [file] : [];
  }));
  return holds.flat();
}
var stamp = () => (/* @__PURE__ */ new Date()).toISOString().replace(/[:.]/g, "-");
async function protect(paths, { all, agent }, context) {
  const { print, withApi, home } = context;
  const plans = await readPlans(paths, context);
  report(plans, context);
  await remind(context);
  const chosen = plans.map((plan) => ({ plan, keys: all ? [...plan.ready, ...plan.needsCode] : plan.ready })).filter(({ keys }) => keys.length);
  print();
  if (!chosen.length) throw new Stop(t.nothingHere);
  const total = chosen.reduce((sum, { keys }) => sum + keys.length, 0);
  print(agent ? t.agentRights : t.keepRights);
  await confirm(t.plan(total, chosen.length), context);
  const backups = join4(home, "backups", stamp());
  const done = [];
  const needed = chosen.reduce((sum, { keys }) => sum + new Set(keys.map(({ value }) => value)).size, 0);
  await withApi({ action: "import", count: total }, async (api) => {
    const { limit, used } = await api.plan();
    if (limit !== null && used + needed > limit) {
      throw new Stop(t.noRoom(needed, limit, used));
    }
    const vaults = /* @__PURE__ */ new Map();
    try {
      for (const [index, { plan, keys }] of chosen.entries()) {
        const created = [];
        let backup = null;
        const file = await openForUpdate(plan.file);
        try {
          if (file.text !== plan.text) throw new Stop(t.changed(show(plan.file)));
          const replacements = /* @__PURE__ */ new Map();
          for (const found of keys) {
            const { name, service, custom, value } = found;
            if (replacements.has(value)) continue;
            let vault = vaults.get(value);
            if (!vault) {
              vault = { ...await api.addToVault({ service, label: name.slice(0, 60), realKey: value, ...custom && { custom } }), used: false };
              vaults.set(value, vault);
            }
            const label = `${named(plan.project).slice(0, 30)} ${labelOf(found)}`.trim();
            const key = await api.createKey({ vaultId: vault.id, entryKey: vault.entryKey, label, sensitive: isSensitive(found), policy: policyFor(agent ? "agent" : "app", found) });
            created.push(key.id);
            replacements.set(value, key.key);
          }
          backup = await keepPrivate(backups, `${index + 1}-${plan.project || "env"}.env`, `# ${JSON.stringify(plan.file)}
${file.text}`);
          const targets = new Set(keys.map(({ name }) => name));
          await file.save((text) => rewriteEnv(text, ({ name, value }) => targets.has(name) ? replacements.get(value) : void 0, added(plan, keys, text)));
          for (const { value } of keys) vaults.get(value).used = true;
          done.push({ plan, keys });
          print(`\u2713 ${show(plan.file)}`);
        } catch (error) {
          if (backup) await rm2(backup, { force: true });
          await Promise.allSettled(created.map((id) => api.deleteKey(id)));
          throw error;
        } finally {
          await file.discard();
        }
      }
    } catch (error) {
      const unused = [...vaults.values()].filter(({ used: used2 }) => !used2);
      await Promise.allSettled(unused.map(({ id }) => api.deleteVault(id)));
      const left = chosen.length - done.length;
      print();
      print(`${explain(error)} ${t.filesLeft(left)}`);
    }
  });
  if (!done.length) throw new Stop(t.noneDone);
  const protectedKeys = done.flatMap(({ keys }) => keys);
  print();
  print(t.done(protectedKeys.length, done.length));
  const manual = done.flatMap(({ plan, keys }) => keys.filter((key) => plan.needsCode.includes(key)).map((key) => ({ plan, key })));
  if (manual.length) {
    print();
    print(t.codeToDo);
    const changes = /* @__PURE__ */ new Set();
    for (const { plan, key } of manual) {
      const start = `  ${show(dirname4(plan.file))} \xB7 ${key.name} : `;
      const { command } = key;
      if (key.written || !command?.address) changes.add(`${start}${t.codeChange(key)}${where(plan, key)}`);
      if (command) changes.add(`${start}${command.address ? t.passLine(command.name, `${command.address.name}=${command.address.value}`) : t.commandStops(command.name)}${where(plan, command)}`);
    }
    for (const change of changes) print(change);
  }
  if (protectedKeys.some(({ command }) => command?.address)) {
    print();
    print(t.noSiteFiles);
  }
  print();
  print(t.afterwards);
  t.after(show(backups), manual.length > 0).forEach((step, i) => print(`  ${i + 1}. ${step}`));
  const copies = await findCopies(plans.map(({ file }) => file), done);
  if (copies.length) {
    print();
    print(t.copiesElsewhere);
    for (const file of copies) print(`  ${show(file)}`);
  }
  const owners = /* @__PURE__ */ new Map();
  for (const { plan, keys } of done) for (const { value } of keys) owners.set(value, (owners.get(value) ?? /* @__PURE__ */ new Set()).add(dirname4(plan.file)));
  print();
  print(t.gained([...owners.values()].some(({ size }) => size > 1)));
}
function added(plan, keys, text) {
  const present = new Set(parseEnv(text).map(({ name }) => name));
  return plan.added.filter(({ name, service }) => !present.has(name) && keys.some((key) => key.service === service));
}
var BATCH = 10;
var isLost = (error) => error instanceof ApiError && (error.code === "offline" || error.status >= 500);
async function replaceKeys(paths, { again: anyway }, context) {
  const { print, ask, withApi, home } = context;
  const files = await findEnvFiles(paths).catch(() => {
    throw new Stop(t.noSuchPath);
  });
  const found = /* @__PURE__ */ new Map();
  let agentTokens = 0;
  for (const file of files) {
    const text = await readFile4(file, "utf8").catch(() => "");
    for (const { value } of parseEnv(text)) {
      if (isAgentToken(value)) agentTokens++;
      if (parseVirtualKey(value)) found.set(value, (found.get(value) ?? /* @__PURE__ */ new Set()).add(file));
    }
  }
  if (agentTokens) print(t.tokensFound(agentTokens));
  if (!found.size) throw new Stop(t.noFendkeyKey);
  const touched = [...new Set([...found.values()].flatMap((set) => [...set]))];
  for (const file of touched) print(`  ${show(file)}`);
  print(t.willDie);
  await confirm(t.replaceAsk(found.size, touched.length), context);
  await withApi({ action: "replace", count: found.size }, async (api) => {
    const opened = [];
    const replacements = /* @__PURE__ */ new Map();
    let recovery = null;
    try {
      for (const path of touched) opened.push({ path, file: await openForUpdate(path) });
      recovery = await keepPrivate(join4(home, "recovery"), `${stamp()}.env`, "");
      const byHash = new Map(await Promise.all([...found.keys()].map(async (key) => [await hashKey(key), key])));
      const attempt = randomUUID2();
      let stillCut = 0;
      const superseded = [];
      const failed = [];
      const replace = async (hashes, again) => {
        for (let i = 0; i < hashes.length; i += BATCH) {
          const batch = hashes.slice(i, i + BATCH);
          const send = () => api.replaceKeys(batch, attempt, again);
          const answer = await send().catch((error) => isLost(error) ? send() : Promise.reject(error)).catch((error) => {
            if (!replacements.size) throw error;
            return { keys: [], superseded: [], failed: batch };
          });
          await appendFile(recovery, answer.keys.map(({ label, key }) => `# ${label}
${key}
`).join(""));
          for (const { hash, key, blocked } of answer.keys) {
            replacements.set(byHash.get(hash), key);
            if (blocked) stillCut++;
          }
          superseded.push(...answer.superseded);
          failed.push(...answer.failed);
        }
      };
      const unwritten = /* @__PURE__ */ new Set();
      const write = async () => {
        for (const { path, file } of opened) {
          await file.save((text) => rewriteEnv(text, ({ value }) => replacements.get(value))).catch(() => unwritten.add(path));
        }
      };
      await replace([...byHash.keys()], anyway);
      if (replacements.size) await write();
      if (superseded.length) {
        print();
        print(t.superseded(superseded.length, [...new Set(superseded.map(({ label }) => named(label)))].join(", ")));
        print(t.supersededWhy);
        if (!ask) print(t.againHow);
        else if ((await ask(`${t.againAsk} ${t.goOn} `)).trim().toLowerCase() === t.yes) {
          await replace(superseded.map(({ hash }) => hash), true);
          await write();
        }
      }
      if (!replacements.size) {
        throw new Stop(superseded.length ? t.unchanged : t.unknownKeys);
      }
      print();
      print(t.replaced(replacements.size));
      if (stillCut) print(t.stillCut(stillCut));
      if (failed.length) print(t.notReplaced(failed.length));
      if (unwritten.size) print(t.unwritten([...unwritten].map(show).join(", "), recovery));
      else await rm2(recovery);
      print(t.tellHost);
    } finally {
      if (recovery && !replacements.size) await rm2(recovery, { force: true });
      await Promise.all(opened.map(({ file }) => file.discard()));
    }
  });
  await remind(context);
}
async function readBackups(home) {
  const root = join4(home, "backups");
  const runs = (await readdir3(root).catch(() => [])).sort().reverse();
  const lists = await Promise.all(runs.map(async (run) => Promise.all((await readdir3(join4(root, run))).map(async (name) => {
    const path = join4(root, run, name);
    const [first = "", ...rest] = (await readFile4(path, "utf8")).split("\n");
    const file = first.replace(/^# /, "");
    return { path, file: file.startsWith('"') ? JSON.parse(file) : file, text: rest.join("\n") };
  }))));
  return lists.flat();
}
async function undo(paths, context) {
  const { print, home } = context;
  const inside = (file) => !paths.length || paths.some((path) => file === path || file.startsWith(path.endsWith(sep) ? path : path + sep));
  const backups = (await readBackups(home)).filter(({ file }) => inside(file));
  if (!backups.length) throw new Stop(t.noBackup);
  const realOf = ({ text }) => new Map(parseEnv(text).filter(({ value }) => !parseVirtualKey(value)).map(({ name, value }) => [name, value]));
  const toReturn = (text, real) => parseEnv(text).flatMap(({ name, value }) => {
    const service = parseVirtualKey(value);
    return service && real.has(name) ? [{ name, service }] : [];
  });
  const isStuck = await Promise.all(backups.map(async (backup) => toReturn(await readFile4(backup.file, "utf8").catch(() => ""), realOf(backup)).length > 0));
  const todo = backups.filter((_, i) => isStuck[i]);
  if (!todo.length) throw new Stop(t.nothingToUndo);
  const files = new Set(todo.map(({ file }) => file));
  for (const file of files) print(`  ${show(file)}`);
  await confirm(t.undoAsk(files.size), context);
  let returned = 0;
  const code = [];
  for (const backup of todo) {
    const real = realOf(backup);
    const file = await openForUpdate(backup.file);
    try {
      const back = toReturn(file.text, real);
      if (!back.length) continue;
      const variables = parseEnv(file.text);
      const names = new Set(back.map(({ name }) => name));
      const staying = new Set(variables.filter(({ name }) => !names.has(name)).map(({ value }) => parseVirtualKey(value)));
      const added2 = (service) => [...(addresses[service] ?? []).map(({ name }) => name), commandLines[service]?.address?.name ?? ""].filter((name) => !real.has(name) && variables.some((variable) => variable.name === name && variable.value.startsWith(PROXY)));
      const lines = new Set(back.flatMap(({ service }) => staying.has(service) ? [] : added2(service)));
      await file.save((text) => removeVariables(rewriteEnv(text, ({ name, value }) => parseVirtualKey(value) ? real.get(name) : void 0), lines));
      returned += back.length;
      code.push(...back.filter(({ service }) => commandLines[service] || !added2(service).length).map((key) => ({ ...key, file: backup.file })));
      await rm2(backup.path);
    } finally {
      await file.discard();
    }
  }
  print();
  print(t.undone(returned, files.size));
  if (code.length) {
    print();
    print(t.undoCode);
    for (const { file, name, service } of code) {
      const from = service === "custom" ? t.ownAddress : plugOf(service).from;
      print(`  ${show(dirname4(file))} \xB7 ${name} : ${PROXY} \u2192 ${from}`);
    }
  }
  print(t.undoLeft);
}
async function clean({ yes }, { print, ask, home }) {
  const backups = await readBackups(home);
  if (!backups.length) throw new Stop(t.noBackup);
  if (!yes && !ask) {
    print(t.cleanAsk(backups.length));
    return print(t.cleanHow);
  }
  if (!yes) await confirm(t.cleanAsk(backups.length), { print, ask });
  await rm2(join4(home, "backups"), { recursive: true });
  print(t.cleaned);
}

// src/computer.ts
import { mkdir as mkdir2, readFile as readFile5, rm as rm3, writeFile as writeFile3 } from "node:fs/promises";
import { dirname as dirname5 } from "node:path";
var API_URL = "https://api.fendkey.com";
var EVERY_MS = 2e3;
var PATIENCE_MS = 95e3;
var Paused = class extends Error {
};
function connect(token = null) {
  let current = token;
  const api = createApi({
    baseUrl: API_URL,
    getToken: () => current,
    onSignedOut: () => {
    },
    // The day a version can no longer work, the server answers "update_required" to it.
    fetch: (url, init) => fetch(url, { ...init, headers: { ...init?.headers, "x-fendkey-cli": CLI_VERSION } })
  });
  return { api, use: (next) => {
    current = next;
  } };
}
async function waitForApproval(api, print, { patience = Infinity, everyMs = EVERY_MS } = {}) {
  const until = Date.now() + patience;
  for (; ; ) {
    const answer = await api.computerState().catch((error) => isLost(error) ? { state: "pending" } : Promise.reject(error));
    if (answer.state === "approved") return print(t.approved(answer.account ?? "?"));
    if (answer.state === "expired") throw new Stop(t.expired);
    if (Date.now() > until) throw new Stop(t.notYet);
    await new Promise((resolve2) => setTimeout(resolve2, everyMs));
  }
}
var work = async (api, job) => {
  try {
    return await job(api);
  } finally {
    await api.leaveComputer().catch(() => {
    });
  }
};
var inTerminal = (print, { api, use } = connect()) => async ({ action, count }, job) => {
  const { token, code } = await api.askAsComputer(action, count);
  use(token);
  print();
  print(t.typeCode(code));
  print(t.codeLasts);
  print(t.waiting);
  await waitForApproval(api, print);
  return work(api, job);
};
var inTwoSteps = (print, file, rest, { api } = connect()) => async ({ action, count }) => {
  const { token, code } = await api.askAsComputer(action, count);
  await mkdir2(dirname5(file), { recursive: true, mode: 448 });
  await rm3(file, { force: true });
  await writeFile3(file, JSON.stringify({ ...rest, token, count }), { mode: 384, flag: "wx" });
  print();
  print(t.typeCode(code));
  print(t.codeLasts);
  print(t.thenFinish);
  throw new Paused();
};
async function readPending(file) {
  const text = await readFile5(file, "utf8").catch(() => {
    throw new Stop(t.nothingPending);
  });
  return JSON.parse(text);
}
var resume = (print, file, { count: agreed }, { api }, patience = PATIENCE_MS) => async ({ count }, job) => {
  if (count > agreed) throw new Stop(t.moreThanAsked);
  await waitForApproval(api, print, { patience }).catch(async (error) => {
    if (error instanceof Stop && error.message === t.expired) await rm3(file, { force: true });
    throw error;
  });
  await rm3(file, { force: true });
  return work(api, job);
};

// src/index.ts
var flag = { type: "boolean", default: false };
async function main() {
  speak(process.env.LC_ALL || process.env.LANG?.replace(/^C\b.*/, "") || Intl.DateTimeFormat().resolvedOptions().locale);
  const { values: { help, yes, code, ...options }, positionals: [command, ...paths] } = parseArgs({
    allowPositionals: true,
    options: { code: flag, all: flag, agent: flag, again: flag, yes: flag, help: flag }
  });
  options.all ||= code;
  const print = (line = "") => console.log(line);
  if (help || !command || !["scan", "protect", "finish", "undo", "replace", "clean"].includes(command)) return print(t.help);
  const targets = paths.map((path) => resolve(process.env.INIT_CWD ?? "", path));
  const everywhere = targets.length ? targets : [homedir2()];
  if (targets.length && ["scan", "protect", "replace"].includes(command)) print(t.only(targets.map(show).join(", ")));
  const home = join5(homedir2(), ".fendkey");
  if (command === "scan") {
    if (!targets.length) print(t.searching);
    return scan(everywhere, { print, home }, targets.length ? void 0 : homedir2());
  }
  const pendingFile = join5(home, "pending.json");
  const lines = process.stdin.isTTY && process.stdout.isTTY ? createInterface({ input: process.stdin, output: process.stdout }) : null;
  const ask = lines && ((question) => lines.question(question));
  const start = (work2, where2, choices, withApi, printed = print) => {
    const context = { print: printed, ask, home, withApi };
    return work2 === "protect" ? protect(where2, choices, context) : replaceKeys(where2, choices, context);
  };
  try {
    if (command === "undo") await undo(targets, { print, ask, home });
    else if (command === "clean") await clean({ yes }, { print, ask, home });
    else if (command === "finish") {
      const pending = await readPending(pendingFile);
      await start(pending.command, pending.paths, pending.options, resume(print, pendingFile, pending, connect(pending.token)));
    } else {
      const work2 = command;
      await rm4(pendingFile, { force: true });
      await start(work2, everywhere, options, ask ? inTerminal(print) : inTwoSteps(print, pendingFile, { command: work2, paths: everywhere, options }));
    }
  } finally {
    lines?.close();
  }
}
main().catch((error) => {
  if (error instanceof Paused) return;
  console.error(explain(error));
  process.exitCode = 1;
});
